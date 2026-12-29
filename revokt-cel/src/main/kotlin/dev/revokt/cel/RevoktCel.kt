// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.cel

import dev.cel.common.CelAbstractSyntaxTree
import dev.cel.common.CelOptions
import dev.cel.common.CelValidationException
import dev.cel.common.ast.CelConstant
import dev.cel.common.ast.CelExpr
import dev.cel.common.ast.CelExpr.ExprKind.Kind
import dev.cel.common.types.SimpleType
import dev.cel.compiler.CelCompilerFactory
import dev.cel.runtime.CelEvaluationException
import dev.cel.runtime.CelRuntimeFactory
import dev.revokt.DistrustCondition
import dev.revokt.KeyAlgorithm
import dev.revokt.RevoktInternalApi

/**
 * The compiler of distrust conditions (spec §4.1): CEL in, the table a [DistrustCondition] holds out. Run it where a
 * condition is written, such as a unit test that compares the app's JSON with its expression; the app itself needs only
 * [DistrustCondition.parse].
 */
public object RevoktCel {
    private const val MAX_BYTES = 4 * 1024
    private const val MAX_DEPTH = 250
    private const val KEY = "cert.key"
    private const val SPKI_SHA256 = "cert.spkiSha256"
    private const val IS_ISSUER = "cert.isIssuer"
    private const val IS_SYSTEM = "root.isSystem"
    private val FACTS = listOf(KEY, SPKI_SHA256, IS_ISSUER, IS_SYSTEM)

    private const val IN = "@in"
    private val EQUALITY = setOf("_==_", "_!=_")

    /** `&&`, `||`, `!`, `==`, `!=`, `in` and `? :`, as CEL names them. */
    private val OPERATORS = EQUALITY + setOf("_&&_", "_||_", "!_", IN, "_?_:_")

    private val KEY_NAMES = KeyAlgorithm.entries.map { it.name }
    private val HASH = Regex("[0-9a-f]{64}")

    /** Stands for every key hash the expression does not name: no literal beside `cert.spkiSha256` can be it. */
    private const val OTHER_HASH = ""

    /**
     * The parser changes an expression's meaning nowhere before [requireLanguage] reads its tree: no macro is set, so
     * each reads as a call; repeated unary operators stay, where by default `--` disappears; and a quoted name is an
     * error. What it still rewrites is spelling: string escapes, parentheses, comments and the grouping of `&&` and `||`.
     */
    private val COMPILER =
        CelCompilerFactory
            .standardCelCompilerBuilder()
            .setOptions(
                CelOptions
                    .current()
                    .retainRepeatedUnaryOperators(true)
                    .enableQuotedIdentifierSyntax(false)
                    .build(),
            ).addVar(KEY, SimpleType.STRING)
            .addVar(SPKI_SHA256, SimpleType.STRING)
            .addVar(IS_ISSUER, SimpleType.BOOL)
            .addVar(IS_SYSTEM, SimpleType.BOOL)
            .setResultType(SimpleType.BOOL)
            .build()

    private val RUNTIME = CelRuntimeFactory.plannerRuntimeBuilder().build()

    /**
     * Compiles [expression], which is asked about each certificate on a path and is true for a distrusted one. It can use
     * `cert.key` (a [KeyAlgorithm] name), `cert.spkiSha256` (the SHA-256 of the certificate's `SubjectPublicKeyInfo`, as 64
     * lowercase hex digits), `cert.isIssuer` and `root.isSystem` with `&&`, `||`, `!`, `==`, `!=`, `in`, `? :`,
     * parentheses, and list, string and bool literals. The first two can only be compared with a literal, by `==` or
     * `!=`, or looked up in a list of literals.
     *
     * @throws IllegalArgumentException for an expression over 4 KiB, one that does not parse or type-check to bool, one
     * that uses anything else or is over 250 levels deep, a string that is not in the form of the fact beside it, a
     * condition that distrusts nothing or everything, and one whose [DistrustCondition.toJson] would be over 16 KiB, which
     * escapes in a long comment can cause.
     */
    @JvmStatic
    @OptIn(RevoktInternalApi::class)
    public fun compile(expression: String): DistrustCondition {
        // A UTF-16 unit is at least one byte, so a longer text is refused before it is encoded.
        require(expression.length <= MAX_BYTES && expression.encodeToByteArray().size <= MAX_BYTES) {
            "the expression is over 4 KiB"
        }
        val hashes = LinkedHashSet<String>()
        val ast = check(expression, hashes)
        try {
            val program = RUNTIME.createProgram(ast)
            return DistrustCondition.compiled(expression, hashes) { key, hash, isIssuer, isSystem ->
                program.eval(
                    mapOf(
                        KEY to key.name,
                        SPKI_SHA256 to (hash ?: OTHER_HASH),
                        IS_ISSUER to isIssuer,
                        IS_SYSTEM to isSystem,
                    ),
                ) as Boolean
            }
        } catch (e: CelEvaluationException) {
            // No test reaches this, and no expression should: every operator of the language has a value for all
            // operands that type-check, and each evaluation is given every fact. It guards against a CEL release
            // that differs.
            throw IllegalArgumentException("the expression cannot be evaluated: ${e.message}", e)
        }
    }

    /** The checked tree of [expression], whose key hashes go into [hashes]. */
    private fun check(
        expression: String,
        hashes: MutableSet<String>,
    ): CelAbstractSyntaxTree {
        try {
            val parsed = COMPILER.parse(expression).ast
            val nodes = requireLanguage(parsed.expr, hashes)
            val checked = COMPILER.check(parsed).ast
            requireUniformLists(checked, nodes)
            return checked
        } catch (e: CelValidationException) {
            throw IllegalArgumentException("the expression does not compile: ${e.message}", e)
        }
    }

    /**
     * Every node under [root], the parser's tree, but those of a comparison [literals] has read, whose key hashes go into
     * [hashes]. Refuses a node the language does not have, and a tree over [MAX_DEPTH], since the parser's own limit does
     * not count repeated unary operators.
     */
    private fun requireLanguage(
        root: CelExpr,
        hashes: MutableSet<String>,
    ): List<CelExpr> {
        val nodes = mutableListOf<CelExpr>()
        var level = listOf(root)
        var depth = 0
        while (level.isNotEmpty()) {
            requireDepth(++depth)
            level =
                level.flatMap { expr ->
                    val compared = literals(expr)
                    if (compared != null) {
                        val (fact, values) = compared
                        // The operands, read here and not as nodes of their own, count as levels too.
                        requireDepth(depth + if (expr.call().function() == IN && values.isNotEmpty()) 2 else 1)
                        values.forEach { requireForm(fact, it) }
                        if (fact == SPKI_SHA256) hashes += values.map { it.constant().stringValue() }
                        emptyList()
                    } else {
                        val used = foreign(expr)
                        require(used == null) { "a condition cannot use $used" }
                        nodes += expr
                        operands(expr)
                    }
                }
        }
        return nodes
    }

    private fun requireDepth(levels: Int) {
        require(levels <= MAX_DEPTH) { "the expression is over $MAX_DEPTH levels deep" }
    }

    /** The string fact that [expr] compares with literals or looks up in a list of them, and those; null for any other. */
    private fun literals(expr: CelExpr): Pair<String, List<CelExpr>>? {
        val call = expr.takeIf { it.kind == Kind.CALL }?.call()
        val args = call?.args().orEmpty()
        val fact = args.firstNotNullOfOrNull(::stringFact)
        val values =
            when (call?.function()) {
                in EQUALITY -> args.filter { it.kind == Kind.CONSTANT }.takeIf { it.size == 1 }
                IN -> args[1].takeIf { it.kind == Kind.LIST }?.list()?.elements()
                else -> null
            }
        return if (fact != null && values != null) fact to values else null
    }

    private fun stringFact(expr: CelExpr): String? = factOf(expr)?.takeIf { it == KEY || it == SPKI_SHA256 }

    /** The dotted name of a selection from a plain name, a fact's or not; null for any other expression. */
    private fun factOf(expr: CelExpr): String? {
        val select = expr.takeIf { it.kind == Kind.SELECT }?.select()
        val from = select?.operand()?.takeIf { it.kind == Kind.IDENT }?.ident()
        return if (from != null) "${from.name()}.${select.field()}" else null
    }

    /** That [literal], beside [fact], is a value it can have. */
    private fun requireForm(
        fact: String,
        literal: CelExpr,
    ) {
        val constant = literal.takeIf { it.kind == Kind.CONSTANT }?.constant()
        val value = constant?.takeIf { it.kind == CelConstant.Kind.STRING_VALUE }?.stringValue()
        require(value != null) { "$fact can only be compared with string literals" }
        if (fact == KEY) {
            require(value in KEY_NAMES) { "$fact cannot be \"$value\", which is not one of $KEY_NAMES" }
        } else {
            require(HASH.matches(value)) { "$fact cannot be \"$value\", which is not 64 lowercase hex digits" }
        }
    }

    /** What [expr] itself uses that the language does not have, or null; its [operands] are nodes of their own. */
    private fun foreign(expr: CelExpr): String? =
        when (expr.kind) {
            Kind.CONSTANT -> {
                "a ${expr.constant().kind} literal that is not compared with a fact"
                    .takeIf { expr.constant().kind != CelConstant.Kind.BOOLEAN_VALUE }
            }

            Kind.SELECT -> {
                foreignSelection(expr)
            }

            Kind.IDENT -> {
                expr.ident().name()
            }

            Kind.CALL -> {
                expr.call().function().takeIf { it !in OPERATORS }
            }

            Kind.LIST -> {
                null
            }

            else -> {
                "a ${expr.kind} expression"
            }
        }

    private fun foreignSelection(expr: CelExpr): String? =
        when (val name = factOf(expr)) {
            null -> "a selection from an expression"
            !in FACTS -> "$name, which is not one of $FACTS"
            KEY, SPKI_SHA256 -> "$name but directly beside a literal, or in a list of them"
            else -> null
        }

    /** The nodes right under [expr], which [foreign] has accepted: no operator is a call on a target. */
    private fun operands(expr: CelExpr): List<CelExpr> =
        when (expr.kind) {
            Kind.CALL -> expr.call().args()
            Kind.LIST -> expr.list().elements()
            else -> emptyList()
        }

    /** CEL gives a list of mixed types the element type dyn, which any comparison type-checks against. */
    private fun requireUniformLists(
        checked: CelAbstractSyntaxTree,
        nodes: List<CelExpr>,
    ) {
        for (list in nodes.filter { it.kind == Kind.LIST }) {
            val types = operands(list).map { checked.getTypeOrThrow(it.id()) }.toSet()
            require(types.size <= 1) { "a condition cannot use a list of mixed types" }
        }
    }
}
