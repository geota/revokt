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
    private const val IS_ISSUER = "cert.isIssuer"
    private const val IS_SYSTEM = "root.isSystem"

    /** The names in the parser's tree, where a fact is a selection from the part of its name before the dot. */
    private val NAMES = listOf(KEY, IS_ISSUER, IS_SYSTEM).map { it.substringBefore('.') }.toSet()

    /** `&&`, `||`, `!`, `==`, `!=`, `in` and `? :`, as CEL names them. */
    private val OPERATORS = setOf("_&&_", "_||_", "!_", "_==_", "_!=_", "@in", "_?_:_")

    private val KEY_NAMES = KeyAlgorithm.entries.map { it.name }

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
            .addVar(IS_ISSUER, SimpleType.BOOL)
            .addVar(IS_SYSTEM, SimpleType.BOOL)
            .setResultType(SimpleType.BOOL)
            .build()

    private val RUNTIME = CelRuntimeFactory.plannerRuntimeBuilder().build()

    /**
     * Compiles [expression], which is asked about each certificate on a path and is true for a distrusted one. It can use
     * `cert.key` (a [KeyAlgorithm] name), `cert.isIssuer` and `root.isSystem` with `&&`, `||`, `!`, `==`, `!=`, `in`,
     * `? :`, parentheses, and list, string and bool literals.
     *
     * @throws IllegalArgumentException for an expression over 4 KiB, one that does not parse or type-check to bool, one
     * that uses anything else or is over 250 levels deep, a string that is not a [KeyAlgorithm] name, a condition that
     * distrusts no key or every key, and one whose [DistrustCondition.toJson] would be over 16 KiB, which escapes in a
     * long comment can cause.
     */
    @JvmStatic
    @OptIn(RevoktInternalApi::class)
    public fun compile(expression: String): DistrustCondition {
        // A UTF-16 unit is at least one byte, so a longer text is refused before it is encoded.
        require(expression.length <= MAX_BYTES && expression.encodeToByteArray().size <= MAX_BYTES) {
            "the expression is over 4 KiB"
        }
        val ast = check(expression)
        try {
            val program = RUNTIME.createProgram(ast)
            return DistrustCondition.compiled(expression) { key, isIssuer, isSystem ->
                program.eval(mapOf(KEY to key.name, IS_ISSUER to isIssuer, IS_SYSTEM to isSystem)) as Boolean
            }
        } catch (e: CelEvaluationException) {
            // No test reaches this, and no expression should: every operator of the language has a value for all
            // operands that type-check, and each evaluation is given all three facts. It guards against a CEL release
            // that differs.
            throw IllegalArgumentException("the expression cannot be evaluated: ${e.message}", e)
        }
    }

    private fun check(expression: String): CelAbstractSyntaxTree {
        try {
            val parsed = COMPILER.parse(expression).ast
            val nodes = requireLanguage(parsed.expr)
            val checked = COMPILER.check(parsed).ast
            requireUniformLists(checked, nodes)
            return checked
        } catch (e: CelValidationException) {
            throw IllegalArgumentException("the expression does not compile: ${e.message}", e)
        }
    }

    /**
     * Every node under [root], the parser's tree. Refuses one the language does not have, a string that names no
     * algorithm, and a tree over [MAX_DEPTH], since the parser's own limit does not count repeated unary operators.
     */
    private fun requireLanguage(root: CelExpr): List<CelExpr> {
        val nodes = mutableListOf<CelExpr>()
        var level = listOf(root)
        var depth = 0
        while (level.isNotEmpty()) {
            require(++depth <= MAX_DEPTH) { "the expression is over $MAX_DEPTH levels deep" }
            for (expr in level) {
                val used = foreign(expr)
                require(used == null) { "a condition cannot use $used" }
            }
            nodes += level
            level = level.flatMap(::operands)
        }
        return nodes
    }

    /** What [expr] itself uses that the language does not have, or null; its [operands] are nodes of their own. */
    private fun foreign(expr: CelExpr): String? =
        when (expr.kind) {
            Kind.CONSTANT -> foreignLiteral(expr.constant())

            Kind.IDENT -> expr.ident().name().takeIf { it !in NAMES }

            Kind.CALL -> expr.call().function().takeIf { it !in OPERATORS }

            // A selection type-checks only as a fact's name.
            Kind.SELECT, Kind.LIST -> null

            else -> "a ${expr.kind} expression"
        }

    /** The nodes right under [expr], which [foreign] has accepted: no operator is a call on a target. */
    private fun operands(expr: CelExpr): List<CelExpr> =
        when (expr.kind) {
            Kind.CALL -> expr.call().args()
            Kind.LIST -> expr.list().elements()
            Kind.SELECT -> listOf(expr.select().operand())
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

    private fun foreignLiteral(literal: CelConstant): String? =
        when (literal.kind) {
            CelConstant.Kind.BOOLEAN_VALUE -> {
                null
            }

            CelConstant.Kind.STRING_VALUE -> {
                "\"${literal.stringValue()}\", which is not one of $KEY_NAMES".takeIf {
                    literal.stringValue() !in
                        KEY_NAMES
                }
            }

            else -> {
                "a ${literal.kind} literal"
            }
        }
}
