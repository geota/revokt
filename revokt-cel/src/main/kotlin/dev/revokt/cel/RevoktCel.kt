// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.cel

import dev.cel.common.CelAbstractSyntaxTree
import dev.cel.common.CelFunctionDecl
import dev.cel.common.CelOptions
import dev.cel.common.CelOverloadDecl
import dev.cel.common.CelValidationException
import dev.cel.common.ast.CelConstant
import dev.cel.common.ast.CelExpr
import dev.cel.common.ast.CelExpr.ExprKind.Kind
import dev.cel.common.types.CelType
import dev.cel.common.types.SimpleType
import dev.cel.compiler.CelCompiler
import dev.cel.compiler.CelCompilerFactory
import dev.cel.runtime.CelEvaluationException
import dev.cel.runtime.CelFunctionBinding
import dev.cel.runtime.CelRuntimeFactory
import dev.revokt.CompiledExemption
import dev.revokt.DistrustCondition
import dev.revokt.KeyAlgorithm
import dev.revokt.RevoktInternalApi
import java.time.DateTimeException
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.ResolverStyle

/**
 * The compiler of distrust conditions (spec §4.1) and of exemptions (§4.3): CEL in, the table a [DistrustCondition] or a
 * [CompiledExemption] holds out. Run it where one is written, such as a unit test that compares the app's JSON with its
 * expression; the app itself needs only their `parse`.
 */
public object RevoktCel {
    private const val MAX_BYTES = 4 * 1024
    private const val MAX_DEPTH = 250
    private const val KEY = "cert.key"
    private const val SPKI_SHA256 = "cert.spkiSha256"
    private const val IS_ISSUER = "cert.isIssuer"
    private const val IS_SYSTEM = "root.isSystem"
    private const val RSA_BITS = "cert.rsaBits"
    private const val NOT_BEFORE = "leaf.notBefore"
    private const val LIFETIME_SECONDS = "leaf.lifetimeSeconds"
    private const val ROOT_SPKI_SHA256 = "root.spkiSha256"
    private const val HOST_DNS = "host.dns"
    private const val ROOT_CERT_SHA256 = "root.certSha256"
    private const val PLATFORM_ONLY = "path.platformOnly"
    private val STRINGS = setOf(KEY, SPKI_SHA256, ROOT_SPKI_SHA256, HOST_DNS, ROOT_CERT_SHA256)
    private val NUMBERS = setOf(RSA_BITS, LIFETIME_SECONDS)

    /** The facts that are compared with literals only. */
    private val COMPARED = STRINGS + NUMBERS + NOT_BEFORE

    private const val IN = "@in"
    private const val TIMESTAMP = "timestamp"
    private const val DNS_WITHIN = "dnsWithin"
    private const val DNS_WITHIN_ID = "dns_within_string_string"

    /** What a table writes before the suffix of [DNS_WITHIN]. */
    private const val WITHIN = "*."
    private val EQUALITY = setOf("_==_", "_!=_")
    private val ORDER = setOf("_<_", "_<=_", "_>_", "_>=_")

    /** `&&`, `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `in` and `? :`, as CEL names them. */
    private val OPERATORS = EQUALITY + ORDER + setOf("_&&_", "_||_", "!_", IN, "_?_:_")

    private val KEY_NAMES = KeyAlgorithm.entries.map { it.name }
    private val HASH = Regex("[0-9a-f]{64}")
    private val TIME = Regex("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")

    /** Strict: a day its month has, and an hour, minute and second a clock shows. */
    private val TIME_FORMAT =
        DateTimeFormatter.ofPattern("uuuu-MM-dd'T'HH:mm:ss'Z'").withResolverStyle(ResolverStyle.STRICT)

    /** What is compiled, as messages name it, with the types of its [facts]. */
    private class Language(
        val noun: String,
        val facts: Map<String, CelType>,
    ) {
        val compiler = compiler(facts)
    }

    /**
     * The parser changes an expression's meaning nowhere before [requireLanguage] reads its tree: no macro is set, so
     * each reads as a call; repeated unary operators stay, where by default `--` disappears; and a quoted name is an
     * error. What it still rewrites is spelling: string escapes, parentheses, comments and the grouping of `&&` and `||`.
     */
    private fun compiler(facts: Map<String, CelType>): CelCompiler =
        CelCompilerFactory
            .standardCelCompilerBuilder()
            .setOptions(
                CelOptions
                    .current()
                    .retainRepeatedUnaryOperators(true)
                    .enableQuotedIdentifierSyntax(false)
                    .build(),
            ).apply { facts.forEach { (name, type) -> addVar(name, type) } }
            .addFunctionDeclarations(
                CelFunctionDecl.newFunctionDeclaration(
                    DNS_WITHIN,
                    CelOverloadDecl.newGlobalOverload(
                        DNS_WITHIN_ID,
                        SimpleType.BOOL,
                        SimpleType.STRING,
                        SimpleType.STRING,
                    ),
                ),
            ).setResultType(SimpleType.BOOL)
            .build()

    private val CONDITION =
        Language(
            "a condition",
            linkedMapOf(
                KEY to SimpleType.STRING,
                SPKI_SHA256 to SimpleType.STRING,
                RSA_BITS to SimpleType.INT,
                LIFETIME_SECONDS to SimpleType.INT,
                NOT_BEFORE to SimpleType.TIMESTAMP,
                ROOT_SPKI_SHA256 to SimpleType.STRING,
                HOST_DNS to SimpleType.STRING,
                IS_ISSUER to SimpleType.BOOL,
                IS_SYSTEM to SimpleType.BOOL,
            ),
        )

    private val EXEMPTION =
        Language(
            "an exemption",
            linkedMapOf(
                HOST_DNS to SimpleType.STRING,
                ROOT_CERT_SHA256 to SimpleType.STRING,
                PLATFORM_ONLY to SimpleType.BOOL,
            ),
        )

    /** The host of a group is a name, or the text of a suffix that the table lists, which is within what its names are within. */
    private val RUNTIME =
        CelRuntimeFactory
            .plannerRuntimeBuilder()
            .addFunctionBindings(
                CelFunctionBinding.fromOverloads(
                    DNS_WITHIN,
                    CelFunctionBinding.from(DNS_WITHIN_ID, String::class.java, String::class.java) { host, suffix ->
                        host == suffix || host.endsWith(".$suffix")
                    },
                ),
            ).build()

    /**
     * Compiles [expression], which is asked about each certificate on a path and is true for a distrusted one. It can use
     * `cert.key` (a [KeyAlgorithm] name), `cert.spkiSha256` (the SHA-256 of the certificate's `SubjectPublicKeyInfo`, as 64
     * lowercase hex digits), `cert.rsaBits` (the length of an RSA key), `cert.isIssuer`, `leaf.notBefore` and
     * `leaf.lifetimeSeconds` (when the first certificate starts to be valid, and its `notAfter` minus that),
     * `root.spkiSha256`, `root.isSystem` and `host.dns` (the DNS name the TLS stack or the caller gives for the handshake, in lowercase), with `&&`,
     * `||`, `!`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `? :`, parentheses, and list, string, whole-number and bool
     * literals and `timestamp("2026-12-31T23:59:59Z")`. `dnsWithin(host.dns, "example.com")` is true for `example.com` and
     * every name below it, and takes at most 250 characters. All but the two bools can only be compared with a literal, or looked up in a list of literals.
     * The answer for a key that is not RSA must not depend on `cert.rsaBits`: write `cert.key == "RSA" &&` before the
     * comparison. A `//` comment ends at a line feed and at nothing else.
     *
     * On a shared (coalesced) HTTP/2 connection the host is the one of the first
     * handshake, so a request to a second host is not asked about (spec §5.1 "HTTP/2 coalescing").
     *
     * @throws IllegalArgumentException for an expression over 4 KiB, one that does not parse or type-check to bool, one
     * that uses anything else or is over 250 levels deep, a literal that is not in the form of the fact beside it, a
     * condition whose answer for a key that is not RSA depends on `cert.rsaBits`, one over 16,384 combinations, a
     * condition that distrusts nothing or everything, and one whose [DistrustCondition.toJson] would be over 16 KiB, which
     * escapes in a long comment can cause.
     */
    @JvmStatic
    @OptIn(RevoktInternalApi::class)
    public fun compile(expression: String): DistrustCondition =
        compile(CONDITION, expression) { literals, answer ->
            DistrustCondition.compiled(expression, literals) { values ->
                answer(values + (NOT_BEFORE to Instant.ofEpochSecond(values.getValue(NOT_BEFORE) as Long)))
            }
        }

    /**
     * Compiles [expression], which is true where a rule that fired is to be lifted. It can use `host.dns` and
     * `dnsWithin(host.dns, "corp.example")`, as in [compile], `root.certSha256` (the SHA-256 of the root's certificate, as 64
     * lowercase hex digits; never lift a rule by another root, with `!=` or `!`, since a copy of a root has another hash) and `path.platformOnly` (whether only the platform could complete the path), with `&&`, `||`, `!`, `==`,
     * `!=`, `in`, `? :`, parentheses, and list, string and bool literals. The two strings can only be compared with a literal,
     * or looked up in a list of literals. It must name a host or a root: `path.platformOnly && dnsWithin(host.dns, "corp.example")` does, and
     * `path.platformOnly` alone does not.
     *
     * @throws IllegalArgumentException for an expression over 4 KiB, one that does not parse or type-check to bool, one
     * that uses anything else or is over 250 levels deep, a literal that is not in the form of the fact beside it, an
     * exemption over 16,384 combinations, one that lifts nothing or lifts a rule for a host and a root that are both not
     * named, and one whose [CompiledExemption.toJson] would be over 16 KiB.
     */
    @JvmStatic
    @OptIn(RevoktInternalApi::class)
    public fun compileExemption(expression: String): CompiledExemption =
        compile(EXEMPTION, expression) { literals, answer ->
            CompiledExemption.compiled(expression, literals, answer)
        }

    /** What [table] makes of the literals of [expression], by the fact beside them, and its answers for the facts' values. */
    private fun <T> compile(
        language: Language,
        expression: String,
        table: (Map<String, Set<Any>>, (Map<String, Any>) -> Boolean) -> T,
    ): T {
        // A UTF-16 unit is at least one byte, so a longer text is refused before it is encoded.
        require(expression.length <= MAX_BYTES && expression.encodeToByteArray().size <= MAX_BYTES) {
            "the expression is over 4 KiB"
        }
        val literals = HashMap<String, MutableSet<Any>>()
        val ast = check(language, expression, literals)
        try {
            val program = RUNTIME.createProgram(ast)
            return table(literals) { values -> program.eval(values) as Boolean }
        } catch (e: CelEvaluationException) {
            // No test reaches this, and no expression should: every operator of the language has a value for all
            // operands that type-check, and each evaluation is given every fact. It guards against a CEL release
            // that differs.
            throw IllegalArgumentException("the expression cannot be evaluated: ${e.message}", e)
        }
    }

    /** The checked tree of [expression], whose literals go into [found] by the fact beside them, a bool fact with none. */
    private fun check(
        language: Language,
        expression: String,
        found: MutableMap<String, MutableSet<Any>>,
    ): CelAbstractSyntaxTree {
        try {
            val parsed = language.compiler.parse(expression).ast
            val nodes = requireLanguage(language, parsed.expr, found)
            val checked = language.compiler.check(parsed).ast
            requireUniformLists(language, checked, nodes)
            return checked
        } catch (e: CelValidationException) {
            throw IllegalArgumentException("the expression does not compile: ${e.message}", e)
        }
    }

    /**
     * Every node under [root], the parser's tree, but those of a comparison [literals] has read, whose literals go into
     * [found], as each bool fact does with none. Refuses a node the language does not have, and a tree over [MAX_DEPTH], since the parser's own limit does
     * not count repeated unary operators.
     */
    private fun requireLanguage(
        language: Language,
        root: CelExpr,
        found: MutableMap<String, MutableSet<Any>>,
    ): List<CelExpr> {
        val nodes = mutableListOf<CelExpr>()
        var level = listOf(root)
        var depth = 0
        while (level.isNotEmpty()) {
            requireDepth(++depth)
            level =
                level.flatMap { expr ->
                    val compared = literals(language, expr)
                    if (compared != null) {
                        val (fact, values) = compared
                        // The operands, read here and not as nodes of their own, count as levels too.
                        val listed = expr.call().function() == IN && values.isNotEmpty()
                        val called = values.any { it.kind == Kind.CALL }
                        requireDepth(depth + 1 + (if (listed) 1 else 0) + if (called) 1 else 0)
                        val isSuffix = expr.call().function() == DNS_WITHIN
                        values.mapTo(found.getOrPut(fact) { HashSet() }) { literal ->
                            valueOf(fact, literal).let { if (isSuffix) "$WITHIN$it" else it }
                        }
                        emptyList()
                    } else {
                        val used = foreign(language, expr)
                        require(used == null) { "${language.noun} cannot use $used" }
                        nodes += expr
                        factOf(expr)?.let { found.getOrPut(it) { HashSet() } }
                        operands(expr)
                    }
                }
        }
        return nodes
    }

    private fun requireDepth(levels: Int) {
        require(levels <= MAX_DEPTH) { "the expression is over $MAX_DEPTH levels deep" }
    }

    /**
     * The fact that [expr] compares with literals, looks up in a list of them or, for the host, asks [DNS_WITHIN] about,
     * and those literals; null for any other. Refuses an order of anything but a number or a time.
     */
    private fun literals(
        language: Language,
        expr: CelExpr,
    ): Pair<String, List<CelExpr>>? {
        val call = expr.takeIf { it.kind == Kind.CALL }?.call()
        val args = call?.args().orEmpty()
        val fact = args.firstNotNullOfOrNull { arg -> factOf(arg)?.takeIf { it in COMPARED && it in language.facts } }
        val ordered = call?.function() in ORDER
        require(!ordered || (fact != null && fact !in STRINGS)) {
            val ordering = (NUMBERS + NOT_BEFORE).filter { it in language.facts }
            if (ordering.isEmpty()) {
                "${language.noun} cannot use <, <=, > or >="
            } else {
                "${language.noun} can use <, <=, > and >= only between $ordering and a literal"
            }
        }
        val values =
            when (call?.function()) {
                in EQUALITY, in ORDER -> args.filter(::isLiteral).takeIf { it.size == 1 }
                DNS_WITHIN -> args.drop(1).takeIf { isDnsWithin(expr) }
                IN -> args[1].takeIf { it.kind == Kind.LIST }?.list()?.elements()
                else -> null
            }
        return if (fact != null && values != null) fact to values else null
    }

    /** Whether [expr] is `dnsWithin(host.dns, <a constant>)`. */
    private fun isDnsWithin(expr: CelExpr): Boolean {
        val call = expr.call()
        val (host, suffix) = call.args().takeIf { it.size == 2 && !call.target().isPresent } ?: return false
        return factOf(host) == HOST_DNS && suffix.kind == Kind.CONSTANT
    }

    /** A constant, or `timestamp` of one. */
    private fun isLiteral(expr: CelExpr): Boolean = expr.kind == Kind.CONSTANT || timestamp(expr) != null

    /** The constant that [expr], a call of `timestamp`, is of; null for any other expression. */
    private fun timestamp(expr: CelExpr): CelConstant? {
        val call = expr.takeIf { it.kind == Kind.CALL }?.call()?.takeIf { it.function() == TIMESTAMP }
        val of = call?.takeUnless { it.target().isPresent }?.args()?.singleOrNull()
        return of?.takeIf { it.kind == Kind.CONSTANT }?.constant()
    }

    /** The dotted name of a selection from a plain name, a fact's or not; null for any other expression. */
    private fun factOf(expr: CelExpr): String? {
        val select = expr.takeIf { it.kind == Kind.SELECT }?.select()
        val from = select?.operand()?.takeIf { it.kind == Kind.IDENT }?.ident()
        return if (from != null) "${from.name()}.${select.field()}" else null
    }

    /** The value of [literal], which has the form of the [fact] beside it: a String, or a Long, a time in seconds since 1970. */
    private fun valueOf(
        fact: String,
        literal: CelExpr,
    ): Any =
        when (fact) {
            in NUMBERS -> {
                val constant = literal.takeIf { it.kind == Kind.CONSTANT }?.constant()
                val number = constant?.takeIf { it.kind == CelConstant.Kind.INT64_VALUE }?.int64Value()
                require(number != null && number >= 0) { "$fact can only be compared with whole numbers, 0 or more" }
                number
            }

            NOT_BEFORE -> {
                requireNotNull(timestamp(literal)?.let(::string)?.let(::seconds)) {
                    "$fact can only be compared with a time such as timestamp(\"2026-12-31T23:59:59Z\"), from 1970 on"
                }
            }

            else -> {
                val value = literal.takeIf { it.kind == Kind.CONSTANT }?.constant()?.let(::string)
                require(value != null) { "$fact can only be compared with string literals" }
                when (fact) {
                    KEY -> {
                        require(value in KEY_NAMES) { "$fact cannot be \"$value\", which is not one of $KEY_NAMES" }
                    }

                    // The rest of a name's form is the table's to check: only there would this one mean a suffix.
                    HOST_DNS -> {
                        require('*' !in value) {
                            "$fact cannot be \"$value\", which is not a DNS name: use $DNS_WITHIN($fact, \"example.com\")"
                        }
                    }

                    else -> {
                        require(HASH.matches(value)) {
                            "$fact cannot be \"$value\", which is not 64 lowercase hex digits"
                        }
                    }
                }
                value
            }
        }

    private fun string(constant: CelConstant): String? =
        constant.takeIf { it.kind == CelConstant.Kind.STRING_VALUE }?.stringValue()

    /** [text] in seconds since 1970; null for another form, a date that does not exist and one before 1970. */
    private fun seconds(text: String): Long? =
        try {
            text
                .takeIf(TIME::matches)
                ?.let { LocalDateTime.parse(it, TIME_FORMAT).toEpochSecond(ZoneOffset.UTC) }
                ?.takeIf { it >= 0 }
        } catch (_: DateTimeException) {
            null
        }

    /** What [expr] itself uses that the language does not have, or null; its [operands] are nodes of their own. */
    private fun foreign(
        language: Language,
        expr: CelExpr,
    ): String? =
        when (expr.kind) {
            Kind.CONSTANT -> {
                "a ${expr.constant().kind} literal that is not compared with a fact"
                    .takeIf { expr.constant().kind != CelConstant.Kind.BOOLEAN_VALUE }
            }

            Kind.SELECT -> {
                foreignSelection(language, expr)
            }

            Kind.IDENT -> {
                expr.ident().name()
            }

            Kind.CALL -> {
                when (val name = expr.call().function()) {
                    in OPERATORS -> null
                    DNS_WITHIN -> "$name but as $name($HOST_DNS, \"example.com\")"
                    else -> name
                }
            }

            Kind.LIST -> {
                null
            }

            else -> {
                "a ${expr.kind} expression"
            }
        }

    private fun foreignSelection(
        language: Language,
        expr: CelExpr,
    ): String? =
        when (val name = factOf(expr)) {
            null -> "a selection from an expression"
            !in language.facts -> "$name, which is not one of ${language.facts.keys}"
            in COMPARED -> "$name but directly beside a literal, or in a list of them"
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
        language: Language,
        checked: CelAbstractSyntaxTree,
        nodes: List<CelExpr>,
    ) {
        for (list in nodes.filter { it.kind == Kind.LIST }) {
            val types = operands(list).map { checked.getTypeOrThrow(it.id()) }.toSet()
            require(types.size <= 1) { "${language.noun} cannot use a list of mixed types" }
        }
    }
}
