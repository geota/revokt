// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.testing

import dev.revokt.PathReason
import dev.revokt.PathStatus
import dev.revokt.RevoktTestingApi

/**
 * The expected Walk column of a walker fixture row (spec §9 "Walker fixtures"), the part of revokt's internal `Walk`
 * a row asserts. [kind] is the variant; [path] is `Found`'s one path as certificate labels, its leaf key the second
 * certificate's SPKI hash unless [leafKey] (lowercase hex) is given; [reason] is `NotFound`'s, the walker's
 * `NoIssuerReason` under its `PathReason` name. [unsupportedOids] is always compared; a null count is not, and
 * [maxVerifications] is an upper bound.
 *
 * A [RecordedFixture] carries it as a string, [render]'s fixed grammar, which [parse] reads back:
 *
 * ```
 * column  = head *(" " field)
 * head    = "Found" ["(" label *("→" label) ")"] / "NotFound(" reason ")" / "Budget"
 * field   = "leafKey=" 64hex / "unsupportedOids=[" oid *("," oid) "]" / "verifications=" n
 *         / "maxVerifications=" n / "candidatesExplored=" n
 * ```
 *
 * Fields appear at most once, in that order, `leafKey` only on `Found`, `unsupportedOids` only when not empty and with
 * its OIDs sorted; a label is any non-empty text without a space, comma, `→`, `(` or `)`. [parse] accepts exactly what
 * [render] writes, so a typo in a recorded string fails loudly instead of dropping a check.
 */
@RevoktTestingApi
public data class WalkColumn(
    val kind: Kind,
    val path: List<String>? = null,
    val leafKey: String? = null,
    val reason: PathReason? = null,
    val unsupportedOids: Set<String> = emptySet(),
    val verifications: Int? = null,
    val maxVerifications: Int? = null,
    val candidatesExplored: Int? = null,
) {
    init {
        require(kind == Kind.FOUND || path == null) { "only Found has a path" }
        require(kind == Kind.NOT_FOUND || reason == null) { "only NotFound has a reason" }
        require(kind == Kind.FOUND || leafKey == null) { "only Found has a leaf key" }
        require(kind != Kind.NOT_FOUND || reason?.status == PathStatus.NO_ISSUER) { "NotFound has a NO_ISSUER reason" }
        path?.let { p ->
            require(p.isNotEmpty()) { "a path has at least one certificate" }
            p.forEach { require(LABEL.matches(it)) { "label '$it' is empty or holds a space, comma, →, ( or )" } }
        }
        leafKey?.let { require(HEX_KEY.matches(it)) { "leafKey '$it' is not 64 lowercase hex digits" } }
        unsupportedOids.forEach { require(OID.matches(it)) { "'$it' is not a dotted OID" } }
        listOfNotNull(verifications, maxVerifications, candidatesExplored).forEach {
            require(it >= 0) { "a count is not negative, got $it" }
        }
    }

    @RevoktTestingApi
    public enum class Kind { FOUND, NOT_FOUND, BUDGET }

    /** This column in the grammar above. */
    public fun render(): String {
        val head =
            when (kind) {
                Kind.FOUND -> "Found" + (path?.joinToString(ARROW, "(", ")") ?: "")
                Kind.NOT_FOUND -> "NotFound($reason)"
                Kind.BUDGET -> "Budget"
            }
        val fields =
            listOfNotNull(
                leafKey?.let { "leafKey=$it" },
                unsupportedOids.takeIf { it.isNotEmpty() }?.sorted()?.joinToString(",", "unsupportedOids=[", "]"),
                verifications?.let { "verifications=$it" },
                maxVerifications?.let { "maxVerifications=$it" },
                candidatesExplored?.let { "candidatesExplored=$it" },
            )
        return (listOf(head) + fields).joinToString(" ")
    }

    @RevoktTestingApi
    public companion object {
        private const val ARROW = "→"
        private val LABEL = Regex("[^ ,→()]+")
        private val HEX_KEY = Regex("[0-9a-f]{64}")
        private val OID = Regex("[0-2](\\.(0|[1-9][0-9]*))+")
        private val HEAD = Regex("(Found|NotFound|Budget)(?:\\(([^()]*)\\))?")
        private val COUNT = Regex("0|[1-9][0-9]{0,8}")
        private val FIELDS =
            listOf("leafKey", "unsupportedOids", "verifications", "maxVerifications", "candidatesExplored")

        public fun found(path: List<FixtureCert>): WalkColumn = WalkColumn(Kind.FOUND, path.map { it.label })

        public fun notFound(reason: PathReason): WalkColumn = WalkColumn(Kind.NOT_FOUND, reason = reason)

        public fun budget(): WalkColumn = WalkColumn(Kind.BUDGET)

        /** The `PathStatus` [walk] implies with the fallback disabled: a row states its own when it differs. */
        public fun statusOf(walk: WalkColumn): PathStatus =
            when (walk.kind) {
                Kind.FOUND -> PathStatus.FOUND
                Kind.NOT_FOUND -> PathStatus.NO_ISSUER
                Kind.BUDGET -> PathStatus.PATH_BUDGET_EXCEEDED
            }

        /** The `PathReason` [walk] implies with the fallback disabled: a row states its own when it differs. */
        public fun reasonOf(walk: WalkColumn): PathReason? =
            when (walk.kind) {
                Kind.FOUND -> null
                Kind.NOT_FOUND -> walk.reason
                Kind.BUDGET -> PathReason.EXPLORATION_BUDGET
            }

        /** The column [text] writes; [IllegalArgumentException] unless [text] is exactly what [render] writes. */
        public fun parse(text: String): WalkColumn {
            val parts = text.split(' ')
            val head = requireNotNull(HEAD.matchEntire(parts[0])) { "'$text': bad head '${parts[0]}'" }
            val name = head.groupValues[1]
            val inner = head.groups[2]?.value
            val fields = LinkedHashMap<String, String>()
            for (part in parts.drop(1)) {
                val eq = part.indexOf('=')
                require(eq > 0) { "'$text': field '$part' is not key=value" }
                val key = part.substring(0, eq)
                require(key in FIELDS) { "'$text': unknown field '$key'" }
                require(fields.put(key, part.substring(eq + 1)) == null) { "'$text': field '$key' twice" }
            }
            require(fields.keys.toList() == FIELDS.filter { it in fields }) { "'$text': fields out of order" }
            val column =
                WalkColumn(
                    kind =
                        when (name) {
                            "Found" -> Kind.FOUND
                            "NotFound" -> Kind.NOT_FOUND
                            else -> Kind.BUDGET
                        },
                    path = inner?.takeIf { name == "Found" }?.split(ARROW),
                    reason =
                        inner?.takeIf { name == "NotFound" }?.let { r ->
                            requireNotNull(
                                PathReason.entries.firstOrNull {
                                    it.name == r &&
                                        it.status == PathStatus.NO_ISSUER
                                },
                            ) {
                                "'$text': unknown reason '$r'"
                            }
                        },
                    leafKey = fields["leafKey"],
                    unsupportedOids = fields["unsupportedOids"]?.let { oids(text, it) } ?: emptySet(),
                    verifications = fields["verifications"]?.let { count(text, it) },
                    maxVerifications = fields["maxVerifications"]?.let { count(text, it) },
                    candidatesExplored = fields["candidatesExplored"]?.let { count(text, it) },
                )
            require(name != "Budget" || inner == null) { "'$text': Budget has no argument" }
            require(column.render() == text) { "'$text' is not in canonical form '${column.render()}'" }
            return column
        }

        private fun oids(
            text: String,
            value: String,
        ): Set<String> {
            require(value.startsWith("[") && value.endsWith("]") && value.length > 2) {
                "'$text': unsupportedOids is not a non-empty [a,b] list"
            }
            return value.substring(1, value.length - 1).split(',').toSet()
        }

        private fun count(
            text: String,
            value: String,
        ): Int {
            require(COUNT.matches(value)) { "'$text': '$value' is not a count" }
            return value.toInt()
        }
    }
}
