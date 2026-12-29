// SPDX-FileCopyrightText: 2026 revokt contributors
// SPDX-License-Identifier: Apache-2.0

package dev.revokt.engine.policy

import dev.revokt.KeyAlgorithm
import dev.revokt.engine.json.JsonArray
import dev.revokt.engine.json.JsonBoolean
import dev.revokt.engine.json.JsonInteger
import dev.revokt.engine.json.JsonObject
import dev.revokt.engine.json.JsonString
import dev.revokt.engine.json.JsonValue

/**
 * The facts a table can depend on, in the order of its axes (spec §4.1 "The facts", §4.3), those of [CONDITION] or of [EXEMPTION]. For one whose values are names
 * [rank] gives the place of a name a group can list, by which names and groups are sorted, and null for any other text.
 * One whose values are whole numbers from 0 has a [last] one. A bool has neither.
 */
internal enum class Fact(
    val id: String,
    val rank: ((String) -> String?)? = null,
    val last: Long? = null,
) {
    /** `UNKNOWN` is no name a group can list: its group is the rest. */
    KEY("cert.key", { name ->
        KeyAlgorithm.entries
            .find { it.name == name && it != KeyAlgorithm.UNKNOWN }
            ?.let { ('a' + it.ordinal).toString() }
    }),
    IS_ISSUER("cert.isIssuer"),
    IS_SYSTEM("root.isSystem"),
    SPKI_SHA256("cert.spkiSha256", ::hash),
    RSA_BITS("cert.rsaBits", last = Long.MAX_VALUE),

    /** In seconds since 1970, up to the last one X.509 can write, 9999-12-31T23:59:59Z. */
    NOT_BEFORE("leaf.notBefore", last = 253_402_300_799),
    LIFETIME_SECONDS("leaf.lifetimeSeconds", last = Long.MAX_VALUE),
    ROOT_SPKI_SHA256("root.spkiSha256", ::hash),

    /** `*.corp.example` is every name within `corp.example`, that one included. */
    HOST_DNS("host.dns", { entry ->
        entry.takeIf {
            if (it.startsWith(WITHIN)) HostName.isSuffix(it.removePrefix(WITHIN)) else HostName.isName(it)
        }
    }),
    ROOT_CERT_SHA256("root.certSha256", ::hash),
    PLATFORM_ONLY("path.platformOnly"),
    ;

    val isBool: Boolean get() = rank == null && last == null

    companion object {
        /** What a distrust condition can ask. */
        val CONDITION: List<Fact> = entries - setOf(ROOT_CERT_SHA256, PLATFORM_ONLY)

        /** What a compiled exemption can ask. */
        val EXEMPTION: List<Fact> = listOf(HOST_DNS, ROOT_CERT_SHA256, PLATFORM_ONLY)
    }
}

private const val WITHIN = "*."

/** A hash as an expression writes it, which is also its place among others; null for any other text. */
private fun hash(text: String): String? = text.takeIf { it.length == 64 && it.all { c -> c in "0123456789abcdef" } }

/**
 * One fact the answers of a table depend on, with the groups of values that share theirs. Names have [groups], and the
 * ones no group lists are one more, the last. Numbers have [starts], the first of each range but the first range's, 0. A bool has
 * neither: false is its first group and true its second.
 */
internal data class Axis(
    val fact: Fact,
    val groups: List<List<String>>? = null,
    val starts: List<Long>? = null,
) {
    private val byName: Map<String, Int> =
        groups.orEmpty().flatMapIndexed { group, names -> names.map { it to group } }.toMap()

    /** How many groups there are, the rest and the first range included. */
    val size: Int = (groups ?: starts)?.let { it.size + 1 } ?: 2

    /** Every group. */
    val all: IntRange get() = 0 until size

    fun groupOf(name: String): Int = byName[name] ?: (size - 1)

    /** The group of the host [name]: of its own entry, else of the longest suffix it is within, else the rest. */
    fun groupOfHost(name: String): Int = byName[name] ?: groupWithin(HostName.suffixes(name))

    /** The group the values of the entry [name] would be in without it. */
    fun groupWithout(name: String): Int =
        when {
            fact != Fact.HOST_DNS -> size - 1
            name.startsWith(WITHIN) -> groupWithin(HostName.suffixes(name.removePrefix(WITHIN)).drop(1))
            else -> groupWithin(HostName.suffixes(name))
        }

    private fun groupWithin(suffixes: Sequence<String>): Int =
        suffixes.firstNotNullOfOrNull { byName[WITHIN + it] } ?: (size - 1)

    fun groupOf(value: Boolean): Int = if (value) 1 else 0

    /** The group of [value], or every group where it is not known. */
    fun <T : Any> tried(
        value: T?,
        group: (T) -> Int,
    ): Iterable<Int> = if (value == null) all else listOf(group(value))

    /** The range of [value], which is 0 or more. */
    fun groupOf(value: Long): Int = starts.orEmpty().count { it <= value }

    /** One value of [group]: a Boolean, a Long, or a name, which for the rest is one that no group can list. */
    fun valueIn(group: Int): Any =
        when {
            groups != null -> {
                groups.getOrNull(group)?.first() ?: if (fact == Fact.KEY) KeyAlgorithm.UNKNOWN.name else ""
            }

            starts != null -> {
                if (group == 0) 0L else starts[group - 1]
            }

            else -> {
                group == 1
            }
        }

    companion object {
        private fun requireHost(
            fact: Fact,
            entry: String,
        ) {
            val name = entry.removePrefix(WITHIN)
            require(HostName.isName(name)) {
                "${fact.id} cannot be compared with \"$name\", which is not a DNS name: lowercase ASCII labels, " +
                    "with no trailing dot, no port and no address"
            }
            require(name == entry || HostName.isSuffix(name)) {
                "dnsWithin takes at most ${HostName.MAX_SUFFIX} characters, since next to no name fits below a " +
                    "longer one: write ${fact.id} == \"$name\""
            }
        }

        /**
         * The axis of [fact] that tells apart all that an expression with these [literals] beside the fact can. Each algorithm
         * has a group once one is named, since `UNKNOWN`, which no group lists, can be the one. A bool has its two.
         */
        fun over(
            fact: Fact,
            literals: Set<Any>,
        ): Axis =
            when {
                fact == Fact.KEY && literals.isNotEmpty() -> {
                    Axis(fact, (KeyAlgorithm.entries - KeyAlgorithm.UNKNOWN).map { listOf(it.name) })
                }

                fact.rank != null -> {
                    if (fact == Fact.HOST_DNS) literals.forEach { requireHost(fact, it as String) }
                    Axis(fact, literals.map { it as String }.sorted().map(::listOf))
                }

                fact.last != null -> {
                    // Whatever the comparison, its answer changes at the literal or right after it.
                    val bounds = literals.flatMap { listOf(it as Long, it + 1) }
                    Axis(fact, starts = bounds.filter { it in 1..fact.last }.distinct().sorted())
                }

                else -> {
                    Axis(fact)
                }
            }
    }
}

/** Which of the combinations that were read answer true. */
internal enum class Answer { NONE, SOME, ALL }

/**
 * The answers of an expression over facts (spec §4.1 "The compiled form"): one for each combination of the groups of
 * [axes], the last axis changing fastest. Two tables with equal answers for every value are equal once each is
 * [smallest].
 */
internal class FactTable(
    val axes: List<Axis>,
    private val answers: BooleanArray,
) {
    init {
        require(answers.size.toLong() == combinations(axes)) { "the table's length does not fit its axes" }
    }

    /** What the table answers over every combination of the groups [tried] gives for each axis. */
    fun read(tried: (Axis) -> Iterable<Int>): Answer {
        val groups = axes.map(tried)
        var yes = false
        var no = false

        fun visit(
            axis: Int,
            at: Int,
        ) {
            if (axis == axes.size) {
                if (answers[at]) yes = true else no = true
                return
            }
            for (group in groups[axis]) {
                if (yes && no) return
                visit(axis + 1, at * axes[axis].size + group)
            }
        }
        visit(0, 0)
        return if (!yes) {
            Answer.NONE
        } else if (no) {
            Answer.SOME
        } else {
            Answer.ALL
        }
    }

    /**
     * The one table with these answers that has no group, name or axis to spare: groups whose answers are all equal are
     * one, neighbouring ones for ranges, a name that would be answered the same without its entry is not listed, and a
     * fact that changes nothing has no axis.
     */
    fun smallest(): FactTable {
        val merged = axes.indices.map(::merged)
        val kept = axes.indices.filter { merged[it].size > 1 }
        val small =
            kept.map { i ->
                val axis = axes[i]
                axis.copy(
                    groups = axis.groups?.let { merged[i].dropLast(1).map { it.names } },
                    starts = axis.starts?.let { starts -> merged[i].drop(1).map { starts[it.from - 1] } },
                )
            }
        val strides = strides()
        val out =
            BooleanArray(combinations(small).toInt()) { index ->
                var rest = index
                var at = 0
                for (k in kept.indices.reversed()) {
                    at += merged[kept[k]][rest % small[k].size].from * strides[kept[k]]
                    rest /= small[k].size
                }
                answers[at]
            }
        return FactTable(small, out)
    }

    /** A group of the smallest table, with the answers of the group [from] of this one, and the [names] it lists. */
    private class Merged(
        val from: Int,
        val names: List<String> = emptyList(),
    )

    /**
     * The groups that axis [i] needs: in the order of their names, the rest last. Ranges keep their order, and only
     * neighbours are together. Names are together if they share all their answers, but not with the rest: a host's entry can
     * answer as the rest does and be needed, below a suffix that does not.
     */
    private fun merged(i: Int): List<Merged> {
        val axis = axes[i]
        val stride = strides()[i]
        val written = List(axis.size) { StringBuilder(answers.size / axis.size) }
        for ((index, yes) in answers.withIndex()) written[index / stride % axis.size].append(if (yes) '1' else '0')
        val slices = written.map { it.toString() }
        if (axis.groups == null) return axis.all.filter { it == 0 || slices[it] != slices[it - 1] }.map { Merged(it) }
        val rank = checkNotNull(axis.fact.rank)
        return axis.groups
            .flatten()
            .filter { slices[axis.groupOf(it)] != slices[axis.groupWithout(it)] }
            .sortedBy(rank)
            .groupBy { slices[axis.groupOf(it)] }
            .values
            .map { Merged(axis.groupOf(it.first()), it) } + Merged(axis.size - 1)
    }

    /** How far apart two neighbouring groups of each axis are. */
    private fun strides(): List<Int> = axes.indices.map { i -> axes.drop(i + 1).fold(1) { n, axis -> n * axis.size } }

    /** Whether an answer for the key algorithm [name] changes with [fact] alone. */
    fun changesWith(
        fact: Fact,
        name: String,
    ): Boolean {
        val strides = strides()
        val on = axes.indexOfFirst { it.fact == fact }
        val key = axes.indexOfFirst { it.fact == Fact.KEY }

        fun group(
            index: Int,
            axis: Int,
        ) = index / strides[axis] % axes[axis].size
        return on >= 0 &&
            answers.indices.any { i ->
                (key < 0 || group(i, key) == axes[key].groupOf(name)) &&
                    answers[i] != answers[i - group(i, on) * strides[on]]
            }
    }

    /** The `axes` member of the compiled form. */
    fun axesJson(): String =
        axes.joinToString(",", "{", "}") { axis ->
            val groups =
                axis.groups?.joinToString(",", "[", "]") { names ->
                    names.joinToString(",", "[", "]") { "\"$it\"" }
                } ?: axis.starts?.joinToString(",", "[", "]")
            "\"${axis.fact.id}\":${groups ?: "[false,true]"}"
        }

    /** The answers as hex digits, the first in the highest bit of the first digit, and unused bits 0. */
    fun answersHex(): String =
        answers.asList().chunked(BITS).joinToString("") { bits ->
            bits
                .foldIndexed(0) { i, digit, bit -> if (bit) digit or (TOP_BIT shr i) else digit }
                .toString(HEX)
        }

    override fun equals(other: Any?): Boolean =
        other is FactTable && axes == other.axes && answers.contentEquals(other.answers)

    override fun hashCode(): Int = HASH_FACTOR * axes.hashCode() + answers.contentHashCode()

    companion object {
        /** The most combinations a table has, before and after [smallest]. */
        const val MAX_COMBINATIONS: Int = 16_384
        private const val BITS = 4
        private const val TOP_BIT = 8
        private const val HEX = 16
        private const val HASH_FACTOR = 31

        /** How many combinations [axes] have. Each has far fewer groups than would overflow the product. */
        private fun combinations(axes: List<Axis>): Long = axes.fold(1L) { n, axis -> n * axis.size }

        /** @throws IllegalArgumentException for more than [MAX_COMBINATIONS], naming the facts that cost most. */
        fun requireSize(axes: List<Axis>) {
            val n = combinations(axes)
            require(n <= MAX_COMBINATIONS) {
                "$n combinations, over $MAX_COMBINATIONS: " +
                    axes.sortedByDescending { it.size }.joinToString { "${it.fact.id} has ${it.size}" }
            }
        }

        /**
         * The smallest table of what [answer] says of each combination of values of [facts], by their ids. [literals] are those an
         * expression has beside each fact. A bool it uses has any or none there; one that is no key of it has no axis, and is
         * false in each combination.
         *
         * @throws IllegalArgumentException for more than [MAX_COMBINATIONS], before [answer] is asked.
         */
        fun over(
            facts: List<Fact>,
            literals: Map<String, Set<Any>>,
            answer: (Map<String, Any>) -> Boolean,
        ): FactTable {
            val unused = facts.filter { it.isBool && it.id !in literals }
            val axes = (facts - unused).map { Axis.over(it, literals[it.id].orEmpty()) }
            requireSize(axes)
            val answers =
                BooleanArray(combinations(axes).toInt()) { index ->
                    var rest = index
                    val values = HashMap<String, Any>(unused.associate { it.id to false })
                    for (axis in axes.asReversed()) {
                        values[axis.fact.id] = axis.valueIn(rest % axis.size)
                        rest /= axis.size
                    }
                    answer(values)
                }
            return FactTable(axes, answers).smallest()
        }

        /**
         * The table over [facts] of the compiled form's members [axes] and [answers], the latter named [name] in messages.
         *
         * @throws IllegalArgumentException for anything [axesJson] and [answersHex] of a [smallest] table do not write.
         */
        fun parse(
            facts: List<Fact>,
            axes: JsonValue?,
            answers: JsonValue?,
            name: String,
        ): FactTable {
            require(axes is JsonObject) { "axes is not an object" }
            val unknown = axes.keys.filter { id -> facts.none { it.id == id } }
            require(unknown.isEmpty()) { "axes names an unknown fact" }
            val read = facts.filter { it.id in axes.keys }.map { axis(it, axes[it.id]) }
            requireSize(read)
            require(answers is JsonString) { "$name is not a string" }
            val table = FactTable(read, bits(answers.value, combinations(read).toInt(), name))
            require(table.smallest() == table) { "the table is not the smallest one with its answers, in order" }
            return table
        }

        private fun axis(
            fact: Fact,
            value: JsonValue?,
        ): Axis {
            require(value is JsonArray) { "axes.${fact.id} is not an array" }
            if (fact.last != null) return Axis(fact, starts = starts(fact.id, value, fact.last))
            val rank = fact.rank
            if (rank == null) {
                require(value.items.map { (it as? JsonBoolean)?.value } == listOf(false, true)) {
                    "axes.${fact.id} is not [false,true]"
                }
                return Axis(fact)
            }
            val groups =
                value.items.map { group ->
                    require(group is JsonArray && group.size > 0) { "axes.${fact.id} has a group that lists nothing" }
                    group.items.map { item ->
                        val name = (item as? JsonString)?.value
                        require(name != null && rank(name) != null) { "axes.${fact.id} lists a value it cannot" }
                        name
                    }
                }
            val names = groups.flatten()
            require(names.toSet().size == names.size) { "axes.${fact.id} lists a value twice" }
            return Axis(fact, groups)
        }

        private fun starts(
            id: String,
            value: JsonArray,
            last: Long,
        ): List<Long> {
            val starts = value.items.map { (it as? JsonInteger)?.toLongOrNull() ?: 0 }
            require(starts.all { it in 1..last }) { "axes.$id lists a value it cannot" }
            require(starts.zipWithNext().all { (a, b) -> a < b }) { "axes.$id is not in order" }
            return starts
        }

        private fun bits(
            hex: String,
            size: Int,
            name: String,
        ): BooleanArray {
            require(hex.length == (size + BITS - 1) / BITS) { "$name does not have one bit for each combination" }
            require(hex.all { it in "0123456789abcdef" }) { "$name is not lowercase hex digits" }

            fun bit(i: Int) = hex[i / BITS].digitToInt(HEX) and (TOP_BIT shr i % BITS) != 0
            require((size until hex.length * BITS).none(::bit)) { "$name sets a bit that stands for nothing" }
            return BooleanArray(size, ::bit)
        }
    }
}
