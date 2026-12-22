package org.iotsplab.akiba.process.structure

import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressOutOfBoundsException
import ghidra.program.model.listing.Program
import org.iotsplab.akiba.utils.function.allFunctionStarts
import java.util.*
import kotlin.math.max

/**
 * Scores candidate base addresses ("offsets") for a vector table.
 *
 * Function containment uses a local function-range index, so the matcher does not depend on
 * ProgramServer or another task having populated the ModuleContext.
 */
class BaseMatcher(
    private var ivt: ArmcmIVT?,
    functionStarts: TreeSet<Long>? = null,
    private val program: Program,
    private val overallSubMap: Map<Address, Set<Long>>? = null
) {
    private var functionStarts: TreeSet<Long> =
        functionStarts ?: TreeSet(program.allFunctionStarts().map { it.offset })
    private var addressMap = HashMap<Long, Int>()

    /** Function bodies of [program], for "which function contains this address" lookups. */
    private val functionRanges: List<Triple<Long, Long, Long>> = buildFunctionRanges(program)

    private val entries: List<Long>?
        get() = ivt?.entries?.values?.toList()

    private val ivtStart: Address?
        get() = ivt?.start

    fun setIvt(ivt: ArmcmIVT) {
        this.ivt = ivt
        updateAddressMap()
    }

    private fun updateAddressMap() {
        this.addressMap = getAddressMap() ?: return
    }

    private fun getAddressMap(): HashMap<Long, Int>? = getAddressMap(this.ivt ?: return null)

    private fun getAddressMap(ivt: ArmcmIVT): HashMap<Long, Int>? {
        val subMap = overallSubMap ?: return null
        val map = HashMap<Long, Int>()
        var a = ivt.start
        for (i in 0..<ivt.entrySize) {
            // A slot with no pre-computed sub-map (unmapped hole, or a differently aligned
            // walk) simply contributes nothing.
            val subs = subMap[a]
            if (subs != null) {
                for (entry in subs) {
                    map.putIfAbsent(entry, 0)
                    map[entry] = map[entry]!! + 1
                }
            }
            a = a.add(4)
        }
        return map
    }

    /** Entry point offset of the function whose body contains [address], or null. */
    private fun functionContaining(address: Long): Long? {
        var lo = 0
        var hi = functionRanges.size - 1
        while (lo <= hi) {
            val mid = (lo + hi) ushr 1
            val (start, end, entry) = functionRanges[mid]
            when {
                address < start -> hi = mid - 1
                address > end -> lo = mid + 1
                else -> return entry
            }
        }
        return null
    }

    private fun inAnyFunction(address: Long): Boolean = functionContaining(address) != null

    suspend fun matchPossibleResult(
        totalMatchThreshold: Int = BASE_MATCHER_DEFAULT_THRESHOLD,
        totalMatchRatioThreshold: Double = BASE_MATCHER_DEFAULT_MATCHED_RATIO_THRESHOLD,
        uniqueMatchThreshold: Int = BASE_MATCHER_DEFAULT_UNIQUE_THRESHOLD,
        scoreThreshold: Int = BASE_MATCHER_DEFAULT_SCORE_THRESHOLD,
        compulsoryAlignment: Int = BASE_MATCHER_FORCE_ALIGNMENT,
        inputIvt: ArmcmIVT? = null,
        memoryAddressBias: Int = 0
    ): TreeSet<BaseMatcherResult>? {
        val results = TreeSet { a: BaseMatcherResult, b: BaseMatcherResult -> -a.compareTo(b) }

        // O(n^2)
        // E.g: 0x8000100 is in inputIvt, there is a function starting at 0x100
        // offset = 0x100 - 0x8000100 = -0x8000000
        // 0x8000200 (one_entry) is also in inputIvt, test whether there is a function starting
        // at 0x200: one_entry + offset = 0x200.
        // If (one_entry + offset) triggers underflow, the value mustn't be a valid address.
        if (overallSubMap == null) {
            // Fill the hashmap when no pre-computed sub-map was supplied
            for (entry in entries ?: emptyList()) {
                for (funcStart in functionStarts) {
                    val offset = entry - funcStart
                    addressMap.putIfAbsent(offset, 0)
                    addressMap[offset] = addressMap[offset]!! + 1
                }
            }
        }

        val source: Map<Long, Int> = inputIvt?.let { getAddressMap(it) } ?: addressMap

        // Remove useless offsets — collected into a fresh list so the shared map is untouched.
        val candidates = source.entries
            .filter { it.value >= totalMatchThreshold }
            .filter { (it.key - memoryAddressBias) % compulsoryAlignment == 0.toLong() }
            .map { it.key }

        val activeIvt = inputIvt ?: ivt ?: return null
        val sortedEntries = activeIvt.entries.toList().sortedBy { it.first }.map { it.second }
        val msp = activeIvt.masterStackPointer

        for (offset in candidates) {
            val containMap: MutableMap<Long, Int> = TreeMap()
            val matched = ArrayList<Long>()
            var unmatchedCount = 0
            var score = 0
            var maxScore = 0
            var maxMatchedRatio = 0.0
            var punishment = 0
            // For the reward of matching reserved entries
            if (activeIvt.reservedEntriesEmpty) score += 75
            // For the reward of correct alignment of stack pointer
            if ((msp ?: 0L) % 0x1000L == 0L) score += 30

            var mspInFunction = false
            candidate@ for (ivtEntry in sortedEntries) {
                try {
                    val bias = ivtEntry - offset
                    // The master stack pointer cannot be inside a function: this offset is
                    // bogus, but only this one — skip the candidate, keep the rest.
                    if (ivtEntry == msp && inAnyFunction(bias)) {
                        mspInFunction = true
                        break@candidate
                    }
                    if (functionStarts.contains(bias)) {
                        matched.add(ivtEntry)
                        score += 2
                    } else {
                        val funcStart = functionContaining(bias)
                        if (funcStart != null) {
                            containMap[funcStart] = (containMap[funcStart] ?: 0) + 1
                            score += 2 - containMap[funcStart]!!
                            unmatchedCount++
                        } else {
                            score -= punishment++
                            unmatchedCount++
                        }
                    }
                } catch (ignored: AddressOutOfBoundsException) {
                    unmatchedCount++
                }
                maxScore = max(score.toDouble(), maxScore.toDouble()).toInt()
                // Start to calculate the matched ratio only when we got enough matches
                if (matched.size >= totalMatchThreshold)
                    maxMatchedRatio = max(
                        maxMatchedRatio,
                        matched.size.toDouble() / (matched.size + unmatchedCount)
                    )
            }
            if (mspInFunction) continue
            if (matched.distinct().size >= uniqueMatchThreshold && maxScore >= scoreThreshold &&
                maxMatchedRatio >= totalMatchRatioThreshold
            ) results.add(
                BaseMatcherResult(
                    offset, activeIvt.start, matched, maxScore, maxMatchedRatio,
                    activeIvt.entrySize * 4
                )
            )
        }

        return if (results.isEmpty()) null else results
    }

    companion object {
        const val BASE_MATCHER_DEFAULT_THRESHOLD: Int = 10
        const val BASE_MATCHER_DEFAULT_MATCHED_RATIO_THRESHOLD: Double = 0.7
        const val BASE_MATCHER_DEFAULT_UNIQUE_THRESHOLD: Int = 10
        const val BASE_MATCHER_DEFAULT_SCORE_THRESHOLD: Int = 5
        const val BASE_MATCHER_FORCE_ALIGNMENT: Int = 0x100

        /**
         * (body start, body end, entry point) for every function, sorted by body start so it
         * can be binary searched. Overlapping bodies are kept as-is; the search returns any
         * match, which is all the matcher needs.
         */
        private fun buildFunctionRanges(program: Program): List<Triple<Long, Long, Long>> {
            val ranges = ArrayList<Triple<Long, Long, Long>>()
            val it = program.functionManager.getFunctions(true)
            while (it.hasNext()) {
                val f = it.next()
                ranges.add(Triple(f.body.minAddress.offset, f.body.maxAddress.offset, f.entryPoint.offset))
            }
            ranges.sortBy { it.first }
            return ranges
        }
    }
}
