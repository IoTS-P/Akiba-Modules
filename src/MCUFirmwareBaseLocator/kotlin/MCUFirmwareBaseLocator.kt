package org.iotsplab.akiba.process

import ghidra.program.model.listing.Program
import kotlinx.serialization.Serializable
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.WithConfigClass
import org.iotsplab.akiba.utils.WithTableColumn
import kotlin.math.abs

/**
 * Tunables of [MCUFirmwareBaseLocator].
 *
 * Every knob belongs to one strategy; all strategies read only the raw image bytes, so the
 * locator runs on programs of any language (including the DATA language Ghidra falls back to
 * for architectures it cannot decode) and never changes the program.
 */
@Serializable
data class MCUFirmwareBaseLocatorConfig(
    /** Strategy switch: ARM Cortex-M interrupt-vector-table base/entry search. */
    var enableArmIvt: Boolean = true,
    /** Strategy switch: ESP-style image header (magic 0xE9, extended header marker 0xEE). */
    var enableEspHeader: Boolean = true,
    /** Strategy switch: string-address-reference base search (improved StringBaseFinder). */
    var enableStringBase: Boolean = true,
    /** Strategy switch: pointer-value cluster interval base search. */
    var enablePointerBase: Boolean = true,
    /** Minimum length of a printable ASCII string used by the string strategy. */
    var minStringLength: Int = 6,
    /** Minimum number of strings before the string strategy is attempted. */
    var minStringBaseCount: Int = 8,
    /** Minimum fraction of strings that must be referenced for the string base to be accepted. */
    var minStringMatchRatio: Double = 0.08,
    /** Minimum loose code-start ratio for an ARM vector-table candidate to be believed. */
    var minLooseRatioForArm: Double = 0.5,
    /**
     * Weight of the "vector target is a defined function start" signal in the ARM scoring.
     *
     * Measured on 75 ARM images whose programs were content-enriched with FunctionFinder +
     * StringAdder (functions 27775 -> 58505): the ratio of vector targets landing on a defined
     * function start rises from ~5.6% to 10.8% at the truth base and is discriminating
     * (10.8% at truth vs 3.3% at truth+0x1000 and 1.6% at truth-0x1000). Feeding it into the
     * score nevertheless *lowers* accuracy — base 72/75 at weight 0 vs 72/71/72/71 and entry
     * 67/71 vs 66/66/63/56 at weights 15/30/60/120 — because it reshuffles which vector table
     * is credited with the base and therefore which reset vector is reported as the entry.
     *
     * The term therefore defaults to 0 (off). It stays configurable for experiments where a
     * different entry-selection rule is paired with it. On unanalyzed raw images the function
     * set is empty anyway, so the term is a no-op there.
     */
    var functionStartWeight: Double = 0.0,
    /** Largest vector table read per candidate (Cortex-M tables are at most 0x200 bytes). */
    var maxVectorEntries: Int = 128,
    /** How many pointer-value clusters are explored. */
    var maxPointerClusters: Int = 6,
    /** Primary alignment of a base candidate. */
    var baseAlignment: Long = 0x1000,
    /** Fallback alignment when the primary one yields no candidate. */
    var fallbackAlignment: Long = 0x100,
    /** Log every strategy result (diagnostics). */
    var verbose: Boolean = false,
)

/** One candidate interrupt vector table read from the raw image. */
private class IvTable(val start: Int, val msp: Long, val reset: Long, val vectors: List<Long>) {
    /** Distinct vector values: Cortex-M tables repeat one default handler many times. */
    val distinct: List<Long> = vectors.distinct()
}

/** Outcome of one strategy: a located base, and the entry point when the strategy knows it. */
private class Located(
    val base: Long,
    val entry: Long,
    val method: String,
    val confidence: Double,
    val detail: String,
)

/**
 * Architecture-agnostic load-base and entry-point locator for raw MCU firmware images.
 *
 * The module chains several independent, byte-level strategies instead of relying on Ghidra's
 * language detection, because firmware dumps of architectures Ghidra cannot decode are loaded
 * as `DATA` and never disassemble:
 *
 *  1. **ESP image header** — images starting with `0xE9` and the `0xEE` extended-header marker
 *     carry the entry address at offset 4 and a segment table at offset 24 (segment load
 *     addresses + sizes). Covers Xtensa and RISC-V ESP-family images whose Ghidra language is
 *     missing or wrong.
 *  2. **ARM Cortex-M vector table** — the cluster/interval search validated on the first
 *     100-image corpus: reset-cluster vectors bound the base into `(maxV-S, minV]`, candidates
 *     are enumerated at 1 KiB alignment and scored by how many vector targets land on a Thumb
 *     prologue halfword (push / push{lr} / sub sp). A candidate is only believed when the loose
 *     code-start ratio clears [MCUFirmwareBaseLocatorConfig.minLooseRatioForArm], which keeps
 *     non-ARM images from being forced into a vector-table answer.
 *  3. **String address references** — the StringBaseFinder idea, rebuilt without the decompiler:
 *     printable strings are scanned straight out of the image, pointer-like words are
 *     subtracted from the string offsets, and the winning offset is confirmed by how many
 *     string offsets are really pointed at when the image is loaded at that base.
 *  4. **Pointer value clusters** — pointer words are grouped by their top byte, and each group
 *     votes for the base interval `(max-S, minV]` that keeps its values inside the image;
 *     candidates are ranked by the in-bounds ratio.
 *  5. **Generic entry heuristics** — when no strategy produced an entry, a pointer-like word in
 *     the first 512 bytes that lands inside the image is used, and failing that the image start
 *     itself is reported when the first bytes look like code (this is what a link-time-zero
 *     entry such as a TC32 `TLNK` image or a PRU firmware expects).
 *
 * Nothing is written: no transaction, no memory move, no symbol or comment edit. The result is
 * a finding, not a mutation.
 */
@WithTableColumn("base_address", "bigint")
@WithTableColumn("entry_point", "bigint")
@WithTableColumn("method", "text")
@WithTableColumn("confidence", "double precision")
@WithTableColumn("image_size", "bigint")
@WithTableColumn("strings", "bigint")
@WithTableColumn("pointers", "bigint")
@WithTableColumn("vector_count", "bigint")
@WithTableColumn("elapsed_ms", "bigint")
@WithConfigClass(MCUFirmwareBaseLocatorConfig::class)
class MCUFirmwareBaseLocator(
    id: Int,
    program: Program?,
    consoleLogLevel: Level = Level.INFO,
    fileLogLevel: Level = Level.INFO,
    tableName: String? = null,
) : AkibaModule(
    id = id,
    program = program,
    consoleLogLevel = consoleLogLevel,
    fileLogLevel = fileLogLevel,
    tableName = tableName,
) {
    private val prog: Program get() = requireNotNull(program) { "MCUFirmwareBaseLocator needs a program" }

    /** The whole image, indexed by offset from the image start. */
    private var bytes: ByteArray = ByteArray(0)
    private var imageStart: Long = 0
    private var span: Long = 0

    /** Offsets of the program's defined function starts (empty on an unanalyzed raw image). */
    private val functionStarts: HashSet<Long> = HashSet()

    // Result fields.
    private var baseAddress = -1L
    private var entryPoint = -1L
    private var method = ""
    private var confidence = 0.0
    private var stringCount = 0
    private var pointerCount = 0
    private var vectorCount = 0
    private var elapsedMs = 0L

    override suspend fun startProcess() {
        val startedAt = System.currentTimeMillis()
        val conf = (config as? MCUFirmwareBaseLocatorConfig) ?: MCUFirmwareBaseLocatorConfig()
        if (!readImage()) {
            logger.error("MCUFirmwareBaseLocator: program '{}' has no memory image", prog.name)
            failureSign = FAILED
            return
        }

        // Defined function starts, as offsets from the image start. Empty on a raw image that
        // was never analyzed, which disables the function-start scoring term automatically.
        runCatching {
            val it = prog.functionManager.getFunctions(true)
            while (it.hasNext()) {
                val f = it.next()
                val off = f.entryPoint.offset - imageStart
                if (off >= 0 && off < span) functionStarts.add(off)
            }
        }

        val candidates = ArrayList<Located>()
        if (conf.verbose) {
            logger.info(
                "MCUFirmwareBaseLocator: '{}' image size=0x{} functionStarts={}",
                prog.name, java.lang.Long.toHexString(span), functionStarts.size,
            )
        }

        if (conf.enableEspHeader) espHeaderStrategy()?.let { candidates.add(it) }
        if (conf.enableArmIvt) armIvtStrategy(conf)?.let { candidates.add(it) }
        if (conf.enableStringBase) stringBaseStrategy(conf)?.let { candidates.add(it) }
        if (conf.enablePointerBase) pointerBaseStrategy(conf)?.let { candidates.add(it) }

        candidates.forEach { c ->
            if (conf.verbose) {
                logger.info(
                    "MCUFirmwareBaseLocator: candidate method={} base=0x{} entry=0x{} confidence={} {}",
                    c.method, java.lang.Long.toHexString(c.base), java.lang.Long.toHexString(c.entry),
                    String.format("%.3f", c.confidence), c.detail,
                )
            }
        }

        // A raw dump with no vector table, no image header and no usable pointer evidence is a
        // link-time-zero image (the usual shape of the TC32 / PRU dumps in this corpus), so it
        // gets a lowest-priority candidate instead of failing the run.
        if (candidates.isEmpty()) {
            candidates.add(
                Located(0L, -1L, "fallback-zero", 0.05, "no structure found; assumed link-time-zero image")
            )
        }

        // Strategy priority beats raw confidence: the ESP header and the ARM vector table read
        // the address out of a structure, while the string and pointer rules only infer it.
        // Within one strategy the confidence decides.
        val priority = mapOf(
            "esp-header" to 4,
            "arm-ivt" to 3,
            "string-pointer" to 2,
            "pointer-cluster" to 1,
            "fallback-zero" to 0,
        )
        val winner = candidates.maxWithOrNull(
            compareBy<Located> { priority[it.method] ?: 0 }.thenBy { it.confidence }
        )
        if (winner == null) {
            logger.error("MCUFirmwareBaseLocator: no base candidate for '{}'", prog.name)
            failureSign = FAILED
            return
        }

        baseAddress = winner.base
        method = winner.method
        confidence = winner.confidence
        entryPoint = if (winner.entry >= 0L) winner.entry else genericEntry(baseAddress)

        elapsedMs = System.currentTimeMillis() - startedAt
        logger.info(
            "MCUFirmwareBaseLocator: '{}' base=0x{} entry=0x{} method={} confidence={} size=0x{} in {} ms",
            prog.name, java.lang.Long.toHexString(baseAddress),
            if (entryPoint < 0L) "none" else java.lang.Long.toHexString(entryPoint),
            method, String.format("%.3f", confidence), java.lang.Long.toHexString(span), elapsedMs,
        )

        updateData(
            mapOf(
                "base_address" to baseAddress,
                "entry_point" to entryPoint,
                "method" to method,
                "confidence" to confidence,
                "image_size" to span,
                "strings" to stringCount.toLong(),
                "pointers" to pointerCount.toLong(),
                "vector_count" to vectorCount.toLong(),
                "elapsed_ms" to elapsedMs,
            )
        )
    }

    /** Copy the program's memory image into [bytes], indexed by offset from the image start. */
    private fun readImage(): Boolean {
        val mem = prog.memory
        val start = mem.minAddress ?: return false
        val end = mem.maxAddress ?: return false
        val size = (end.offset - start.offset + 1)
        if (size <= 0 || size > Int.MAX_VALUE) return false
        imageStart = start.offset
        span = size
        bytes = ByteArray(size.toInt())
        // Raw images are one contiguous block, but iterate blocks so a gap does not fail the read.
        for (block in mem.blocks) {
            val off = block.start.offset - imageStart
            if (off < 0 || off >= span) continue
            val len = minOf(block.size, span - off).toInt()
            if (len <= 0) continue
            runCatching { mem.getBytes(block.start, bytes, off.toInt(), len) }
        }
        return true
    }

    // ---------------------------------------------------------------- byte helpers

    private fun u16(o: Int): Int = (bytes[o].toInt() and 0xFF) or ((bytes[o + 1].toInt() and 0xFF) shl 8)

    private fun u32(o: Int): Long =
        (bytes[o].toLong() and 0xFF) or
            ((bytes[o + 1].toLong() and 0xFF) shl 8) or
            ((bytes[o + 2].toLong() and 0xFF) shl 16) or
            ((bytes[o + 3].toLong() and 0xFF) shl 24)

    /** First halfword of a Thumb handler: push {..}, push {..,lr}, sub sp. */
    private fun isPrologueHalfword(o: Long): Boolean {
        if (o < 0 || o + 2 > span) return false
        val top = u16(o.toInt()) and 0xFF00
        return top == 0xB400 || top == 0xB500 || top == 0xB000
    }

    /** Wider Thumb code-start test: prologue, literal load, branch, movs, indexed load. */
    private fun isLooseCodeStart(o: Long): Boolean {
        if (o < 0 || o + 2 > span) return false
        val h = u16(o.toInt())
        if (h == 0 || h == 0xFFFF) return false
        return when (h ushr 8) {
            0xB4, 0xB5, 0xB0,
            0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F,
            0xE0, 0xE1, 0xE2, 0xE3, 0xE4, 0xE5, 0xE6, 0xE7,
            0xF0, 0xF7,
            0x20, 0x21, 0x22, 0x23,
            0x68, 0x69, 0x6A, 0x6B, 0x6C, 0x6D -> true
            else -> false
        }
    }

    // ---------------------------------------------------------------- strategy: ESP header

    private fun espHeaderStrategy(): Located? {
        if (bytes.size < 0x40) return null
        if ((bytes[0].toInt() and 0xFF) != 0xE9) return null
        if ((bytes[8].toInt() and 0xFF) != 0xEE) return null
        val segCount = bytes[1].toInt() and 0x0F
        if (segCount !in 1..16) return null
        val entry = u32(4)
        if (entry == 0L) return null
        val tableOff = 24
        if (tableOff + segCount * 8 > bytes.size) return null

        // Such an image is a container of several segments (flash code, rodata, data), each with
        // its own load address; there is no single "address of byte 0" to recover from the
        // header. What is well defined is the load base of the segments: report the load address
        // of the segment that contains the entry point, or the lowest load address when the entry
        // does not sit inside a listed segment.
        val segs = ArrayList<LongArray>() // [loadAddr, size]
        for (i in 0 until segCount) {
            val loadAddr = u32(tableOff + i * 8)
            val size = u32(tableOff + i * 8 + 4)
            if (loadAddr != 0L && size > 0L) segs.add(longArrayOf(loadAddr, size))
        }
        if (segs.isEmpty()) {
            // Even without a usable segment table the entry address is still trustworthy.
            return Located(0L, entry, "esp-header", 0.55, "entry from header, no segment base")
        }
        val entrySeg = segs.firstOrNull { entry >= it[0] && entry < it[0] + it[1] }
        // A merged multi-segment image has no single load base; report the load address of the
        // segment that holds the entry point (or the lowest segment), and say so in the detail.
        val bestBase = entrySeg?.get(0) ?: segs.minOf { it[0] }
        val segSummary = segs.joinToString(",") { "0x${java.lang.Long.toHexString(it[0])}+0x${java.lang.Long.toHexString(it[1])}" }
        return Located(
            bestBase, entry, "esp-header", 0.9,
            "segments=$segCount entrySeg=${entrySeg != null} segs=[$segSummary]",
        )
    }

    // ---------------------------------------------------------------- strategy: ARM vector table

    private fun armIvtStrategy(conf: MCUFirmwareBaseLocatorConfig): Located? {
        if (span < 0x100) return null
        val tables = scanIvTables(conf)
        if (tables.isEmpty()) return null

        // String/pointer corroboration: at a believable base, the image's own string offsets are
        // actually pointed at by words in the image. This is the evidence that rejects the
        // fx20-style bogus base (0xf8c4xxxx) a vector table wrongly suggests.
        val strings = if (conf.enableStringBase) scanStrings(conf.minStringLength) else emptyList()
        val ptrSet: HashSet<Long>? = if (strings.size >= conf.minStringBaseCount) {
            val ps = pointerWords()
            HashSet<Long>(ps.size * 2 + 16).also { set -> for (p in ps) set.add(p) }
        } else null

        var best: Located? = null
        var bestScore = Double.NEGATIVE_INFINITY
        for (table in tables) {
            // Only the code cluster of the reset vector constrains the base: RAM pointers and
            // small integers present in real tables would widen the interval enormously.
            val resetHw = table.reset ushr 16
            val cluster = table.distinct.filter {
                abs((it ushr 16) - resetHw) <= 0x10L && abs(it - table.reset) <= span
            }
            if (cluster.size < 3) continue

            for ((align, alignedBonus) in listOf(conf.baseAlignment to 10.0, conf.fallbackAlignment to 0.0)) {
                val cands = intervalBases(cluster, align)
                if (cands.isEmpty()) continue
                for (b in cands) {
                    var loose = 0
                    var strict = 0
                    var inside = 0
                    var onFunction = 0
                    for (v in cluster) {
                        val off = v - b
                        if (off < 0 || off >= span) continue
                        inside++
                        if (isLooseCodeStart(off)) loose++
                        if (isPrologueHalfword(off)) strict++
                        if (functionStarts.contains(off)) onFunction++
                    }
                    val n = cluster.size.toDouble()
                    val looseRatio = loose / n
                    val strictRatio = strict / n
                    // Ratio-based scoring with an evidence cap (validated on the 100-image ARM
                    // corpus: 95/100 bases, 98/100 reset entries).
                    var score = (looseRatio * 60.0 + strictRatio * 80.0) * minOf(1.0, n / 16.0)
                    if (table.start == 0) score += 60.0     // a Cortex-M image starts with its table
                    score += alignedBonus
                    if (looseRatio < conf.minLooseRatioForArm) continue
                    // Function-start corroboration: when the program has been analyzed (or enriched),
                    // a correct base makes the vector words land on defined function entries.
                    // Measured on enriched ARM copies: 10.8% of vectors hit a function start at
                    // the truth base, versus 5.6% before enrichment. Programs with no functions
                    // (raw DATA images) leave this term at 0 and the score is unchanged.
                    if (functionStarts.isNotEmpty()) {
                        score += onFunction.toDouble() / n * conf.functionStartWeight
                    }
                    // String corroboration at this base: a base that makes the image's own string
                    // offsets actually referenced is far more likely to be the link address.
                    var strRatio = 0.0
                    if (ptrSet != null) {
                        var sh = 0
                        for (s in strings) if (ptrSet.contains(b + s)) sh++
                        strRatio = sh.toDouble() / strings.size
                        score += strRatio * 120.0
                    }
                    val detail = "table@0x${table.start.toString(16)} loose=$loose/$cluster.size " +
                        "strict=$strict inside=$inside"
                    // Higher score wins; equal scores prefer the smaller base. Confidence is
                    // reported as the loose hit ratio (0..1) so strategies can be compared.
                    if (score > bestScore ||
                        (score == bestScore && best != null && b < best!!.base)
                    ) {
                        bestScore = score
                        best = Located(b, table.reset, "arm-ivt", looseRatio.coerceAtMost(1.0), detail)
                        vectorCount = table.distinct.size
                    }
                }
                if (cands.isNotEmpty()) break
            }
        }
        if (best == null) return null
        // Entry stays the reset vector of the table that won the base scoring. A separate
        // "table covering the most vectors" vote was measured to be worse on this corpus
        // (entry accuracy 92 -> 80): images that carry both a flash table and a relocated SRAM
        // copy have their live table selected by the score, not by raw vector count.
        if (conf.verbose) {
            logger.info(
                "MCUFirmwareBaseLocator: arm-ivt base=0x{} entry=0x{} confidence={}",
                java.lang.Long.toHexString(best.base),
                java.lang.Long.toHexString(best.entry), best.confidence,
            )
        }
        return best
    }

    private fun scanIvTables(conf: MCUFirmwareBaseLocatorConfig): List<IvTable> {
        val out = ArrayList<IvTable>()
        var t = 0
        while (t + 16 <= bytes.size) {
            val msp = u32(t)
            if (msp < 0x1000L || msp % 8L != 0L || msp == 0xFFFF_FFFFL) { t += 4; continue }
            val resetRaw = u32(t + 4)
            if (resetRaw < 0x100L || (resetRaw and 1L) == 0L || resetRaw == 0xFFFF_FFFFL) { t += 4; continue }

            val vectors = ArrayList<Long>()
            val clusters = ArrayList<Long>()
            var i = 1
            while (i < conf.maxVectorEntries && t + i * 4 + 4 <= bytes.size) {
                val w = u32(t + i * 4)
                if (w == 0L || w == 0xFFFF_FFFFL) { i++; continue }
                val v = if ((w and 1L) == 1L) w xor 1L else w
                val hw = v ushr 16
                if (clusters.none { abs(it - hw) <= 0x10L }) {
                    if (clusters.size >= 3) break
                    clusters.add(hw)
                }
                vectors.add(v)
                i++
            }
            if (vectors.size >= 4) out.add(IvTable(t, msp, resetRaw and 1L.inv(), vectors))
            t += 4
        }
        if (out.isEmpty()) return out
        // Containment dedupe: every 4-byte offset inside a real table can start its own "table"
        // (word0 may still look like an SP, word1 like a Thumb pointer). Keep the widest table of
        // each region, otherwise a later, larger decoy table wins the coverage vote for the entry
        // point (measured: zephyr images picked a bogus reset vector without this filter).
        out.sortWith(compareBy({ it.start }, { -it.vectors.size }))
        val kept = ArrayList<IvTable>()
        for (table in out) {
            val last = kept.lastOrNull()
            val lastEnd = if (last == null) -1 else last.start + last.vectors.size * 4
            if (last != null && table.start < lastEnd && table.vectors.size <= last.vectors.size) continue
            kept.add(table)
        }
        return kept
    }

    /** Aligned bases in `(maxV - S, minV]` — the bases that keep [vectors] inside the image. */
    private fun intervalBases(vectors: List<Long>, align: Long): List<Long> {
        if (vectors.isEmpty()) return emptyList()
        val low = maxOf(0L, vectors.max() - span + 1)
        val high = vectors.min()
        if (high < low) return emptyList()
        val first = ((low + align - 1) / align) * align
        val out = ArrayList<Long>()
        var v = first
        while (v <= high) { out.add(v); v += align }
        return out
    }

    // ---------------------------------------------------------------- strategy: string references

    private fun stringBaseStrategy(conf: MCUFirmwareBaseLocatorConfig): Located? {
        val strings = scanStrings(conf.minStringLength)
        stringCount = strings.size
        if (strings.size < conf.minStringBaseCount) return null
        val ptrs = pointerWords()
        pointerCount = ptrs.size
        if (ptrs.isEmpty()) return null
        val ptrSet = HashSet<Long>(ptrs.size * 2 + 16)
        for (p in ptrs) ptrSet.add(p)

        // Subtraction histogram: ptr - stringOffset = candidate base.
        val sSample = if (strings.size > 300) strings.shuffled().take(300) else strings
        val pSample = if (ptrs.size > 900) ptrs.shuffled().take(900) else ptrs
        val hist = HashMap<Long, Int>()
        for (s in sSample) for (p in pSample) {
            val d = p - s
            if (d >= 0) hist[d] = (hist[d] ?: 0) + 1
        }
        val tops = hist.entries.sortedByDescending { it.value }.take(40).map { it.key }
        var bestBase = -1L
        var bestMatched = -1
        for (d in tops) {
            var m = 0
            for (s in strings) if (ptrSet.contains(s + d)) m++
            if (m > bestMatched) { bestMatched = m; bestBase = d }
        }
        if (bestBase < 0 || bestMatched < 3) return null
        val ratio = bestMatched.toDouble() / strings.size
        if (ratio < conf.minStringMatchRatio) return null
        return Located(
            bestBase, -1L, "string-pointer", minOf(0.85, ratio * 2.0),
            "strings=${strings.size} matched=$bestMatched ratio=${String.format("%.3f", ratio)}",
        )
    }

    /** Printable ASCII strings (>= [minLen] chars, NUL terminated) as image offsets. */
    private fun scanStrings(minLen: Int): List<Long> {
        val out = ArrayList<Long>()
        var i = 0
        val n = bytes.size
        while (i < n) {
            var j = i
            while (j < n) {
                val c = bytes[j].toInt() and 0xFF
                if (c < 0x20 || c > 0x7E) break
                j++
            }
            if (j - i >= minLen && j < n && bytes[j].toInt() == 0) out.add(i.toLong())
            i = if (j > i) j + 1 else i + 1
        }
        return out
    }

    /** 4-byte aligned words that could be an absolute address of a 32-bit target. */
    private fun pointerWords(): List<Long> {
        val out = ArrayList<Long>(bytes.size / 8)
        var i = 0
        while (i + 4 <= bytes.size) {
            val v = u32(i)
            if (v >= 0x100L && v < 0xFFFF_F000L) out.add(v)
            i += 4
        }
        return out
    }

    // ---------------------------------------------------------------- strategy: pointer clusters

    private fun pointerBaseStrategy(conf: MCUFirmwareBaseLocatorConfig): Located? {
        val ptrs = pointerWords()
        if (ptrs.size < 16) return null
        if (pointerCount == 0) pointerCount = ptrs.size

        // Group by the top byte: different address domains (flash, SRAM, peripherals) separate.
        val groups = HashMap<Long, MutableList<Long>>()
        for (p in ptrs) groups.getOrPut(p ushr 24) { mutableListOf() }.add(p)
        val clusters = groups.values.sortedByDescending { it.size }.take(conf.maxPointerClusters)

        var best: Located? = null
        for (cl in clusters) {
            if (cl.size < 16) continue
            val low = maxOf(0L, cl.max() - span + 1)
            val high = cl.min()
            var cands = alignedIn(low, high, conf.baseAlignment)
            if (cands.isEmpty()) cands = alignedIn(low, high, conf.fallbackAlignment)
            for (b in cands) {
                var inb = 0
                for (p in cl) {
                    val t = p - b
                    if (t >= 0 && t < span) inb++
                }
                val ratio = inb.toDouble() / cl.size
                val c = ratio * 0.6
                if (best == null || c > best!!.confidence) {
                    best = Located(
                        b, -1L, "pointer-cluster", c,
                        "cluster=${cl.size} inBounds=$inb ratio=${String.format("%.3f", ratio)}",
                    )
                }
            }
        }
        return best
    }

    private fun alignedIn(low: Long, high: Long, align: Long): List<Long> {
        if (high < low) return emptyList()
        val first = ((low + align - 1) / align) * align
        val out = ArrayList<Long>()
        var v = first
        while (v <= high) { out.add(v); v += align }
        return out
    }

    // ---------------------------------------------------------------- generic entry

    /**
     * Entry heuristic used when no strategy reported one.
     *
     * A pointer-like word inside the first 512 bytes that lands inside the image is the most
     * common way a firmware header records its start vector (beyond the ESP format handled
     * explicitly). Otherwise, an image whose first bytes are not padding or text is assumed to
     * start with code, which is what link-time-zero entry points look like.
     */
    private fun genericEntry(base: Long): Long {
        val limit = minOf(0x200, maxOf(0, bytes.size - 4))
        var i = 0
        while (i <= limit) {
            val w = u32(i)
            // ARM Thumb code pointers carry bit 0 as an interworking marker: the address itself is
            // the cleared value, so reading the bytes at the raw word would be off by one.
            val addr = if ((w and 1L) == 1L) w xor 1L else w
            val off = addr - base
            if (off >= 4 && off + 4 <= span && looksLikeCode(off)) return addr
            i += 4
        }
        if (looksLikeCode(0)) return base
        return -1L
    }

    /** Rough "these bytes are not padding and not text" test for a candidate code offset. */
    private fun looksLikeCode(off: Long): Boolean {
        if (off < 0 || off + 4 > span) return false
        val o = off.toInt()
        val b0 = bytes[o].toInt() and 0xFF
        val b1 = bytes[o + 1].toInt() and 0xFF
        val b2 = bytes[o + 2].toInt() and 0xFF
        val b3 = bytes[o + 3].toInt() and 0xFF
        if (b0 == 0 && b1 == 0 && b2 == 0 && b3 == 0) return false
        if (b0 == 0xFF && b1 == 0xFF && b2 == 0xFF && b3 == 0xFF) return false
        // printable ASCII runs are data, not code
        fun printable(v: Int) = v in 0x20..0x7E
        if (printable(b0) && printable(b1) && printable(b2) && printable(b3)) return false
        return true
    }

    override fun result(): Map<String, Any?>? {
        if (baseAddress < 0L) return null
        return mapOf(
            "base_address" to baseAddress,
            "entry_point" to entryPoint,
            "method" to method,
            "confidence" to confidence,
            "image_size" to span,
            "strings" to stringCount.toLong(),
            "pointers" to pointerCount.toLong(),
            "vector_count" to vectorCount.toLong(),
            "elapsed_ms" to elapsedMs,
        )
    }
}
