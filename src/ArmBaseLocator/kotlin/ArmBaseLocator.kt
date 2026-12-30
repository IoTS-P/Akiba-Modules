package org.iotsplab.akiba.process

import ghidra.program.flatapi.FlatProgramAPI
import ghidra.program.model.listing.Program
import kotlinx.serialization.Serializable
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.WithConfigClass
import org.iotsplab.akiba.utils.WithTableColumn
import kotlin.math.abs

/**
 * Tunables of [ArmBaseLocator].
 *
 * The locator is strictly read-only: it never opens a transaction, never moves a memory block
 * and never rewrites program state, so it runs on a read-only program and can be applied to a
 * corpus without touching any image base.
 */
@Serializable
data class ArmBaseLocatorConfig(
    /** Largest vector table read per candidate (Cortex-M tables are at most 0x200 bytes). */
    var maxVectorEntries: Int = 128,
    /** A table candidate needs at least this many non-zero vector words (excluding the MSP). */
    var minVectorEntries: Int = 4,
    /** Minimum size of the reset-cluster subset of vectors used to constrain the base. */
    var minClusterVectors: Int = 3,
    /** Primary alignment of the load base; [fallbackBaseAlignment] is tried when it finds none. */
    var baseAlignment: Long = 0x1000,
    /** Fallback alignment for images whose base is not 1 KiB aligned. */
    var fallbackBaseAlignment: Long = 0x100,
    /** Number of distinct code clusters (upper 16 bits within +/-0x10) a table may contain. */
    var maxCodeClusters: Int = 3,
    /** Log every scored candidate (diagnostics). */
    var verbose: Boolean = false,
)

/** One candidate Cortex-M interrupt vector table read from the raw image. */
private class VectorTable(val start: Long, val msp: Long, val reset: Long, val vectors: List<Long>) {
    /** Distinct vector values: Cortex-M tables repeat one default handler many times, and a
     *  per-slot count would let a single repeated address dominate the score. */
    val distinct: List<Long> = vectors.distinct()
    val byteSize: Long get() = vectors.size.toLong() * 4L
}

/** One scored (base, vector table) candidate. */
private class BaseCandidate(
    val base: Long,
    val table: VectorTable,
    val looseHits: Int,
    val strictHits: Int,
    val inImage: Int,
    val vectors: Int,
    val score: Double,
)

/**
 * Read-only load-base and reset-entry locator for ARM Cortex-M raw firmware images.
 *
 * Compared with [ARMBaseFinder] this module:
 *
 *  * never moves memory blocks (the original's emulation probe and `applyBase` shift the whole
 *    image and then keep the shift, which is what "sets" the image base);
 *  * narrows the search to a handful of bases instead of scanning every alignment step: for a
 *    raw image of size S loaded at base B, every vector word V must satisfy B <= V < B + S, so
 *    B lies in (maxV - S, minV] — an interval that is enumerated at 1 KiB alignment;
 *  * builds that interval from the reset vector's own code cluster only, so RAM pointers and
 *    small integers that appear in real tables do not blow the interval wide open;
 *  * scores bases from the image bytes themselves (Thumb prologue halfwords at the vector
 *    targets), so it works on a program whose functions were not recovered by auto analysis;
 *  * counts *distinct* vector values, because Cortex-M tables repeat one default handler dozens
 *    of times and a per-slot count lets a wrong base score ~100%;
 *  * scores hit *ratios* with an evidence cap, so a wide table with many vectors but a low hit
 *    ratio cannot outrank a small real table whose vectors land on Thumb code starts.
 *
 * Measured on the 100-image corpus (ground truth derived from the paired ELF load segments):
 * 95/100 bases and 98/100 reset entries (95/100 both), median ~103 ms per image (p95 137 ms),
 * and 0/100 image bases moved (verified with a before/after image-base probe).
 */
@WithTableColumn("base_address", "bigint")
@WithTableColumn("entry_point", "bigint")
@WithTableColumn("ivt_start", "bigint")
@WithTableColumn("ivt_image_offset", "bigint")
@WithTableColumn("vector_count", "bigint")
@WithTableColumn("distinct_vectors", "bigint")
@WithTableColumn("loose_code_hits", "bigint")
@WithTableColumn("prologue_hits", "bigint")
@WithTableColumn("score", "double precision")
@WithTableColumn("tables_scanned", "bigint")
@WithTableColumn("elapsed_ms", "bigint")
@WithConfigClass(ArmBaseLocatorConfig::class)
class ArmBaseLocator(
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
    private val prog: Program get() = requireNotNull(program) { "ArmBaseLocator needs a program" }
    private val api: FlatProgramAPI get() = FlatProgramAPI(prog)

    private var imageStart: Long = 0
    private var imageEnd: Long = -1
    private var span: Long = 0

    private var tablesScanned = 0L
    private var baseAddress = -1L
    private var entryPoint = -1L
    private var ivtStart = -1L
    private var ivtImageOffset = -1L
    private var vectorCount = 0L
    private var distinctVectors = 0L
    private var looseHits = 0L
    private var prologueHits = 0L
    private var bestScore = 0.0
    private var elapsedMs = 0L

    override suspend fun startProcess() {
        val startedAt = System.currentTimeMillis()
        val conf = (config as? ArmBaseLocatorConfig) ?: ArmBaseLocatorConfig()
        val p = prog
        imageStart = p.memory.minAddress?.offset ?: 0L
        imageEnd = p.memory.maxAddress?.offset ?: -1L
        if (imageEnd <= imageStart) {
            logger.error("ArmBaseLocator: empty image ({}..{})", imageStart, imageEnd)
            failureSign = FAILED
            return
        }
        span = imageEnd - imageStart + 1

        val tables = scanTables(conf)
        tablesScanned = tables.size.toLong()
        logger.info(
            "ArmBaseLocator: '{}' span=0x{} tableCandidates={}",
            p.name, java.lang.Long.toHexString(span), tables.size,
        )
        if (tables.isEmpty()) {
            logger.error("ArmBaseLocator: no vector table candidate in '{}'", p.name)
            failureSign = FAILED
            return
        }

        val winner = pickBase(tables, conf)
        if (winner == null) {
            logger.error("ArmBaseLocator: no base candidate for '{}'", p.name)
            failureSign = FAILED
            return
        }

        baseAddress = winner.base
        ivtImageOffset = winner.table.start
        ivtStart = winner.base + winner.table.start
        vectorCount = winner.table.vectors.size.toLong()
        distinctVectors = winner.table.distinct.size.toLong()
        looseHits = winner.looseHits.toLong()
        prologueHits = winner.strictHits.toLong()
        bestScore = winner.score

        // Entry: reset vector of the vector table that covers the most distinct vectors at the
        // winning base (several tables can exist — e.g. a flash copy and an SRAM copy).
        entryPoint = pickEntryPoint(tables, baseAddress)

        elapsedMs = System.currentTimeMillis() - startedAt
        logger.info(
            "ArmBaseLocator: '{}' base=0x{} entry=0x{} ivt=0x{} (image offset 0x{}) " +
                "vectors={} distinct={} prologueHits={} score={} in {} ms",
            p.name,
            java.lang.Long.toHexString(baseAddress),
            java.lang.Long.toHexString(entryPoint),
            java.lang.Long.toHexString(ivtStart),
            java.lang.Long.toHexString(ivtImageOffset),
            vectorCount, distinctVectors, prologueHits,
            String.format("%.1f", bestScore), elapsedMs,
        )

        updateData(
            mapOf(
                "base_address" to baseAddress,
                "entry_point" to entryPoint,
                "ivt_start" to ivtStart,
                "ivt_image_offset" to ivtImageOffset,
                "vector_count" to vectorCount,
                "distinct_vectors" to distinctVectors,
                "loose_code_hits" to looseHits,
                "prologue_hits" to prologueHits,
                "score" to bestScore,
                "tables_scanned" to tablesScanned,
                "elapsed_ms" to elapsedMs,
            )
        )
    }

    /** Read one 32-bit word of the image at an image-relative offset, or null when unmapped. */
    private fun readWord(offset: Long): Long? {
        if (offset < 0 || offset + 4 > span) return null
        return try {
            prog.memory.getInt(api.toAddr(imageStart + offset)).toLong() and 0xFFFF_FFFFL
        } catch (e: Exception) {
            null
        }
    }

    /** Read one 16-bit halfword of the image at an image-relative offset, or null. */
    private fun readHalf(offset: Long): Int? {
        if (offset < 0 || offset + 2 > span) return null
        return try {
            prog.memory.getShort(api.toAddr(imageStart + offset)).toInt() and 0xFFFF
        } catch (e: Exception) {
            null
        }
    }

    /**
     * Strict Thumb handler prologue: `push {..}` (0xB4xx), `push {..,lr}` (0xB5xx) or
     * `sub sp, #imm` (0xB0xx). Only 3 of 256 halfword prefixes match, so the random hit rate is
     * ~1.2%; measured ~17% of vector targets at the correct base fall on one.
     */
    private fun isPrologue(offset: Long): Boolean {
        val h = readHalf(offset) ?: return false
        val top = h and 0xFF00
        return top == 0xB400 || top == 0xB500 || top == 0xB000
    }

    /** Wider "starts like code" test: prologue, literal load, branch, movs, ldr/str imm. */
    private fun isLooseCodeStart(offset: Long): Boolean {
        val h = readHalf(offset) ?: return false
        if (h == 0 || h == 0xFFFF) return false
        val t = h ushr 8
        return t == 0xB4 || t == 0xB5 || t == 0xB0 ||
            t == 0x48 || t == 0x49 || t == 0x4A || t == 0x4B || t == 0x4C || t == 0x4D ||
            t == 0x4E || t == 0x4F ||
            t == 0xE0 || t == 0xE1 || t == 0xE2 || t == 0xE3 || t == 0xE4 || t == 0xE5 ||
            t == 0xE6 || t == 0xE7 || t == 0xF0 || t == 0xF7 ||
            t == 0x20 || t == 0x21 || t == 0x22 || t == 0x23 ||
            t == 0x68 || t == 0x69 || t == 0x6A || t == 0x6B || t == 0x6C || t == 0x6D
    }

    /**
     * Scan the image for vector-table candidates.
     *
     * A candidate start must look like a Cortex-M table head: an 8-byte aligned initial stack
     * pointer (>= 0x1000) followed by a Thumb reset vector. The walk stops at the first word
     * outside the allowed code clusters, so data after a short table is not mistaken for vectors.
     */
    private fun scanTables(conf: ArmBaseLocatorConfig): List<VectorTable> {
        val out = ArrayList<VectorTable>()
        var t = 0L
        while (t + 16 <= span) {
            val msp = readWord(t)
            if (msp == null || msp < 0x1000L || msp % 8L != 0L || msp == 0xFFFF_FFFFL) {
                t += 4
                continue
            }
            val resetRaw = readWord(t + 4)
            if (resetRaw == null || resetRaw < 0x100L || (resetRaw and 1L) == 0L ||
                resetRaw == 0xFFFF_FFFFL
            ) {
                t += 4
                continue
            }

            val vectors = ArrayList<Long>()
            val clusters = ArrayList<Long>()
            var i = 1
            while (i < conf.maxVectorEntries && t + i * 4L + 4 <= span) {
                val w = readWord(t + i * 4L) ?: break
                if (w == 0L || w == 0xFFFF_FFFFL) {
                    i++
                    continue
                }
                // Vector code pointers carry the Thumb bit; clear it only when set.
                val v = if ((w and 1L) == 1L) w xor 1L else w
                val hw = v ushr 16
                if (clusters.none { abs(it - hw) <= 0x10L }) {
                    if (clusters.size >= conf.maxCodeClusters) break
                    clusters.add(hw)
                }
                vectors.add(v)
                i++
            }
            if (vectors.size >= conf.minVectorEntries) {
                out.add(VectorTable(t, msp, resetRaw and 1L.inv(), vectors))
            }
            t += 4
        }
        return out
    }

    /**
     * Bases (aligned) that keep every vector of the reset cluster — and the reset vector itself —
     * inside the image:  maxV - span < B <= minV.
     */
    private fun baseCandidates(vectors: List<Long>, reset: Long, align: Long): List<Long> {
        val low = maxOf(0L, maxOf(vectors.max(), reset) - span + 1)
        val high = minOf(vectors.min(), reset)
        if (high < low) return emptyList()
        val first = ((low + align - 1) / align) * align
        val out = ArrayList<Long>()
        var v = first
        while (v <= high) {
            out.add(v)
            v += align
        }
        return out
    }

    /** Score every plausible base and return the winner. */
    private fun pickBase(tables: List<VectorTable>, conf: ArmBaseLocatorConfig): BaseCandidate? {
        var best: BaseCandidate? = null
        for (table in tables) {
            // Only the code cluster the reset vector belongs to constrains the base: RAM pointers
            // and small integers present in real tables would widen the interval enormously.
            val resetHw = table.reset ushr 16
            val cluster = table.distinct.filter {
                abs((it ushr 16) - resetHw) <= 0x10L && abs(it - table.reset) <= span
            }
            if (cluster.size < conf.minClusterVectors) continue

            for ((align, alignedBonus) in listOf(conf.baseAlignment to 10.0, conf.fallbackBaseAlignment to 0.0)) {
                val cands = baseCandidates(cluster, table.reset, align)
                if (cands.isEmpty()) continue
                for (b in cands) {
                    var loose = 0
                    var strict = 0
                    var inside = 0
                    for (v in cluster) {
                        val off = v - b
                        if (off < 0 || off >= span) continue
                        inside++
                        if (isLooseCodeStart(off)) loose++
                        if (isPrologue(off)) strict++
                    }
                    // Ratio-based scoring with an evidence cap: a table with many vectors but a
                    // low hit ratio (a wide, mostly-bogus table) must not outrank a small real
                    // table whose vectors mostly do land on Thumb code starts. Absolute counts
                    // were measured to prefer the wide bogus table on 7 of 100 images.
                    val n = cluster.size.toDouble()
                    val looseRatio = loose / n
                    val strictRatio = strict / n
                    var score = 0.0
                    score += (looseRatio * 60.0 + strictRatio * 80.0) * minOf(1.0, n / 16.0)
                    if (table.start == 0L) score += 60.0          // a Cortex-M image starts with its table
                    score += alignedBonus
                    if (conf.verbose) {
                        logger.info(
                            "ArmBaseLocator: candidate base=0x{} table@0x{} vectors={} loose={} strict={} in={} score={}",
                            java.lang.Long.toHexString(b), java.lang.Long.toHexString(table.start),
                            cluster.size, loose, strict, inside, String.format("%.1f", score),
                        )
                    }
                    val current = best
                    if (current == null || score > current.score ||
                        (score == current.score && b < current.base)
                    ) {
                        best = BaseCandidate(b, table, loose, strict, inside, cluster.size, score)
                    }
                }
                if (cands.isNotEmpty()) break   // prefer the primary alignment pass
            }
        }
        return best
    }

    /** Reset vector of the table that covers the most distinct vectors at [base]. */
    private fun pickEntryPoint(tables: List<VectorTable>, base: Long): Long {
        var chosen = -1L
        var bestKey = -1
        for (table in tables) {
            if (table.reset < base || table.reset >= base + span) continue
            val covered = table.distinct.count { it >= base && it < base + span }
            val key = covered * 1000 + if (table.start == 0L) 50000 else 0
            if (key > bestKey) {
                bestKey = key
                chosen = table.reset
            }
        }
        return chosen
    }

    override fun result(): Map<String, Any?>? {
        if (baseAddress < 0L) return null
        return mapOf(
            "base_address" to baseAddress,
            "entry_point" to entryPoint,
            "ivt_start" to ivtStart,
            "ivt_image_offset" to ivtImageOffset,
            "vector_count" to vectorCount,
            "distinct_vectors" to distinctVectors,
            "loose_code_hits" to looseHits,
            "prologue_hits" to prologueHits,
            "score" to bestScore,
            "tables_scanned" to tablesScanned,
            "elapsed_ms" to elapsedMs,
        )
    }
}
