package org.iotsplab.akiba.process

import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.program.disassemble.Disassembler
import ghidra.program.flatapi.FlatProgramAPI
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressSet
import ghidra.program.model.listing.Program
import ghidra.program.model.mem.MemoryAccessException
import ghidra.program.model.pcode.PcodeOp
import kotlinx.serialization.Serializable
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.WithConfigClass
import org.iotsplab.akiba.utils.WithTableColumn
import org.iotsplab.akiba.utils.assembly.AsmCodeClearer
import org.iotsplab.akiba.utils.function.allFunctionStarts
import org.iotsplab.akiba.utils.function.defaultFunctionEpilogueMatcher

/** Tunables of [FunctionFinder]. */
@Serializable
data class FunctionFinderConfig(
    /** Decode call sites from the image bytes where a decoder exists (Thumb BL/BLX/B.W today). */
    var scanCallSites: Boolean = true,
    /**
     * Collect call targets from instructions Ghidra has already disassembled: a direct call is
     * the last pcode op `CALL` with an Address first operand (the framework's `isDirectCall`
     * test). Architecture independent, so it covers RISC-V / Xtensa / AArch64 where no
     * byte-level decoder exists.
     */
    var scanInstructionCalls: Boolean = true,
    /** Count unconditional branch targets as candidates (tail calls). */
    var includeBranchTargets: Boolean = true,
    /** Restore dead-loop handlers (`b .`) where an encoding table exists (Thumb today). */
    var restoreDeadLoops: Boolean = true,
    /** Require a function-shaped prologue before trying a gap candidate (off = any non-zero). */
    var prologuePrefilter: Boolean = false,
    /** Run the gap scan a second time after the batched analysis. */
    var secondGapPass: Boolean = true,
    /** Gap scan step override; 0 = use the language's reported instruction alignment. */
    var alignmentOverride: Int = 0,
    /** Log per-candidate detail at debug level. */
    var verbose: Boolean = false,
)

/**
 * Architecture-agnostic function recovery for raw firmware images.
 *
 * The skeleton of the earlier optimised Thumb finder (gap scan over the free space between known functions,
 * one batched analysis at the end, pcode-level epilogue test) has no architecture dependency;
 * the parts that do sit behind an [IsaProfile] chosen from the program's language:
 *
 * | step             | architecture dependency                                        |
 * |------------------|----------------------------------------------------------------|
 * | gap scan step    | language instruction alignment (Thumb 2, RISC-V 2, AArch64 4, Xtensa 1) |
 * | call-site decode | Thumb BL/BLX/B.W (implemented); other ISAs are skipped          |
 * | dead-loop scan   | Thumb `b .` / `b.w .` (implemented); other ISAs are skipped     |
 * | epilogue test    | none — `isGenericJump` tests the last pcode opcode, not a mnemonic |
 *
 * Only **initialized** memory blocks are scanned and only their intersection with a gap is
 * walked: a RISC-V program carries an uninitialized `csr@0x0+0x4000` block from the language
 * definition, and walking it would flood the scan with non-code addresses. `program.imageBase`
 * is NOT the load address here — for a raw re-import it stays 0 while the image sits at the
 * requested base (measured on 11 copies: blocks at 0x41ff8000, 0x400b0000, 0x82000000 …
 * with imageBase 0x0), so the scan works from `memory.minAddress` / block starts instead.
 *
 * ARM note: an `ARM:` language serves both ARM and Thumb code through a TMode context
 * register, so a byte-level Thumb decoder may only run when the firmware really is Thumb. That
 * is decided from the vector table (`isThumbFirmware`). ARM-mode call decoding is not
 * implemented and is therefore skipped rather than guessed.
 *
 * Read/write: creates functions and code units. Run with `writable()` on a copy.
 */
@WithTableColumn("language", "text")
@WithTableColumn("isa", "text")
@WithTableColumn("functions_before", "bigint")
@WithTableColumn("functions_after", "bigint")
@WithTableColumn("alignment", "bigint")
@WithTableColumn("call_sites", "bigint")
@WithTableColumn("inst_call_sites", "bigint")
@WithTableColumn("prologue_candidates", "bigint")
@WithTableColumn("created_by_call", "bigint")
@WithTableColumn("created_in_gap", "bigint")
@WithTableColumn("removed_by_epilogue", "bigint")
@WithTableColumn("dead_loops", "bigint")
@WithTableColumn("call_skipped_existing", "bigint")
@WithTableColumn("call_out_of_range", "bigint")
@WithTableColumn("call_no_function", "bigint")
@WithTableColumn("call_misaligned", "bigint")
@WithTableColumn("inst_snapshots", "text")
@WithTableColumn("elapsed_ms", "bigint")
@WithConfigClass(FunctionFinderConfig::class)
class FunctionFinder(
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
    private val prog: Program get() = requireNotNull(program) { "FunctionFinder needs a program" }
    private val api = FlatProgramAPI(prog)

    private var language = ""
    private var isa = "generic"
    private var functionsBefore = 0L
    private var functionsAfter = 0L
    private var alignment = 2L
    private var callSites = 0L
    private var instCallSites = 0L
    private var prologueCandidates = 0L
    private var createdByCall = 0L
    private var callSkippedExisting = 0L
    private var callOutOfRange = 0L
    private var callNoFunction = 0L
    private var callMisaligned = 0L
    private var instSnapshots = ""
    private var createdInGap = 0L
    private var removedByEpilogue = 0L
    private var deadLoops = 0L
    private var elapsedMs = 0L

    private val starts = HashSet<Long>()
    private var disassembler: Disassembler? = null

    /** Initialized memory ranges as [start, endInclusive] pairs; rebuilt once per run. */
    private var blockRanges: List<LongArray> = emptyList()

    /** Instruction count right now (same iteration `AnalysisStateProbe` uses). */
    private fun countInstructions(): Long {
        var n = 0L
        val it = prog.listing.getInstructions(true)
        while (it.hasNext()) { it.next(); n++ }
        return n
    }

    /** Append a labelled instruction-count snapshot, to attribute a net instruction loss. */
    private fun snap(label: String) {
        val n = countInstructions()
        instSnapshots = if (instSnapshots.isEmpty()) "$label=$n" else "$instSnapshots,$label=$n"
    }

    override suspend fun startProcess() {
        val t0 = System.currentTimeMillis()
        val conf = (config as? FunctionFinderConfig) ?: FunctionFinderConfig()
        val aam = AutoAnalysisManager.getAnalysisManager(prog)
        language = prog.languageID.idAsString
        functionsBefore = prog.functionManager.functionCount.toLong()

        blockRanges = prog.memory.blocks
            .filter { it.isInitialized && it.size > 0 }
            .map { longArrayOf(it.start.offset, it.end.offset) }
            .sortedBy { it[0] }

        // The step is what the language itself reports; Xtensa reports 1 (24-bit instructions
        // can start on any byte), RISC-V 2, AArch64 4.
        val langAlign = runCatching { prog.language.instructionAlignment }.getOrDefault(2)
        alignment = if (conf.alignmentOverride > 0) conf.alignmentOverride.toLong()
        else langAlign.coerceAtLeast(1).toLong()

        runCatching { aam.initializeOptions() }

        val profile = isaProfile()
        isa = profile.name
        snap("start")

        if (conf.scanCallSites && profile.decodeCalls != null) {
            val targets = profile.decodeCalls.invoke(conf)
            callSites = targets.size.toLong()
            for (t in targets) createFunctionAt(t, conf, fromCall = true)
        }

        snap("afterDecode")

        if (conf.restoreDeadLoops && profile.thumbDeadLoops) restoreDeadLoops(conf)

        snap("afterDeadLoops")

        scanAllGaps(conf)

        snap("afterGapPass1")

        runCatching {
            aam.startAnalysis(taskGlobalMonitor)
            aam.waitForAnalysis(null, taskGlobalMonitor)
            aam.cancelQueuedTasks()
        }
        snap("afterBatchAnalysis")
        // The original analysed after every created function, so each round discovered more code
        // and the next gap pass saw a smaller free space. One batched pass loses that cascade; a
        // second gap pass afterwards recovers most of it (measured for Thumb: see TODO.md §7).
        if (conf.secondGapPass) scanAllGaps(conf)

        snap("afterGapPass2")

        // Call targets taken from code Ghidra has already disassembled. This needs no encoding
        // knowledge, so it is the only call-site source for RISC-V / Xtensa / AArch64.
        //
        // It runs AFTER the gap scan and the batched analysis on purpose: measured on the 11
        // non-ARM copies with 1.4, it created 0 functions when run before the analysis (the
        // targets were still undefined bytes, so Disassembler could lay nothing down) and 109
        // functions when run after it. See TODO.md §8.4.
        if (conf.scanInstructionCalls) {
            val targets = collectInstructionCallTargets()
            instCallSites = targets.size.toLong()
            for (t in targets) createFunctionAt(t, conf, fromCall = true)
        }

        snap("afterInstCalls")

        refreshStarts()
        functionsAfter = prog.functionManager.functionCount.toLong()
        elapsedMs = System.currentTimeMillis() - t0
        logger.info(
            "FunctionFinder: '{}' lang={} isa={} align={} functions {} -> {} " +
                "(decoded call sites {}, instruction call sites {}, prologue cand {}, created by " +
                "call {}, in gap {}, removed {}, dead loops {}) in {} ms",
            prog.name, language, isa, alignment, functionsBefore, functionsAfter, callSites,
            instCallSites, prologueCandidates, createdByCall, createdInGap, removedByEpilogue,
            deadLoops, elapsedMs,
        )
        updateData(
            mapOf(
                "language" to language,
                "isa" to isa,
                "functions_before" to functionsBefore,
                "functions_after" to functionsAfter,
                "alignment" to alignment,
                "call_sites" to callSites,
                "inst_call_sites" to instCallSites,
                "prologue_candidates" to prologueCandidates,
                "created_by_call" to createdByCall,
                "created_in_gap" to createdInGap,
                "removed_by_epilogue" to removedByEpilogue,
                "dead_loops" to deadLoops,
                "call_skipped_existing" to callSkippedExisting,
                "call_out_of_range" to callOutOfRange,
                "call_no_function" to callNoFunction,
                "call_misaligned" to callMisaligned,
                "inst_snapshots" to instSnapshots,
                "elapsed_ms" to elapsedMs,
            )
        )
    }

    // ------------------------------------------------------------------ ISA profile

    /** Which architecture-specific steps are available for this language. */
    private class IsaProfile(
        val name: String,
        /** Byte-level call-site decoder, or null when this ISA has none yet. */
        val decodeCalls: ((FunctionFinderConfig) -> LinkedHashSet<Long>)?,
        /** Dead-loop encodings known (Thumb `b .` / `b.w .`). */
        val thumbDeadLoops: Boolean,
    )

    /**
     * Pick the ISA plugin from the language id. Everything else in this module is architecture
     * independent, so this is the only place where a language name is looked at.
     */
    private fun isaProfile(): IsaProfile {
        val id = language.uppercase()
        return when {
            id.startsWith("ARM:") && isThumbFirmware() ->
                IsaProfile("arm-thumb", { c -> decodeThumbCallTargets(c) }, thumbDeadLoops = true)
            // ARM state: no decoder yet (the Thumb encodings would be wrong), so the instruction
            // level call scan is the only call source.
            id.startsWith("ARM:") ->
                IsaProfile("arm32", null, thumbDeadLoops = false)
            id.startsWith("RISCV:") ->
                IsaProfile("riscv32", { c -> decodeRiscvCallTargets(c) }, thumbDeadLoops = false)
            id.startsWith("AARCH64:") ->
                IsaProfile("aarch64", { c -> decodeAarch64CallTargets(c) }, thumbDeadLoops = false)
            else -> IsaProfile("generic", null, thumbDeadLoops = false)
        }
    }

    /**
     * True when an ARM program is Thumb code.
     *
     * A language id alone cannot tell ARM from Thumb — `ARM:LE:32:v8` serves both through the
     * TMode context register — so the vector table decides: entry 0 is the initial SP (a RAM
     * pointer, even), entries 1..N are exception/reset vectors and are code pointers, which carry
     * the Thumb bit in bit 0. Majority rule: at least two odd entries and more odd than even.
     *
     * The targets are NOT required to fall inside the image: on these raw copies the image is
     * loaded at base 0 while the vector values still read 0x0800xxxx (measured: this range check
     * rejected 47 of 75 Thumb firmwares and cost ~2400 functions in the ARM regression).
     */
    private fun isThumbFirmware(): Boolean {
        val range = initializedRange() ?: return false
        val o = range.first and 3L.inv()
        var odd = 0
        var even = 0
        for (i in 0 until 16) {
            val a = o + i * 4L
            if (a + 4 > range.second) break
            val w = word(a)
            if (w < 0L) break
            if (i == 0) continue          // initial SP, not a code pointer
            if ((w and 1L) == 1L) odd++ else if (w != 0L) even++
        }
        return odd >= 2 && odd > even
    }

    // ------------------------------------------------------------------ address helpers

    /** [min, max] of the initialized blocks, or null when the image has none. */
    private fun initializedRange(): Pair<Long, Long>? {
        if (blockRanges.isEmpty()) return null
        return blockRanges.first()[0] to blockRanges.last()[1]
    }

    private fun refreshStarts() {
        starts.clear()
        for (a in prog.allFunctionStarts()) starts.add(a.offset)
    }

    private fun functionEnd(startOffset: Long): Long? {
        val f = prog.listing.getFunctionAt(api.toAddr(startOffset)) ?: return null
        return f.body.maxAddress.offset + 1
    }

    private fun halfword(o: Long): Int = try {
        prog.memory.getShort(api.toAddr(o)).toInt() and 0xFFFF
    } catch (_: MemoryAccessException) {
        -1
    }

    private fun word(o: Long): Long = try {
        prog.memory.getInt(api.toAddr(o)).toLong() and 0xFFFF_FFFFL
    } catch (_: MemoryAccessException) {
        -1L
    }

    // ------------------------------------------------------------------ gap scan

    private fun scanAllGaps(conf: FunctionFinderConfig) {
        refreshStarts()
        val sorted = starts.sorted()
        val range = initializedRange() ?: return
        if (sorted.isEmpty()) {
            digGap(range.first, range.second + 1, conf)
            return
        }
        digGap(range.first, sorted.first(), conf)
        for (i in 0 until sorted.size - 1) {
            val prevEnd = functionEnd(sorted[i]) ?: continue
            if (prevEnd >= sorted[i + 1]) continue      // overlapping function bodies
            digGap(prevEnd, sorted[i + 1], conf)
        }
        val lastEnd = functionEnd(sorted.last()) ?: return
        digGap(lastEnd, range.second + 1, conf)
    }

    /** Walk [from, until) restricted to initialized blocks, one intersection at a time. */
    private fun digGap(from: Long, until: Long, conf: FunctionFinderConfig) {
        for (b in blockRanges) {
            val lo = maxOf(from, b[0])
            val hi = minOf(until - 1, b[1])
            if (lo > hi) continue
            digRange(lo, hi + 1, conf)
        }
    }

    /** Try function candidates in [from, until), stepping by the language alignment. */
    private fun digRange(from: Long, until: Long, conf: FunctionFinderConfig) {
        val step = alignment
        var o = from - (from % step)
        while (o < until) {
            val addr = api.toAddr(o)
            val inst = prog.listing.getInstructionContaining(addr)
            if (inst != null) {
                o = inst.maxAddress.offset + 1
                continue
            }
            if (prog.listing.getFunctionContaining(addr) != null) { o += step; continue }
            // Skip fill: 0x00 padding and 0xFF erase fill. Byte-wise on purpose: Xtensa reports
            // alignment 1, so a halfword read at an odd address would throw.
            // Skip zero fill, exactly like the Thumb-only version (which skipped hw == 0).
            // Read byte-wise because Xtensa reports alignment 1: a halfword read at an odd
            // address would throw and abort the whole gap.
            val b0 = byteAt(o)
            if (b0 < 0) break
            if (b0 == 0 && (step < 2 || byteAt(o + 1) == 0)) { o += step; continue }
            prologueCandidates++
            // Next instruction that ALREADY exists at or after the candidate. It is the limit for
            // the cleanup below: `AsmCodeClearer` otherwise walks the instruction chain up to
            // the first hole (default limit program.maxAddress) and wipes pre-existing code that
            // happens to be contiguous with the code the failed candidate laid down (measured on
            // RISC-V: 5699 / 10408 / 17735 instructions lost, all during the gap passes).
            val boundary = nextExistingInstruction(addr)
            if (disassembleAt(addr, conf, verifyEpilogue = true, clearLimit = boundary)) {
                createdInGap++
                starts.add(o)
                val f = prog.listing.getFunctionAt(addr)
                if (f != null) { o = f.body.maxAddress.offset + 1; continue }
            } else {
                // Speculative candidate that turned out not to be a function: undo only the code
                // this candidate itself laid down (up to the pre-existing boundary).
                clearCandidateCode(addr, boundary)
            }
            o += step
        }
    }

    // ------------------------------------------------------------------ creation

    private fun createFunctionAt(rawTarget: Long, conf: FunctionFinderConfig,
                                 fromCall: Boolean): Boolean {
        // Call targets carry the ISA's inter-working bit (Thumb bit 0) in their low bit; Ghidra
        // addresses the instruction itself, so drop it.
        val offset = rawTarget and 1L.inv()
        val range = initializedRange() ?: return false
        if (offset < range.first || offset > range.second) { if (fromCall) callOutOfRange++; return false }
        val addr = api.toAddr(offset)
        if (prog.listing.getFunctionContaining(addr) != null) {
            if (fromCall) callSkippedExisting++
            return false
        }
        // A decoded target that lands in the MIDDLE of an existing instruction is a decoder
        // false positive — the byte scan matches JAL/C.JAL/BL patterns that are really
        // immediates or data. Disassembling there would clear the overlapping instruction and
        // destroy code auto analysis had already recovered (measured on RISC-V in 1.6: three
        // copies lost 5699 / 4027 / 17735 instructions that way, on 911 / 2843 / N decoded
        // targets, while instruction counts on ARM and AArch64 only grew).
        val cont = prog.listing.getInstructionContaining(addr)
        if (cont != null && cont.address != addr) {
            if (fromCall) callMisaligned++
            return false
        }
        // A decoded call target is trusted and skips the epilogue filter, exactly as in the
        // original module (`digFunctionByDirectCall` only disassembles).
        if (!disassembleAt(addr, conf, verifyEpilogue = false)) {
            if (fromCall) callNoFunction++
            return false
        }
        if (fromCall) createdByCall++ else createdInGap++
        starts.add(offset)
        return true
    }

    /**
     * Disassemble at [addr] and make sure a function exists there.
     *
     * One `Disassembler` is reused for the whole run. The restricted address set must span the
     * whole image: with a single-address set and flow following off only one instruction is laid
     * down, the body then has no epilogue and the check rejects everything.
     */
    /** First instruction that exists at or after [addr] (the candidate itself has none yet). */
    private fun nextExistingInstruction(addr: Address): Address? {
        val it = prog.listing.getInstructions(addr, true)
        while (it.hasNext()) {
            val inst = it.next()
            if (inst.address.offset > addr.offset) return inst.address
        }
        return null
    }

    /** Clear code at [addr], stopping at [limit] so pre-existing code stays intact. */
    private fun clearCandidateCode(addr: Address, limit: Address?) {
        if (limit != null) AsmCodeClearer(prog).clearCodeStartsWith(addr, limit)
        else AsmCodeClearer(prog).clearCodeStartsWith(addr)
    }

    private fun disassembleAt(addr: Address, conf: FunctionFinderConfig,
                              verifyEpilogue: Boolean, clearLimit: Address? = null): Boolean {
        val dis = disassembler
            ?: Disassembler.getDisassembler(prog, taskGlobalMonitor, null).also { disassembler = it }
        val range = initializedRange() ?: return false
        runCatching {
            dis.disassemble(addr, AddressSet(api.toAddr(range.first), api.toAddr(range.second)), true)
        }
        if (prog.listing.getFunctionContaining(addr) == null) {
            runCatching { api.createFunction(addr, null) }
        }
        val f = prog.listing.getFunctionContaining(addr)
        if (f == null) {
            if (conf.verbose) logger.debug("FunctionFinder: no function at 0x{}", java.lang.Long.toHexString(addr.offset))
            return false
        }
        // Gap candidates are speculative, so the pcode-level epilogue test runs here; it is
        // architecture independent (`isGenericJump` looks at the last pcode opcode).
        if (verifyEpilogue && !defaultFunctionEpilogueMatcher.test(f)) {
            prog.listing.removeFunction(addr)
            clearCandidateCode(addr, clearLimit)
            removedByEpilogue++
            return false
        }
        return true
    }

    // ------------------------------------------------------------------ instruction calls

    /**
     * Collect direct-call targets from the instructions already in the listing.
     *
     * A direct call is the last pcode op `PcodeOp.CALL` whose first operand is an [Address] —
     * the framework's `isDirectCall` test, which is architecture independent. The target set is
     * deduplicated and later created without the epilogue filter, the same way the decoded Thumb
     * call targets are handled.
     */
    private fun collectInstructionCallTargets(): LinkedHashSet<Long> {
        val out = LinkedHashSet<Long>()
        val range = initializedRange()
        val it = prog.listing.getInstructions(true)
        while (it.hasNext()) {
            val inst = it.next()
            val pcs = inst.pcode
            if (pcs.isEmpty()) continue
            if (pcs.last().opcode != PcodeOp.CALL) continue
            val target = inst.getOpObjects(0).firstOrNull() as? Address ?: continue
            if (range != null && (target.offset < range.first || target.offset > range.second)) continue
            out.add(target.offset)
        }
        return out
    }

    // ------------------------------------------------------------------ RISC-V decoder

    /**
     * RISC-V call targets straight from the bytes, with no disassembly.
     *
     * Decoded forms:
     *  - `JAL` (32-bit, opcode 0x6F): rd = x1/x5 (calls) or x0 (jump, only when branch targets
     *    are wanted). The 21-bit offset is imm[20|10:1|11|19:12], sign-extended from bit 20.
     *  - `C.JAL` (16-bit compressed, quadrant 01 / funct3 001, RV32 only): the 11-bit offset is
     *    imm[11\)[4\]9:8\]10\]6\]7\]3:1\]5\] in a scattered bit layout; calibrated against Ghidra
     *    (0x2055 at 0x41ffc6d4 -> imm 0xA4 -> 0x41ffc778).
     *  - `C.J` (funct3 101) is the compressed unconditional jump and is treated like a tail call.
     */
    private fun decodeRiscvCallTargets(conf: FunctionFinderConfig): LinkedHashSet<Long> {
        val out = LinkedHashSet<Long>()
        val range = initializedRange() ?: return out
        val min = range.first
        val max = range.second
        var a = min and 1L.inv()
        while (a + 2 <= max) {
            if (!inInitialized(a)) { a += 2; continue }
            val hwRaw = halfword(a)
            if (hwRaw < 0) { a += 2; continue }
            // Widen to Long once so every bit-field expression below stays in one type.
            val hw = hwRaw.toLong() and 0xFFFFL

            // 32-bit instruction: the two low bits are 11.
            if ((hw and 3L) == 3L) {
                if (a + 4 > max || !inInitialized(a + 3)) { a += 2; continue }
                val w = word(a)
                if (w < 0) { a += 2; continue }
                if ((w and 0x7FL) != 0x6FL) { a += 2; continue }        // not JAL
                if (prog.listing.getInstructionContaining(api.toAddr(a)) == null) {
                    val rd = ((w shr 7) and 0x1F).toInt()
                    val isCall = rd == 1 || rd == 5                     // ra / t1 (linker relaxation)
                    val isJump = conf.includeBranchTargets && rd == 0
                    if (isCall || isJump) {
                        var off = ((w shr 31) and 1L) shl 20 or
                            (((w shr 12) and 0xFFL) shl 12) or
                            (((w shr 20) and 1L) shl 11) or
                            (((w shr 21) and 0x3FFL) shl 1)
                        if ((off and 0x10_0000L) != 0L) off = off or (-0x20_0000L)
                        val target = a + off
                        if (target >= min && target <= max) out.add(target)
                    }
                }
                a += 4
                continue
            }

            // 16-bit compressed instruction: quadrant 01.
            if ((hw and 3L) == 1L) {
                val funct3 = (hw shr 13) and 7L
                val isCjal = funct3 == 1L                             // C.JAL (RV32)
                val isCj = conf.includeBranchTargets && funct3 == 5L   // C.J
                if ((isCjal || isCj) && prog.listing.getInstructionContaining(api.toAddr(a)) == null) {
                    var off = 0L
                    off = off or (((hw shr 12) and 1L) shl 11)          // imm[11]
                    off = off or (((hw shr 11) and 1L) shl 4)           // imm[4]
                    off = off or (((hw shr 9) and 3L) shl 8)            // imm[9:8]
                    off = off or (((hw shr 8) and 1L) shl 10)           // imm[10]
                    off = off or (((hw shr 7) and 1L) shl 6)            // imm[6]
                    off = off or (((hw shr 6) and 1L) shl 7)            // imm[7]
                    off = off or (((hw shr 3) and 7L) shl 1)            // imm[3:1]
                    off = off or (((hw shr 2) and 1L) shl 5)            // imm[5]
                    if ((off and 0x800L) != 0L) off = off or (-0x1000L)  // sign-extend 12-bit
                    val target = a + off
                    if (target >= min && target <= max) out.add(target)
                }
                a += 2
                continue
            }
            a += 2
        }
        return out
    }

    // ------------------------------------------------------------------ AArch64 decoder

    /**
     * AArch64 call targets straight from the bytes.
     *
     * `BL` / `B` are fixed 32-bit encodings: the top six bits select the form (BL = 0b100101,
     * B = 0b000101) and the low 26 bits are a word-aligned offset relative to the branch address
     * itself, sign-extended from bit 27 after the shift (calibrated: 0x94000133 at 0x82000bf4
     * gives imm26 0x133 -> +0x4CC -> 0x820010c0).
     */
    private fun decodeAarch64CallTargets(conf: FunctionFinderConfig): LinkedHashSet<Long> {
        val out = LinkedHashSet<Long>()
        val range = initializedRange() ?: return out
        val min = range.first
        val max = range.second
        var a = min and 3L.inv()
        while (a + 4 <= max) {
            if (!inInitialized(a)) { a += 4; continue }
            val w = word(a)
            if (w < 0) { a += 4; continue }
            val top6 = (w shr 26) and 0x3F
            val isBl = top6 == 0x25L
            val isB = conf.includeBranchTargets && top6 == 0x05L
            if ((isBl || isB) && prog.listing.getInstructionContaining(api.toAddr(a)) == null) {
                var off = (w and 0x03FF_FFFFL) shl 2
                if ((off and 0x0800_0000L) != 0L) off = off or (-0x1000_0000L)
                val target = a + off
                if (target >= min && target <= max) out.add(target)
            }
            a += 4
        }
        return out
    }

    // ------------------------------------------------------------------ Thumb helpers

    /**
     * Thumb `BL`/`BLX` (T1) and optionally `B.W` (T4) targets straight from the bytes.
     *
     *   BL/BLX : hw1 11110 S imm10 | hw2 11 J1 1 J2 imm11
     *   B.W T4 : hw1 11110 S imm10 | hw2 10 J1 1 J2 imm11
     *
     * Offset = sign_extend(S:J1:imm10:J2:imm11:0, 25) added to PC = addr + 4, where
     * I = NOT(J xor S). Bit 24 is the sign bit of the 25-bit offset.
     */
    private fun decodeThumbCallTargets(conf: FunctionFinderConfig): LinkedHashSet<Long> {
        val out = LinkedHashSet<Long>()
        val range = initializedRange() ?: return out
        val min = range.first
        val max = range.second
        var a = min and 1L.inv()               // 2-byte aligned
        while (a + 4 <= max) {
            if (!inInitialized(a)) { a += 2; continue }
            val hw1 = halfword(a)
            if (hw1 < 0) { a += 2; continue }
            if ((hw1 and 0xF800) != 0xF000) { a += 2; continue }   // bits 15..11 == 11110
            if (!inInitialized(a + 2)) { a += 2; continue }
            val hw2 = halfword(a + 2)
            if (hw2 < 0) break
            val isBl = (hw2 and 0xD000) == 0xD000                       // 11x1
            val isBw = conf.includeBranchTargets && (hw2 and 0xD000) == 0x9000   // 10x1
            if (!isBl && !isBw) { a += 4; continue }
            if (prog.listing.getInstructionContaining(api.toAddr(a)) != null) { a += 4; continue }

            val s = (hw1 shr 10) and 1
            val imm10 = hw1 and 0x03FF
            val j1 = (hw2 shr 13) and 1
            val j2 = (hw2 shr 11) and 1
            val imm11 = hw2 and 0x07FF
            val i1 = (j1 xor s) xor 1
            val i2 = (j2 xor s) xor 1
            var imm = (s shl 24) or (i1 shl 23) or (i2 shl 22) or (imm10 shl 12) or (imm11 shl 1)
            if ((imm and 0x0100_0000) != 0) imm = imm or 0xFE00_0000.toInt()
            val target = a + 4 + imm
            if (target < min || target >= max) { a += 4; continue }
            out.add((target or 1L) and 0xFFFF_FFFFL)     // keep the Thumb bit
            a += 4
        }
        return out
    }

    /**
     * Restore dead-loop handlers: `0xE7FE` (16-bit `b .`) and `0xF7FF 0xBFFE` (32-bit `b.w .`).
     *
     * Auto analysis leaves them as undefined data, which turns a real function body into gap
     * space. The epilogue check stays off: a `b .` is a legitimate ending but not a `isGenericJump`
     * opcode.
     */
    private fun restoreDeadLoops(conf: FunctionFinderConfig) {
        val range = initializedRange() ?: return
        var o = range.first and 1L.inv()
        val max = range.second
        while (o + 4 <= max) {
            if (!inInitialized(o)) { o += 2; continue }
            val hw = halfword(o)
            if (hw < 0) break
            val hit: Long = when {
                hw == 0xE7FE -> o
                hw == 0xF7FF && halfword(o + 2) == 0xBFFE -> o
                else -> -1L
            }
            if (hit < 0) { o += 2; continue }
            val addr = api.toAddr(hit)
            if (prog.listing.getFunctionContaining(addr) == null &&
                prog.listing.getInstructionContaining(addr) == null
            ) {
                if (disassembleAt(addr, conf, verifyEpilogue = false)) deadLoops++
            }
            o = hit + 2
        }
    }

    private fun inInitialized(off: Long): Boolean {
        for (b in blockRanges) if (off >= b[0] && off <= b[1]) return true
        return false
    }

    /** One raw byte, or -1 when it cannot be read (unmapped / uninitialized). */
    private fun byteAt(o: Long): Int = try {
        prog.memory.getByte(api.toAddr(o)).toInt() and 0xFF
    } catch (_: MemoryAccessException) {
        -1
    }

    override fun result(): Map<String, Any?>? {
        if (functionsAfter == 0L && functionsBefore == 0L) return null
        return mapOf(
            "language" to language,
            "isa" to isa,
            "functions_before" to functionsBefore,
            "functions_after" to functionsAfter,
            "alignment" to alignment,
            "call_sites" to callSites,
            "inst_call_sites" to instCallSites,
            "prologue_candidates" to prologueCandidates,
            "created_by_call" to createdByCall,
            "created_in_gap" to createdInGap,
            "removed_by_epilogue" to removedByEpilogue,
            "dead_loops" to deadLoops,
            "call_skipped_existing" to callSkippedExisting,
            "call_out_of_range" to callOutOfRange,
            "call_no_function" to callNoFunction,
            "call_misaligned" to callMisaligned,
            "inst_snapshots" to instSnapshots,
            "elapsed_ms" to elapsedMs,
        )
    }
}
