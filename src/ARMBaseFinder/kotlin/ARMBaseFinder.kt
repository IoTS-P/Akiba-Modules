package org.iotsplab.akiba.process

import ghidra.program.flatapi.FlatProgramAPI
import ghidra.program.model.address.Address
import ghidra.program.model.address.AddressOutOfBoundsException
import ghidra.program.model.data.DataUtilities
import ghidra.program.model.data.PointerDataType
import ghidra.program.model.lang.Register
import ghidra.program.model.listing.Program
import ghidra.util.exception.NotFoundException
import ghidra.util.task.TaskMonitor
import kotlinx.coroutines.*
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.process.iotgs.BasicLoadMetadata
import org.iotsplab.akiba.process.structure.ArmcmIVT
import org.iotsplab.akiba.process.structure.ArmcmIVT.Companion.fromAddress
import org.iotsplab.akiba.process.structure.BaseMatcher
import org.iotsplab.akiba.process.structure.BaseMatcherResult
import org.iotsplab.akiba.utils.RequiresLanguage
import org.iotsplab.akiba.utils.WithConfigClass
import org.iotsplab.akiba.utils.WithTableColumn
import org.iotsplab.akiba.utils.assembly.DisasmHelper
import org.iotsplab.akiba.utils.emulator.StepInEmulator
import org.iotsplab.akiba.utils.function.allFunctionStarts
import org.iotsplab.akiba.utils.memory.MemoryUtil
import org.iotsplab.akiba.utils.reference.isValidCodeTarget
import java.math.BigInteger
import java.util.*
import java.util.concurrent.*
import kotlin.math.ceil

/**
 * ARMBaseFinder: find base addresses and entry points of ARM Cortex-M firmware bin files.
 *
 * Process: enumerate every possible Interrupt Vector Table (IVT), match them
 * against all defined function entry points, filter the matches, then pick the
 * best one and update the database.
 *
 * @author: Hornos3, Hornos3@github.com
 */
@WithTableColumn("base_address", "INTEGER")
@WithTableColumn("entry_point", "INTEGER")
@WithTableColumn("ivt_start", "INTEGER")
@WithTableColumn("emulation_score", "INTEGER")
@WithConfigClass(ARMBaseFinderConfig::class)
@RequiresLanguage("ARM:.*:Cortex")
class ARMBaseFinder(
    configPath: String? = null,
    id: Int,
    program: Program,
    consoleLogLevel: Level = Level.INFO,
    fileLogLevel: Level = Level.INFO,
    tableName: String? = null
) : AkibaModule(
    configPath = configPath,
    defaultConfig = ARMBaseFinderConfig(),
    id = id,
    program = program,
    consoleLogLevel = consoleLogLevel,
    fileLogLevel = fileLogLevel,
    tableName = tableName
) {
    val prog: Program
        get() = program!!

    private val fallbackConfig = ARMBaseFinderConfig()

    /** Never let a missing config NPE: `replaceConfig(null)` is a supported call. */
    private val conf: ARMBaseFinderConfig
        get() = (config as? ARMBaseFinderConfig) ?: fallbackConfig

    private var ivt: ArmcmIVT? = null
    private var baseAddress: Address? = null
    private var entryPoint: Address? = null
    private val api: FlatProgramAPI = FlatProgramAPI(program)

    private var matchResults: ConcurrentSkipListSet<BaseMatcherResult> =
        ConcurrentSkipListSet { a: BaseMatcherResult, b: BaseMatcherResult -> -a.compareTo(b) }
    private var finalResult: BaseMatcherResult? = null

    /** Result actually written, so `result()` can hand the same numbers to the caller. */
    private var emulationScore: Int = 0

    private val matcherThresholds: BaseMatcherConfig
        get() = BaseMatcherConfig(
            totalMatchThreshold = conf.totalMatchThreshold,
            totalMatchRatioThreshold = conf.totalMatchRatioThreshold,
            uniqueMatchThreshold = conf.uniqueMatchThreshold,
            scoreThreshold = conf.scoreThreshold,
            compulsoryBaseAlignment = conf.compulsoryBaseAlignment,
            compulsoryIVTAlignment = conf.compulsoryIVTAlignment
        )

    val maxMatches: ArrayList<BaseMatcherResult>
        get() {
            val ret = ArrayList<BaseMatcherResult>()
            if (matchResults.isEmpty()) return ret
            val mostMatchedCount = matchResults.first().matchedFuncs.size
            val ri = matchResults.iterator()
            while (ri.hasNext()) {
                val r = ri.next()
                if (r.matchedFuncs.size != mostMatchedCount) break
                ret.add(r)
            }
            return ret
        }

    private val matchResultByAddress: TreeMap<Long?, Int?>
        get() {
            val res = TreeMap<Long?, Int?>()
            val table = ivt ?: return res
            val base = baseAddress ?: return res
            for (addrInIvt in table.entries.values) {
                try {
                    val target = addrInIvt - base.offset
                    val addr = api.toAddr(target)
                    if (prog.listing.getFunctionAt(addr) != null) res[addrInIvt] = ABF_MATCH_SUCCESS
                    else if (prog.listing.getFunctionContaining(addr) != null) res[addrInIvt] = ABF_MATCH_IN_FUNC
                    else res[addrInIvt] = ABF_MATCH_FAILED
                } catch (_: AddressOutOfBoundsException) {
                }
            }
            return res
        }

    fun toPrettyString(): String {
        val base = baseAddress ?: return "Not analysed yet"
        val table = ivt ?: return "Not analysed yet"
        val entry = entryPoint ?: return "Not analysed yet"

        return "----------------------------------------" + System.lineSeparator() +
            "Base address: ${base.addressSpace}:0x${base.offset.toString(16)}" +
            System.lineSeparator() +
            "Entry point: ${entry.addressSpace}:0x${entry.offset.toString(16)}" +
            System.lineSeparator() +
            table.toStringWithMatchResult(matchResultByAddress) +
            "----------------------------------------" + System.lineSeparator()
    }

    @Throws(Exception::class)
    override suspend fun startProcess() {
        // Get start addresses of all functions
        val functionStarts = TreeSet(prog.allFunctionStarts().map { it.offset })
        logger.info("Got ${functionStarts.size} function start addresses")
        if (functionStarts.isEmpty()) {
            logger.error("ARMBaseFinder: the program has no defined functions to match against")
            updateFailureResult()
            failureSign = FAILED
            return
        }

        // Find the optimal IVT candidate in the whole address space
        val ivtList: MutableList<ArmcmIVT> = mutableListOf()
        val alignments = if (conf.tryDifferentAlignment) (0..3).toList() else listOf(0)
        val ivtStep = conf.compulsoryIVTAlignment.coerceAtLeast(4).toLong()
        val minA = prog.memory.minAddress
        val maxA = prog.memory.maxAddress
        // Memory span works even when the program was opened without an imported binary.
        val span = (maxA.offset - minA.offset).coerceAtLeast(1L)
        val maxRangeBias = ceil(span * 1.0 / 0x10000).toInt() + 1

        for (alignRec in alignments) {
            var ptr = minA.add(alignRec.toLong())
            val remainder = ptr.offset % ivtStep
            if (remainder != 0L) ptr = ptr.add(ivtStep - remainder)

            logger.info("Getting all IVTs in offset $alignRec...")
            while (ptr <= maxA) {
                fromAddress(prog, ptr, maxRangeBias = maxRangeBias)?.let { ivtList.add(it) }
                ptr = ptr.add(ivtStep)
            }
        }

        if (ivtList.isEmpty()) {
            logger.error("ARMBaseFinder: no interrupt vector table candidate in the image")
            updateFailureResult()
            failureSign = FAILED
            return
        }
        logger.info("Found ${ivtList.size} IVT candidates")

        // Collect all entry addresses, then the subtraction map for every one of them.
        val ivtEntryAddresses: MutableSet<Address> = TreeSet()
        for (table in ivtList)
            for (i in 0..<table.entrySize)
                ivtEntryAddresses.add(table.start.add(i * 4))

        logger.info("Working out overall address map for ${ivtEntryAddresses.size} vector slots...")
        val overallAddressMap = TreeMap<Address, HashSet<Long>>()
        for (e in ivtEntryAddresses) {
            val subs = HashSet<Long>()
            val raw = try {
                ArmcmIVT.readWord(prog, e)
            } catch (_: Exception) {
                null
            }
            if (raw != null) {
                val value = ArmcmIVT.clearThumbBit(raw)
                for (f in functionStarts) subs.add(value - f)
            }
            overallAddressMap[e] = subs
        }

        logger.info("Start to match...")
        val threads = conf.matchThreadNumber.coerceAtLeast(1)
        val dispatcher = ForkJoinPool(threads).asCoroutineDispatcher()
        try {
            coroutineScope {
                ivtList.map { table ->
                    async(dispatcher) {
                        try {
                            val matcher = BaseMatcher(null, functionStarts, prog, overallAddressMap)
                            matcher.setIvt(table)
                            val currentResult = matcher.matchPossibleResult(
                                matcherThresholds.totalMatchThreshold,
                                matcherThresholds.totalMatchRatioThreshold,
                                matcherThresholds.uniqueMatchThreshold,
                                matcherThresholds.scoreThreshold,
                                matcherThresholds.compulsoryBaseAlignment,
                                memoryAddressBias = (table.start.offset % 4).toInt()
                            )
                            currentResult?.let { matchResults.addAll(it) }
                        } catch (e: Exception) {
                            // One bad candidate must not cancel the whole batch
                            logger.warn("Matching failed for IVT at 0x${table.start.offset.toString(16)}: ${e.message}")
                        }
                    }
                }.awaitAll()
            }
        } finally {
            dispatcher.close()
        }

        logger.info("Match completed: ${matchResults.size} raw result(s)")

        distillResults()

        val sortedResults = ConcurrentSkipListSet { a: BaseMatcherResult, b: BaseMatcherResult ->
            -a.compareTo(b)
        }
        sortedResults.addAll(
            matchResults.filter { r ->
                r.matchedFuncs.size >= matcherThresholds.totalMatchThreshold &&
                    r.maxMatchedRatio >= matcherThresholds.totalMatchRatioThreshold &&
                    r.matchedFuncs.distinct().size >= matcherThresholds.uniqueMatchThreshold &&
                    r.maxScore >= matcherThresholds.scoreThreshold &&
                    r.offset % matcherThresholds.compulsoryBaseAlignment == 0.toLong()
            }
        )
        matchResults = sortedResults

        if (matchResults.isEmpty()) {
            logger.error("Failed to find any candidate interrupt vector table, loosen your criteria and try again?")
            updateFailureResult()
            failureSign = FAILED
            return
        }

        val topCount = conf.checkTopMatchesCount.coerceAtLeast(1)
        var emuCheckResults: List<Pair<BaseMatcherResult, Pair<Long, Int>>> =
            matchResults.take(topCount).map { it to checkResultThroughEmulation(it) }
                .filter { it.second.first != -1L }

        if (emuCheckResults.isEmpty()) {
            logger.error("Failed to find any candidate interrupt vector table, loosen your criteria and try again?")
            updateFailureResult()
            failureSign = FAILED
            return
        }

        emuCheckResults = emuCheckResults.sortedBy { (_, s) -> -s.second }

        logger.info("Top matches: ")
        emuCheckResults.forEachIndexed { idx, res ->
            logger.info(
                "#${idx + 1}: score ${res.second.second}, " +
                    "base 0x${res.first.offset.toString(16)}, entry 0x${res.second.first.toString(16)}, " +
                    "IVT offset 0x${res.first.ivtOffset.offset.toString(16)}"
            )
        }

        finalResult = emuCheckResults.first().first
        emulationScore = emuCheckResults.first().second.second

        ivt = fromAddress(prog, finalResult!!.ivtOffset) ?: run {
            logger.error("Failed to re-read the winning interrupt vector table candidate")
            updateFailureResult()
            failureSign = FAILED
            return
        }
        baseAddress = api.toAddr(finalResult!!.offset)
        entryPoint = ivt!!.entryPoint

        val entry = entryPoint
        if (entry == null) {
            logger.error("Winning candidate has no readable reset vector")
            updateFailureResult()
            failureSign = FAILED
            return
        }

        ivt!!.adjustWithMatchResult(matchResultByAddress)

        logger.info("Analyse result for ${prog.name}:")
        logger.info(toPrettyString())

        if (!applyBase()) {
            logger.error("Failed to apply the base address")
            updateFailureResult()
            failureSign = FAILED
            return
        }

        updateSuccessResult()
    }

    private fun distillResults() {
        // Keep, for each offset, only the best result covering a given IVT window.
        val washedResults = ConcurrentSkipListSet<BaseMatcherResult> { a, b -> -a.compareTo(b) }
        // Grouped by offset so the containment test is not O(n^2) over the whole result set.
        val byOffset = HashMap<Long, MutableList<BaseMatcherResult>>()
        for (result in matchResults) {
            val kept = byOffset.getOrPut(result.offset) { mutableListOf() }
            val covered = kept.any { r ->
                r.ivtOffset.offset <= result.ivtOffset.offset &&
                    result.ivtOffset.offset < r.ivtOffset.offset + r.ivtSize &&
                    r.matchedFuncs.size >= result.matchedFuncs.size
            }
            if (!covered) {
                kept.add(result)
                washedResults.add(result)
            }
            if (washedResults.size >= MAX_WASHED_DATA_COUNT) break
        }

        // Remove absolutely wrong results: address overflow and an undefined entry point.
        washedResults.removeIf { r ->
            val entry = fromAddress(prog, r.ivtOffset)?.entryPoint ?: return@removeIf true
            val targetFuncAddr: Address? = try {
                entry.subtract(r.offset and 0xFFFF_FFFFL)
            } catch (_: AddressOutOfBoundsException) {
                return@removeIf true
            }
            prog.listing.getFunctionContaining(targetFuncAddr) == null &&
                r.maxScore < THRESHOLD_TO_IGNORE_UNDEFINED_ENTRYPOINT
        }

        matchResults = if (conf.compulsoryCheckForEntry) keepWithDefinedEntry(washedResults) else washedResults
    }

    private fun keepWithDefinedEntry(
        source: Collection<BaseMatcherResult>
    ): ConcurrentSkipListSet<BaseMatcherResult> {
        val out = ConcurrentSkipListSet<BaseMatcherResult> { a, b -> -a.compareTo(b) }
        for (r in source) {
            val entry = fromAddress(prog, r.ivtOffset)?.entryPoint ?: continue
            val target = try {
                entry.subtract(r.offset)
            } catch (_: AddressOutOfBoundsException) {
                continue
            }
            if (prog.listing.getFunctionContaining(target) != null) out.add(r)
        }
        return out
    }

    /**
     * Try to execute the candidate entry point and score how much real code it reaches.
     *
     * The probe shifts the whole image, so it must undo the shift on every exit path and
     * remove any memory block the emulator's fault handler added to the program.
     */
    private fun checkResultThroughEmulation(result: BaseMatcherResult): Pair<Long, Int> {
        val table = fromAddress(prog, result.ivtOffset)
        if (table == null) {
            logger.debug("Probe: cannot re-read IVT at 0x${result.ivtOffset.offset.toString(16)}")
            return -1L to Int.MIN_VALUE
        }
        val entry = table.entryPoint
        if (entry == null) {
            logger.debug("Probe: no reset vector for IVT at 0x${result.ivtOffset.offset.toString(16)}")
            return -1L to Int.MIN_VALUE
        }
        val sp = table.masterStackPointer
        if (sp == null) {
            logger.debug("Probe: no initial SP for IVT at 0x${result.ivtOffset.offset.toString(16)}")
            return -1L to Int.MIN_VALUE
        }

        // Use the signed offset directly: api.toAddr(negative) wraps into a huge positive value.
        val shift = result.offset
        val originalMinOffset = prog.memory.minAddress.offset
        val originalBlockNames = prog.memory.blocks.map { it.name }.toSet()

        // When the caller (Plan DSL) has no transaction open, own one and roll it back, so the
        // probe never marks the program as modified.
        val ownTx = prog.currentTransactionInfo == null
        val tx = if (ownTx) prog.startTransaction("ARMBaseFinder.emulationProbe") else -1

        try {
            logger.info("Trying base ${result.offset.toString(16)}, entry ${entry.offset.toString(16)}")
            if (shift != 0L) MemoryUtil.moveAllBlocksInOffset(prog.memory, shift)

            val emu = object : StepInEmulator(
                program = prog,
                entryPoint = entry,
                stackTop = api.toAddr(sp),
                logger = logger,
                options = SUPPORT_DISTINCT_INSTRUCTION_COUNTER or
                    SUPPORT_DISTINCT_FUNCTION_COUNTER or
                    SUPPORT_SKIP_CALLOTHER or
                    SUPPORT_AUTO_DISASSEMBLE_AFTER_JUMP or
                    SUPPORT_AUTO_DISASSEMBLE_ENTRYPOINT or
                    SUPPORT_DATA_FLOW_ANALYZER,
                maxExecution = TOTAL_EXECUTION_THRESHOLD,
                monitor = taskGlobalMonitor
            ) {
                var score: Int = 0

                override fun initialization() {
                    if (!prog.memory.contains(entryPoint))
                        throw IllegalArgumentException("Entry point is not in memory")
                    super.initialization()
                }

                override fun beforeStep(
                    addr: Address,
                    presetDisasmRegs: Map<Register, BigInteger>
                ): Int = super.beforeStep(addr, presetDisasmRegs)

                override fun finalization() {
                    logger?.info("Executed ${distinctInstExecuted.size} distinct instructions")
                    logger?.info("Executed ${distinctFunctionExecuted.size} distinct functions")
                    score = distinctInstExecuted.size + distinctFunctionExecuted.size * 5
                    if (instExecuted < MIN_INSTRUCTIONS_FOR_FULL_SCORE) score -= SCORE_PENALTY
                    logger?.info("Score: $score")
                }
            }
            emu.go()
            return entry.offset to emu.score
        } catch (e: Exception) {
            logger.error("Failed to check result through emulation: ${e.message}")
            return -1L to Int.MIN_VALUE
        } finally {
            restoreAfterProbe(originalMinOffset, originalBlockNames)
            if (ownTx) runCatching { prog.endTransaction(tx, false) }
        }
    }

    /**
     * Put the program's memory layout back the way it was before a probe.
     *
     * Idempotent on purpose: when the probe owned its transaction and the rollback already
     * restored everything, the minimum address matches and this is a no-op; when the caller
     * owns the transaction, this does the repair.
     */
    private fun restoreAfterProbe(originalMinOffset: Long, originalBlockNames: Set<String>) {
        runCatching {
            prog.memory.blocks
                .filter { it.name !in originalBlockNames }
                .forEach { prog.memory.removeBlock(it, TaskMonitor.DUMMY) }
            val currentMin = prog.memory.minAddress.offset
            if (currentMin != originalMinOffset)
                MemoryUtil.moveAllBlocksInOffset(prog.memory, originalMinOffset - currentMin)
        }.onFailure { logger.warn("Failed to restore memory after the emulation probe: ${it.message}") }
    }

    fun topMatchesPrettyString(): String = topMatchesPrettyString(SHOW_TOP_COUNT)

    private fun topMatchesPrettyString(count: Int): String {
        val ri: Iterator<BaseMatcherResult> = matchResults.iterator()
        val sb = StringBuilder()
        for (i in 0 until count) {
            if (!ri.hasNext()) break
            sb.append("\t${i + 1}:\n")
            sb.append(ri.next().toString())
            sb.append("\n")
        }
        return sb.toString()
    }

    private fun applyBase(): Boolean {
        val base = baseAddress ?: return false
        val entry = entryPoint ?: return false
        val table = ivt ?: return false
        val shift = base.offset

        val ownTx = prog.currentTransactionInfo == null
        val tx = if (ownTx) prog.startTransaction("ARMBaseFinder.applyBase") else -1
        var success = false
        try {
            // The start address of ivt is the value before memory movement, set ivt entries
            // into pointers
            val ivtStart = table.start
            table.start = table.start.add(shift)

            for (i in 0..<table.entrySize) {
                val p = ivtStart.add(i * 4)
                try {
                    DataUtilities.createData(
                        program, p, PointerDataType.dataType, 4,
                        DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA
                    )
                } catch (e: Exception) {
                    logger.warn("Failed to apply interrupt vector table: ${e.message}")
                }
            }

            // Move the memory and define more functions that could be ignored before the base
            // address is confirmed
            MemoryUtil.moveAllBlocksInOffset(prog.memory, shift)
            restoreFunctionsByReference()

            // If the entry point does not define any function, define it
            prog.listing.getFunctionAt(entry) ?: run {
                DisasmHelper(prog).disasmFunction(entry, monitor = taskGlobalMonitor) ?: run {
                    logger.warn("Failed to define entry point function")
                }
            }
            success = true
        } catch (e: Exception) {
            logger.error("Failed to move block: ${e.message}")
        } finally {
            if (ownTx) prog.endTransaction(tx, success)
        }
        return success
    }

    /**
     * Define functions for code targets that only became reachable after the base was applied.
     * Walking references avoids querying the reference manager for every byte of memory.
     */
    private fun restoreFunctionsByReference() {
        val rm = prog.referenceManager
        val candidates = LinkedHashSet<Address>()
        val refs = rm.getReferenceIterator(prog.memory.minAddress)
        while (refs.hasNext()) {
            val ref = refs.next()
            if (!ref.isValidCodeTarget()) continue
            val to = ref.toAddress
            if (!prog.memory.contains(to)) continue
            if (prog.listing.getInstructionContaining(to) != null) continue
            if (prog.listing.getFunctionContaining(to) != null) continue
            candidates.add(to)
        }
        for (addr in candidates) {
            // Creating code invalidates nothing we are still iterating, we collected first.
            if (prog.listing.getInstructionContaining(addr) != null) continue
            logger.info("Found possible function start: ${addr.addressSpace.name}:${addr.offset.toString(16)}")
            DisasmHelper(prog).disasmFunction(addr, monitor = taskGlobalMonitor)
        }
    }

    override suspend fun timeoutHandler() {
        if (failureSign == SUCCESS)
            return

        // If we got timeout, then use file header as IVT (if file header seems a valid one)
        logger.warn("Trying to check header as IVT...")
        val headerIvt = fromAddress(prog, prog.memory.minAddress)
        if (headerIvt == null) {
            logger.error("Analysis failed")
            updateFailureResult()
            failureSign = FAILED
            return
        }
        ivt = headerIvt
        val matcher = BaseMatcher(headerIvt, TreeSet(prog.allFunctionStarts().map { it.offset }), prog, null)

        val headerResult = matcher.matchPossibleResult()
        if (headerResult != null && headerResult.isNotEmpty()) {
            logger.warn("The header looks like an IVT, use it")
            baseAddress = api.toAddr(headerResult.first().offset)
            entryPoint = headerIvt.entryPoint
            if (applyBase()) {
                logger.info("Analyse result for ${prog.name}:")
                logger.info(toPrettyString())
                updateSuccessResult()
                return
            }
        }
        logger.error("Analysis failed")
        updateFailureResult()
        failureSign = FAILED
    }

    @Throws(NotFoundException::class)
    private suspend fun updateSuccessResult() {
        val base = baseAddress?.offset ?: throw NotFoundException("Failed to get base address")
        val entry = entryPoint?.offset ?: throw NotFoundException("Failed to get entry point")
        val table = ivt ?: throw NotFoundException("Failed to get interrupt vector table")
        val msp = table.masterStackPointer ?: throw NotFoundException("Failed to get initial stack pointer")

        updateData(
            mapOf(
                "base_address" to base.toInt(),
                "entry_point" to entry.toInt(),
                "ivt_start" to table.start.offset.toInt(),
                "emulation_score" to emulationScore
            )
        )

        coroutineScope {
            setTaskData(
                "load_metadata",
                BasicLoadMetadata(baseAddress!!, entryPoint!!, initialSP = api.toAddr(msp))
            )
            setTaskData("ivt", table)
        }
    }

    private fun updateFailureResult() {
        updateErr("No valid base and entry found")
    }

    override fun result(): Map<String, Any?>? {
        val base = baseAddress ?: return null
        val entry = entryPoint ?: return null
        val table = ivt ?: return null
        return mapOf(
            "base_address" to base.offset.toInt(),
            "entry_point" to entry.offset.toInt(),
            "ivt_start" to table.start.offset.toInt(),
            "emulation_score" to emulationScore
        )
    }

    override fun close() {
        super.close()
        matchResults.clear()
    }

    companion object {
        const val SHOW_TOP_COUNT: Int = 5
        const val MAX_WASHED_DATA_COUNT: Int = 3000
        const val THRESHOLD_TO_IGNORE_UNDEFINED_ENTRYPOINT: Int = 120

        const val ABF_MATCH_FAILED: Int = 0
        const val ABF_MATCH_SUCCESS: Int = 1
        const val ABF_MATCH_IN_FUNC: Int = 2
        const val ABF_MATCH_RESULT_COUNT: Int = 3

        const val TOTAL_EXECUTION_THRESHOLD = 50000L

        /** Below this instruction count the probe score is penalised (unchanged behaviour). */
        const val MIN_INSTRUCTIONS_FOR_FULL_SCORE = 50000
        const val SCORE_PENALTY = 50
    }
}
