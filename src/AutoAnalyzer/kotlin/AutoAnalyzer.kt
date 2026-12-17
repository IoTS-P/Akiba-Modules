package org.iotsplab.akiba.process

import ghidra.app.plugin.core.analysis.AutoAnalysisManager
import ghidra.app.plugin.prototype.analysis.AggressiveInstructionFinderAnalyzer
import ghidra.app.plugin.prototype.analysis.ArmAggressiveInstructionFinderAnalyzer
import ghidra.program.model.listing.Program
import ghidra.program.util.GhidraProgramUtilities
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.DoNotCreateTable
import org.iotsplab.akiba.utils.WithConfigClass

/**
 * How an [AutoAnalyzer] run behaves.
 *
 * Ghidra records that auto analysis finished in the program's "Program Information" options
 * (`Analyzed`), set by [GhidraProgramUtilities.markProgramAnalyzed]. By default a program
 * that carries the marker is left alone, so a batch can be re-run after adding new files
 * without analyzing the finished ones again.
 */
data class AutoAnalyzerConfig(
    /** Analyze even when the program already says it was analyzed. */
    var ignoreAnalyzedFlag: Boolean = false,
    /** Only log whether the program is marked analyzed; never touch the program. */
    var checkOnly: Boolean = false,
    /**
     * Run Ghidra's aggressive instruction finders (x86 "Aggressive Instruction Finder" and
     * "ARM Aggressive Instruction Finder" when the program has those analyzer options).
     *
     * Ghidra disables the x86 finder by default because it can create a lot of bad code; a
     * normal import enables it to discover entry points in firmware images. Set false to
     * keep the analyzers off.
     */
    var aggressiveInstructionFinder: Boolean = true,
)

/** Names of the aggressive instruction finders, read from the analyzer classes themselves. */
private val AGGRESSIVE_INSTRUCTION_FINDERS: List<String> = listOf(
    AggressiveInstructionFinderAnalyzer().name,
    ArmAggressiveInstructionFinderAnalyzer().name,
)

/**
 * Runs Ghidra auto analysis on a program and sets Ghidra's "analyzed" marker.
 *
 * The module works with the program opened writable: auto analysis edits the program and
 * the caller saves it when the program changed (a skipped run changes nothing, so nothing
 * is saved). It declares no result table — an analysis pass produces the analysis itself,
 * not a row per program.
 */
@WithConfigClass(AutoAnalyzerConfig::class)
@DoNotCreateTable
class AutoAnalyzer(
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
    private val prog: Program
        get() = program!!

    override suspend fun startProcess() {
        val conf = (config as? AutoAnalyzerConfig) ?: AutoAnalyzerConfig()
        val name = prog.name
        val alreadyAnalyzed = GhidraProgramUtilities.isAnalyzed(prog)

        if (conf.checkOnly) {
            val options = prog.getOptions("Analyzers")
            val current = AGGRESSIVE_INSTRUCTION_FINDERS
                .filter { options.contains(it) }
                .joinToString(", ") { "$it=${options.getBoolean(it, false)}" }
            logger.info(
                "AutoAnalyzer: '{}' analyzed={} language={} aggressiveInstructionFinder={} current=[{}] " +
                    "(check only, nothing changed)",
                name, alreadyAnalyzed, prog.languageID, conf.aggressiveInstructionFinder, current,
            )
            return
        }
        if (alreadyAnalyzed && !conf.ignoreAnalyzedFlag) {
            logger.info(
                "AutoAnalyzer: '{}' is already analyzed (marker set); skipped " +
                    "(set ignoreAnalyzedFlag=true to analyze again)",
                name,
            )
            return
        }

        val startedAt = System.currentTimeMillis()
        val functionsBefore = prog.functionManager.functionCount
        logger.info(
            "AutoAnalyzer: analyzing '{}' (functions={}, marker={})",
            name, functionsBefore, alreadyAnalyzed,
        )

        // The analyzer options live under "Analyzers"; each analyzer is a boolean option named
        // after itself (AnalysisScheduler registers its name with the analyzer's enablement
        // default). Get the analysis manager first: on a program that was never analyzed its
        // "Analyzers" options are empty until the manager registers them, and reading them
        // earlier silently skipped every option (including this module's aggressive choice).
        val txId = prog.startTransaction("auto-analysis")
        try {
            val aam = AutoAnalysisManager.getAnalysisManager(prog)
            val options = prog.getOptions("Analyzers")
            val applied = mutableListOf<String>()
            for (finder in AGGRESSIVE_INSTRUCTION_FINDERS) {
                if (!options.contains(finder)) continue
                options.setBoolean(finder, conf.aggressiveInstructionFinder)
                applied += finder
            }
            logger.info(
                "AutoAnalyzer: aggressive instruction finder={} (options: {})",
                conf.aggressiveInstructionFinder,
                if (applied.isEmpty()) "none for this program" else applied.joinToString(", "),
            )
            aam.initializeOptions(options)
            aam.reAnalyzeAll(null)
            aam.startAnalysis(taskGlobalMonitor)
            aam.cancelQueuedTasks()
            // A cancelled analysis stopped halfway; leave the marker off so a later run
            // analyzes the program again instead of trusting a partial result.
            if (!taskGlobalMonitor.isCancelled) {
                GhidraProgramUtilities.markProgramAnalyzed(prog)
            }
        } finally {
            prog.endTransaction(txId, true)
        }

        val elapsed = System.currentTimeMillis() - startedAt
        if (taskGlobalMonitor.isCancelled) {
            logger.warn("AutoAnalyzer: '{}' analysis cancelled/timed out after {} ms", name, elapsed)
        } else {
            logger.info(
                "AutoAnalyzer: '{}' analyzed in {} ms, functions {} -> {}, marker={}",
                name, elapsed, functionsBefore, prog.functionManager.functionCount,
                GhidraProgramUtilities.isAnalyzed(prog),
            )
        }
    }
}
