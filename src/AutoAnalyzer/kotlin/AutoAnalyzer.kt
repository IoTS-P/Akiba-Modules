package org.iotsplab.akiba.process

import ghidra.app.plugin.core.analysis.AutoAnalysisManager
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
            logger.info("AutoAnalyzer: '{}' analyzed={} (check only, nothing changed)", name, alreadyAnalyzed)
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

        // Same analyzer options ProgramManager applies to a normal import: aggressive
        // instruction finding helps firmware images whose entry points are not obvious.
        val options = prog.getOptions("Analyzers")
        val txId = prog.startTransaction("auto-analysis")
        try {
            if (options.contains("Aggressive Instruction Finder")) {
                options.putObject("Aggressive Instruction Finder", true)
            }
            val aam = AutoAnalysisManager.getAnalysisManager(prog)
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
