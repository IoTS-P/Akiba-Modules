package org.iotsplab.akiba.process

import ghidra.program.model.listing.Program
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.WithConfigClass
import org.iotsplab.akiba.utils.WithTableColumn

/** How a [ReadOnlyProbe] run behaves. */
data class ReadOnlyProbeConfig(
    /** Extra wait per program, so a test batch can be stretched to a known duration. */
    var delayMs: Long = 0,
)

/**
 * A read-only test module: it reads a program's shape and changes nothing.
 *
 * It exists to exercise batch runs — Plan DSL, background tasks, output files — over many
 * programs without touching them. No transaction is opened and no memory is edited; the plan
 * runs it on a read-only program (`ModuleSpec` with the default `writable = false`), so any
 * edit would fail loudly instead of being saved.
 */
@WithConfigClass(ReadOnlyProbeConfig::class)
@WithTableColumn("functions", "bigint")
@WithTableColumn("blocks", "bigint")
@WithTableColumn("initialized_bytes", "bigint")
class ReadOnlyProbe(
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

    private var functionCount = 0L
    private var blockCount = 0L
    private var initializedBytes = 0L

    override suspend fun startProcess() {
        val conf = (config as? ReadOnlyProbeConfig) ?: ReadOnlyProbeConfig()

        functionCount = prog.functionManager.functionCount.toLong()
        val blocks = prog.memory.blocks.toList()
        blockCount = blocks.size.toLong()
        initializedBytes = blocks.filter { it.isInitialized }.sumOf { it.size }

        // Reading a byte proves the program is open and readable without changing it.
        val first = blocks.firstOrNull { it.isInitialized && it.size > 0 }
        val readable = first != null && runCatching { prog.memory.getByte(first.start) }.isSuccess
        logger.info(
            "ReadOnlyProbe: functions=$functionCount blocks=$blockCount " +
                "initialized_bytes=$initializedBytes readable=$readable"
        )

        if (conf.delayMs > 0) Thread.sleep(conf.delayMs)
    }

    override fun result(): Map<String, Any?> = mapOf(
        "functions" to functionCount,
        "blocks" to blockCount,
        "initialized_bytes" to initializedBytes,
    )
}
