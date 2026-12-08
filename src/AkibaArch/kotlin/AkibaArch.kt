package org.iotsplab.akiba.process

import ghidra.program.model.lang.LanguageID
import ghidra.program.model.listing.Program
import ghidra.program.util.DefaultLanguageService
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.exists
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.managers.ProgramManager
import org.iotsplab.akiba.managers.WorkspaceManager
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.DoNotCreateTable

/**
 * Identify the architecture of one binary from its file header.
 *
 * Import registers binaries without a format, architecture or compiler, so this
 * module fills them in afterwards: it reads the ELF, PE or Mach-O header, maps
 * the machine field onto a Ghidra language id and writes `arch`, `format` and,
 * when the file names its toolchain, `compiler_spec` back to `binaries`. Header
 * fields are authoritative for the first two, so no analysis runs and a batch
 * costs milliseconds per file.
 *
 * A header it cannot map leaves the row untouched and reports failure: guessing
 * here would hand later analysis a wrong language, which is worse than an
 * explicit "not identified".
 */
@DoNotCreateTable
class AkibaArch(
    id: Int,
    program: Program? = null,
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

    override suspend fun startProcess() {
        if (id < 0) {
            // No binary row means no file to read a header from; saying so beats a
            // database error about "#-1".
            fail("This program has no binary bound to it, so there is no file to read a header from. Import the binary from Files to bind one.")
            return
        }
        val metadata = try {
            dbClient.getMetadata(id.toLong())
        } catch (e: Exception) {
            fail("Cannot read metadata of binary #$id: ${e.message}")
            return
        }

        val path = resolvePath()
        if (path == null) {
            fail("Binary #$id has no file on disk (originalPath=${metadata.originalPath})")
            return
        }

        val detection = try {
            HeaderDetector.detect(path)
        } catch (e: Exception) {
            fail("Cannot read the header of $path: ${e.message}")
            return
        }
        if (detection == null) {
            fail("Unrecognised header in $path: not ELF, PE or Mach-O, or the machine is unknown")
            return
        }

        val compilerSpec = resolveCompilerSpec(detection.languageId, detection.compiler)
        val fields = mutableMapOf<String, Any?>(
            "arch" to detection.languageId,
            "format" to detection.format,
        )
        if (compilerSpec != null) fields["compiler_spec"] = compilerSpec

        try {
            // The daemon updates one locked table at a time; `binaries` is the
            // table this module owns for the duration of the call.
            dbClient.tableLock("binaries")
            try {
                dbClient.updateData("binaries", id.toLong(), fields)
            } finally {
                dbClient.tableUnlock("binaries")
            }
        } catch (e: Exception) {
            fail("Cannot write arch '${detection.languageId}' for binary #$id: ${e.message}")
            return
        }

        logger.info(
            "Binary #{} identified as {} ({}, {}, {} bit), compiler {}",
            id, detection.languageId, detection.format, detection.machine, detection.bits,
            compilerSpec ?: "unknown"
        )
    }

    /**
     * Map a toolchain family onto a compiler spec the language actually offers.
     *
     * A `.comment` names gcc or clang, but only some languages define a spec by
     * that name; writing an id the importer cannot resolve would make the next
     * import fail, so an unknown name simply leaves the column alone.
     */
    private fun resolveCompilerSpec(languageId: String, toolchain: String?): String? {
        if (toolchain == null) return null
        return try {
            val language = DefaultLanguageService.getLanguageService().getLanguage(LanguageID(languageId))
                ?: return null
            val available = language.compatibleCompilerSpecDescriptions.map { it.compilerSpecID.idAsString }
            val preferred = when (toolchain) {
                "windows" -> listOf("windows", "visualstudio")
                "gcc" -> listOf("gcc")
                "clang" -> listOf("clang", "gcc")
                else -> emptyList()
            }
            preferred.firstOrNull { it in available }
        } catch (_: Exception) {
            null
        }
    }

    /** Prefer the processed copy (unpacked, patched), fall back to the original. */
    private fun resolvePath(): Path? {
        val candidates = buildList {
            val processed = WorkspaceManager.processedBinaryPath.resolve("$id.bin")
            if (processed.exists()) add(processed)
            val original = WorkspaceManager.binaryPath.resolve("$id.bin")
            if (original.exists()) add(original)
        }
        return candidates.firstOrNull()
    }

    private fun fail(message: String) {
        logger.error(message)
        failureSign = FAILED
    }
}

/**
 * Minimal file-header reader for the three formats Akiba accepts.
 *
 * Only fixed-layout fields are read, so this works on truncated firmware images
 * as long as the header itself arrived. [Detection.languageId] is chosen from
 * [ProgramManager.GUESSED_PRIMARY_LEVEL_ARCHES] so the result is always a
 * language the importer can open, rather than a name assembled by hand.
 *
 * The compiler is a hint, not a verdict: `.comment`, a PE Rich header and
 * Mach-O build versions name the toolchain that produced the file, and a
 * stripped image carries none of them. A hint is mapped onto a compiler spec
 * the detected language actually offers before it reaches the database.
 */
object HeaderDetector {

    /**
     * @param compiler toolchain family read from the file: `gcc`, `clang` or `windows`
     * @param compilerNote the literal string it came from, for the log and the UI
     */
    data class Detection(
        val format: String,
        val machine: String,
        val bits: Int,
        val languageId: String,
        val compiler: String? = null,
        val compilerNote: String? = null,
    )

    private const val FORMAT_ELF = "Executable and Linking Format (ELF)"
    private const val FORMAT_PE = "Portable Executable (PE)"
    private const val FORMAT_MACHO = "Mach-O"

    /** Upper bound on anything read by offset, so a corrupt header cannot ask for a huge read. */
    private const val READ_LIMIT = 1 shl 20

    fun detect(path: Path): Detection? {
        val head = Files.newInputStream(path).use { it.readNBytes(4096) }
        if (head.size < 64) return null
        return when {
            isElf(head) -> elf(path, head)
            isPe(head) -> pe(path, head)
            isMachO(head) -> machO(head)
            else -> null
        }
    }

    private fun isElf(b: ByteArray) =
        b[0] == 0x7F.toByte() && b[1] == 'E'.code.toByte() &&
            b[2] == 'L'.code.toByte() && b[3] == 'F'.code.toByte()

    private fun isPe(b: ByteArray) =
        b[0] == 'M'.code.toByte() && b[1] == 'Z'.code.toByte() &&
            b.size > 0x40 && le32(b, 0x3C).let { it in 0 until (b.size - 4).toLong() } &&
            b[le32(b, 0x3C).toInt()] == 'P'.code.toByte() &&
            b[le32(b, 0x3C).toInt() + 1] == 'E'.code.toByte()

    private fun isMachO(b: ByteArray): Boolean {
        val magic = be32(b, 0)
        return magic == 0xFEEDFACEL || magic == 0xFEEDFACFL ||
            magic == 0xCEFAEDFEL || magic == 0xCFFAEDFEL
    }

    /** ELF: `e_ident` gives class and byte order, `e_machine` the CPU family. */
    private fun elf(path: Path, b: ByteArray): Detection? {
        val bits = when (b[4].toInt()) { 1 -> 32; 2 -> 64; else -> return null }
        val little = b[5].toInt() == 1
        val machine = if (little) le16(b, 18) else be16(b, 18)
        val family = when (machine) {
            0x03 -> "x86"
            0x3E -> "x86"
            0x28 -> "ARM"
            0xB7 -> "AARCH64"
            0x08 -> "MIPS"
            0x14 -> "PowerPC"
            0x15 -> "PowerPC"
            0xF3 -> "RISCV"
            else -> return null
        }
        val order = if (little) "LE" else "BE"
        val language = pickLanguage(family, order, bits) ?: return null
        val (compiler, note) = elfComment(path, b, bits, little) ?: (null to null)
        return Detection(FORMAT_ELF, "EM_$machine", bits, language, compiler, note)
    }

    /**
     * ELF keeps the producing toolchain in `.comment`, a plain string section.
     *
     * Reading it needs the section header table, which sits near the end of the
     * file, so this is the one place [HeaderDetector] seeks rather than reading
     * the first page.
     */
    private fun elfComment(path: Path, b: ByteArray, bits: Int, little: Boolean): Pair<String?, String?>? {
        val wide = bits == 64
        val shoff = if (wide) le64(b, 0x28, little) else le32(b, 0x20).toLong()
        val shentsize = if (wide) le16(b, 0x3A) else le16(b, 0x2E)
        val shnum = if (wide) le16(b, 0x3C) else le16(b, 0x30)
        val shstrndx = if (wide) le16(b, 0x3E) else le16(b, 0x32)
        if (shoff <= 0 || shnum == 0 || shnum > 4096 || shstrndx >= shnum) return null
        val entrySize = if (wide) 64 else 40
        if (shentsize.toInt() != entrySize) return null

        return Files.newByteChannel(path).use { ch ->
            fun section(index: Int): Section? {
                val at = shoff + index.toLong() * entrySize
                val raw = readAt(ch, at, entrySize) ?: return null
                val nameOffset = if (little) le32(raw, 0) else be32(raw, 0)
                val offset = if (wide) {
                    if (little) le64(raw, 0x18, true) else be64(raw, 0x18)
                } else {
                    if (little) le32(raw, 0x10).toLong() else be32(raw, 0x10).toLong()
                }
                val size = if (wide) {
                    if (little) le64(raw, 0x20, true) else be64(raw, 0x20)
                } else {
                    if (little) le32(raw, 0x14).toLong() else be32(raw, 0x14).toLong()
                }
                return Section(nameOffset, offset, size)
            }

            val table = section(shstrndx.toInt()) ?: return null
            val names = readAt(ch, table.offset, table.size.coerceIn(0L, READ_LIMIT.toLong()).toInt())
                ?: return null
            for (index in 0 until shnum) {
                val (nameOffset, offset, size) = section(index) ?: continue
                if (nameOffset >= names.size) continue
                val name = cString(names, nameOffset.toInt())
                if (name != ".comment") continue
                val text = readAt(ch, offset, size.coerceIn(0L, 4096L).toInt()) ?: continue
                return compilerFromText(String(text, Charsets.ISO_8859_1))
            }
            null
        }
    }

    /** PE: the machine field sits in the COFF header right after the `PE\0\0` signature. */
    private fun pe(path: Path, b: ByteArray): Detection? {
        val peOffset = le32(b, 0x3C).toInt()
        if (peOffset + 6 >= b.size) return null
        val machine = le16(b, peOffset + 4)
        val (family, bits) = when (machine) {
            0x014C -> "x86" to 32
            0x8664 -> "x86" to 64
            0x01C0, 0x01C4 -> "ARM" to 32
            0xAA64 -> "AARCH64" to 64
            else -> return null
        }
        val language = pickLanguage(family, "LE", bits) ?: return null
        val (compiler, note) = peCompiler(path, b, peOffset)
        return Detection(FORMAT_PE, "IMAGE_FILE_MACHINE_${machine.toString(16)}", bits, language, compiler, note)
    }

    /**
     * The Rich header is MSVC's own fingerprint inside the DOS stub; MinGW leaves
     * a `GCC: (…)` string in `.rdata` instead, past the headers.
     */
    private fun peCompiler(path: Path, b: ByteArray, peOffset: Int): Pair<String?, String?> {
        val stubEnd = peOffset.coerceIn(0x40, b.size)
        val stub = String(b, 0x40, stubEnd - 0x40, Charsets.ISO_8859_1)
        if (stub.contains("Rich")) return "windows" to "MSVC (Rich header)"

        val scan = Files.newByteChannel(path).use { ch ->
            readAt(ch, 0, READ_LIMIT) ?: b
        }
        val text = String(scan, Charsets.ISO_8859_1)
        val at = text.indexOf("GCC: (")
        if (at >= 0) {
            val line = cString(scan, at)
            return "gcc" to line
        }
        return null to null
    }

    /** Mach-O: cputype and the magic decide family, word size and byte order. */
    private fun machO(b: ByteArray): Detection? {
        val magic = be32(b, 0)
        val little = magic == 0xCEFAEDFEL || magic == 0xCFFAEDFEL
        val bits = if (magic == 0xFEEDFACFL || magic == 0xCFFAEDFEL) 64 else 32
        val cpu = if (little) le32(b, 4) else be32(b, 4)
        val family = when (cpu) {
            7L -> "x86"
            0x01000007L -> "x86"
            12L -> "ARM"
            0x0100000CL -> "AARCH64"
            18L -> "PowerPC"
            0x01000012L -> "PowerPC"
            else -> return null
        }
        val order = if (little) "LE" else "BE"
        val language = pickLanguage(family, order, bits) ?: return null
        val (compiler, note) = machOCompiler(b, bits, little)
        return Detection(FORMAT_MACHO, "CPU_TYPE_$cpu", bits, language, compiler, note)
    }

    /**
     * Every Mach-O produced by Apple's toolchain carries a minimum-version load
     * command, and that toolchain is clang. Hand-written or cross-linked images
     * carry none, which leaves the compiler unknown rather than guessed.
     */
    private fun machOCompiler(b: ByteArray, bits: Int, little: Boolean): Pair<String?, String?> {
        val headerSize = if (bits == 64) 32 else 28
        val count = if (little) le32(b, 16) else be32(b, 16)
        var at = headerSize
        repeat(count.coerceIn(0, 512).toInt()) {
            if (at + 8 > b.size) return null to null
            val cmd = (if (little) le32(b, at) else be32(b, at)).toInt()
            val size = (if (little) le32(b, at + 4) else be32(b, at + 4)).toInt()
            when (cmd) {
                0x32 -> return "clang" to "LC_BUILD_VERSION"
                0x24 -> return "clang" to "LC_VERSION_MIN_MACOSX"
                0x25 -> return "clang" to "LC_VERSION_MIN_IPHONEOS"
                0x2F, 0x30 -> return "clang" to "LC_VERSION_MIN_*"
            }
            if (size <= 0) return null to null
            at += size
        }
        return null to null
    }

    /**
     * Turn a `.comment` section into a toolchain family and the line it came from.
     *
     * The section is NUL-separated strings; the first one names the producer.
     */
    private fun compilerFromText(text: String): Pair<String?, String?> {
        val lines = text.split('\u0000').map { it.trim() }.filter { it.isNotEmpty() }
        for (line in lines) {
            when {
                line.contains("GCC:", ignoreCase = true) -> return "gcc" to line
                line.contains("clang version", ignoreCase = true) -> return "clang" to line
            }
        }
        return null to null
    }

    /** First known language that matches family, byte order and word size. */
    private fun pickLanguage(family: String, order: String, bits: Int): String? =
        ProgramManager.GUESSED_PRIMARY_LEVEL_ARCHES.firstOrNull {
            val parts = it.split(':')
            parts.size >= 3 && parts[0] == family && parts[1] == order && parts[2] == bits.toString()
        }

    /** One ELF section header, reduced to what `.comment` lookup needs. */
    private data class Section(val name: Long, val offset: Long, val size: Long)

    private fun readAt(channel: java.nio.channels.SeekableByteChannel, offset: Long, size: Int): ByteArray? {
        if (offset < 0 || size <= 0) return null
        return try {
            channel.position(offset)
            val buffer = ByteBuffer.allocate(size)
            while (buffer.hasRemaining()) {
                if (channel.read(buffer) < 0) break
            }
            if (buffer.position() == 0) null else buffer.array().copyOf(buffer.position())
        } catch (_: Exception) {
            null
        }
    }

    private fun cString(b: ByteArray, from: Int): String {
        if (from !in b.indices) return ""
        var end = from
        while (end < b.size && b[end] != 0.toByte()) end++
        return String(b, from, end - from, Charsets.ISO_8859_1).trim()
    }

    private fun le16(b: ByteArray, offset: Int) =
        (b[offset].toInt() and 0xFF) or ((b[offset + 1].toInt() and 0xFF) shl 8)

    private fun be16(b: ByteArray, offset: Int) =
        ((b[offset].toInt() and 0xFF) shl 8) or (b[offset + 1].toInt() and 0xFF)

    private fun le32(b: ByteArray, offset: Int): Long =
        ByteBuffer.wrap(b, offset, 4).order(ByteOrder.LITTLE_ENDIAN).int.toLong() and 0xFFFFFFFFL

    private fun be32(b: ByteArray, offset: Int): Long =
        ByteBuffer.wrap(b, offset, 4).order(ByteOrder.BIG_ENDIAN).int.toLong() and 0xFFFFFFFFL

    private fun le64(b: ByteArray, offset: Int, little: Boolean): Long =
        ByteBuffer.wrap(b, offset, 8).order(if (little) ByteOrder.LITTLE_ENDIAN else ByteOrder.BIG_ENDIAN).long

    private fun be64(b: ByteArray, offset: Int): Long =
        ByteBuffer.wrap(b, offset, 8).order(ByteOrder.BIG_ENDIAN).long
}
