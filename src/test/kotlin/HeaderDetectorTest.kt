package org.iotsplab.akiba.process

import java.nio.file.Files
import java.nio.file.Path
import kotlin.io.path.createTempDirectory
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/**
 * Header parsing has no dependencies beyond the bytes, so every format is
 * exercised with a hand-built header: a real binary would make the test depend
 * on the build machine's toolchain.
 */
class HeaderDetectorTest {

    private fun tempFile(bytes: ByteArray): Path {
        val dir = createTempDirectory("akiba-arch-test")
        val file = dir.resolve("sample.bin")
        Files.write(file, bytes)
        return file
    }

    /** ELF64 little-endian, e_machine = 0x3E (x86-64). */
    @Test
    fun `reads the elf machine field`() {
        val header = ByteArray(64)
        header[0] = 0x7F
        header[1] = 'E'.code.toByte()
        header[2] = 'L'.code.toByte()
        header[3] = 'F'.code.toByte()
        header[4] = 2            // ELFCLASS64
        header[5] = 1            // little endian
        header[18] = 0x3E        // EM_X86_64
        val result = HeaderDetector.detect(tempFile(header))
        assertEquals("x86:LE:64:default", result?.languageId)
        assertEquals("Executable and Linking Format (ELF)", result?.format)
    }

    /** ELF32 big-endian, e_machine = 0x08 (MIPS). */
    @Test
    fun `honours big endian elf headers`() {
        val header = ByteArray(64)
        header[0] = 0x7F
        header[1] = 'E'.code.toByte()
        header[2] = 'L'.code.toByte()
        header[3] = 'F'.code.toByte()
        header[4] = 1            // ELFCLASS32
        header[5] = 2            // big endian
        header[18] = 0x00
        header[19] = 0x08        // EM_MIPS
        val result = HeaderDetector.detect(tempFile(header))
        assertEquals("MIPS:BE:32:R6", result?.languageId)
    }

    /** PE32+, COFF machine = 0x8664 (AMD64). */
    @Test
    fun `reads the pe machine field`() {
        val header = ByteArray(256)
        header[0] = 'M'.code.toByte()
        header[1] = 'Z'.code.toByte()
        header[0x3C] = 0x80.toByte()
        header[0x80] = 'P'.code.toByte()
        header[0x81] = 'E'.code.toByte()
        header[0x84] = 0x64
        header[0x85] = 0x86.toByte()   // IMAGE_FILE_MACHINE_AMD64
        val result = HeaderDetector.detect(tempFile(header))
        assertEquals("x86:LE:64:default", result?.languageId)
        assertEquals("Portable Executable (PE)", result?.format)
    }

    /** Mach-O 64-bit little-endian, cputype = CPU_TYPE_ARM64. */
    @Test
    fun `reads the mach-o cpu type`() {
        val header = ByteArray(64)
        header[0] = 0xCF.toByte()
        header[1] = 0xFA.toByte()
        header[2] = 0xED.toByte()
        header[3] = 0xFE.toByte()      // MH_MAGIC_64, little endian
        header[4] = 0x0C
        header[7] = 0x01               // CPU_TYPE_ARM64 = 0x0100000C
        val result = HeaderDetector.detect(tempFile(header))
        assertEquals("AARCH64:LE:64:v8A", result?.languageId)
        assertEquals("Mach-O", result?.format)
    }

    @Test
    fun `rejects a file that is not an executable`() {
        assertNull(HeaderDetector.detect(tempFile(ByteArray(128) { 0x41 })))
    }

    @Test
    fun `rejects a truncated file`() {
        assertNull(HeaderDetector.detect(tempFile(ByteArray(8))))
    }

    /** The producer string lives in `.comment`, reached through the section header table. */
    @Test
    fun `reads gcc from an elf comment section`() {
        val result = HeaderDetector.detect(tempFile(elfWithComment("GCC: (GNU) 12.2.0")))
        assertEquals("gcc", result?.compiler)
        assertEquals("GCC: (GNU) 12.2.0", result?.compilerNote)
    }

    @Test
    fun `reads clang from an elf comment section`() {
        val result = HeaderDetector.detect(tempFile(elfWithComment("clang version 15.0.0")))
        assertEquals("clang", result?.compiler)
    }

    @Test
    fun `leaves the compiler unknown when the elf carries no comment`() {
        val header = ByteArray(64)
        header[0] = 0x7F
        header[1] = 'E'.code.toByte()
        header[2] = 'L'.code.toByte()
        header[3] = 'F'.code.toByte()
        header[4] = 2
        header[5] = 1
        header[18] = 0x3E
        assertNull(HeaderDetector.detect(tempFile(header))?.compiler)
    }

    /** MinGW PE: no Rich header, but the GCC string survives in the image. */
    @Test
    fun `reads gcc from a mingw pe`() {
        val header = ByteArray(512)
        header[0] = 'M'.code.toByte()
        header[1] = 'Z'.code.toByte()
        putLe32(header, 0x3C, 0x80)
        header[0x80] = 'P'.code.toByte()
        header[0x81] = 'E'.code.toByte()
        putLe16(header, 0x84, 0x014C)
        val text = "GCC: (i686-posix-dwarf) 9.3.0".toByteArray(Charsets.ISO_8859_1)
        System.arraycopy(text, 0, header, 0x100, text.size)
        val result = HeaderDetector.detect(tempFile(header))
        assertEquals("gcc", result?.compiler)
        assertEquals("GCC: (i686-posix-dwarf) 9.3.0", result?.compilerNote)
    }

    /** MSVC PE: the Rich header in the DOS stub names the toolchain. */
    @Test
    fun `reads msvc from a rich pe`() {
        val header = ByteArray(256)
        header[0] = 'M'.code.toByte()
        header[1] = 'Z'.code.toByte()
        putLe32(header, 0x3C, 0x80)
        header[0x80] = 'P'.code.toByte()
        header[0x81] = 'E'.code.toByte()
        putLe16(header, 0x84, 0x8664)
        val rich = "Rich".toByteArray(Charsets.ISO_8859_1)
        System.arraycopy(rich, 0, header, 0x50, rich.size)
        val result = HeaderDetector.detect(tempFile(header))
        assertEquals("windows", result?.compiler)
    }

    /** Apple's linker always records a minimum platform version. */
    @Test
    fun `reads clang from a mach-o build version`() {
        val header = ByteArray(64)
        header[0] = 0xCF.toByte()
        header[1] = 0xFA.toByte()
        header[2] = 0xED.toByte()
        header[3] = 0xFE.toByte()
        putLe32(header, 4, 0x0100000C)
        putLe32(header, 16, 1)      // ncmds
        putLe32(header, 20, 24)     // sizeofcmds
        putLe32(header, 32, 0x32)   // LC_BUILD_VERSION
        putLe32(header, 36, 24)
        val result = HeaderDetector.detect(tempFile(header))
        assertEquals("clang", result?.compiler)
        assertEquals("LC_BUILD_VERSION", result?.compilerNote)
    }

    /**
     * ELF64 little-endian with three sections: null, `.comment` and `.shstrtab`.
     * The section header table sits at 0x100 so the file stays small but real.
     */
    private fun elfWithComment(comment: String): ByteArray {
        val names = "\u0000.comment\u0000.shstrtab\u0000".toByteArray(Charsets.ISO_8859_1)
        val text = comment.toByteArray(Charsets.ISO_8859_1) + 0.toByte()
        val namesAt = 0x40
        val commentAt = namesAt + names.size
        val tableAt = 0x100
        val buf = ByteArray(tableAt + 3 * 64)
        buf[0] = 0x7F
        buf[1] = 'E'.code.toByte()
        buf[2] = 'L'.code.toByte()
        buf[3] = 'F'.code.toByte()
        buf[4] = 2                     // ELFCLASS64
        buf[5] = 1                     // little endian
        buf[18] = 0x3E                 // EM_X86_64
        buf[0x34] = 64                 // e_ehsize
        putLe64(buf, 0x28, tableAt.toLong())  // e_shoff
        putLe16(buf, 0x3A, 64)         // e_shentsize
        putLe16(buf, 0x3C, 3)          // e_shnum
        putLe16(buf, 0x3E, 2)          // e_shstrndx
        System.arraycopy(names, 0, buf, namesAt, names.size)
        System.arraycopy(text, 0, buf, commentAt, text.size)
        section(buf, tableAt + 64, nameOffset = 1, type = 1, offset = commentAt, size = text.size)
        section(buf, tableAt + 128, nameOffset = 10, type = 3, offset = namesAt, size = names.size)
        return buf
    }

    private fun section(b: ByteArray, at: Int, nameOffset: Int, type: Int, offset: Int, size: Int) {
        putLe32(b, at, nameOffset)
        putLe32(b, at + 4, type)
        putLe64(b, at + 24, offset.toLong())
        putLe64(b, at + 32, size.toLong())
    }

    private fun putLe16(b: ByteArray, at: Int, value: Int) {
        b[at] = (value and 0xFF).toByte()
        b[at + 1] = ((value shr 8) and 0xFF).toByte()
    }

    private fun putLe32(b: ByteArray, at: Int, value: Int) {
        for (i in 0 until 4) b[at + i] = ((value shr (8 * i)) and 0xFF).toByte()
    }

    private fun putLe64(b: ByteArray, at: Int, value: Long) {
        for (i in 0 until 8) b[at + i] = ((value shr (8 * i)) and 0xFF).toByte()
    }
}
