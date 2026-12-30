package org.iotsplab.akiba.process

import ghidra.program.model.listing.Program
import kotlinx.serialization.Serializable
import org.apache.logging.log4j.Level
import org.iotsplab.akiba.module.AkibaModule
import org.iotsplab.akiba.utils.WithConfigClass
import org.iotsplab.akiba.utils.WithTableColumn

/** Tunables of [VendorMcuIdentifier]. */
@Serializable
data class VendorMcuIdentifierConfig(
    /** How many leading bytes of the image are scanned for signatures and strings. */
    var maxScanBytes: Int = 0x40000,
    /** Scan the image for printable strings and use them as vendor evidence. */
    var scanStrings: Boolean = true,
    /** Minimum printable string length used as evidence. */
    var minStringLength: Int = 8,
    /** Log the evidence of every stage. */
    var verbose: Boolean = false,
)

/**
 * Vendor, MCU model and ISA identification for raw MCU/SoC firmware images.
 *
 * The rules are a Kotlin port of the `bin_probe` prototype (isa_ident / dispatch_sigs / probe /
 * stm32_boards / fixup_mcu / table_from_manifest), reduced to what works on the image bytes and
 * the program name alone — no disassembler is involved, so the module also answers for
 * architectures Ghidra cannot decode (Telink TC32, TI PRU/C6000).
 *
 * Layered evidence, cheapest first (same order as `isa_ident.classify`):
 *
 *  1. **Container / dispatch signatures** (exact):
 *     - Telink TC32: `KNLT` at 8 plus `e_machine 0x8800` at 14
 *     - ESP-IDF image: magic `0xE9` at 0, entry in DRAM/IROM, chip id at 12 -> Xtensa or RISC-V
 *     - TI PRU: first word `0x2EFFBB80` (JMP)
 *     - TI C6000: branch + 6x `0x8C6E8C6E` + `0xEFC00000`
 *     - AArch64 VBAR block: `B` + 7x NOP (0x80-byte stride)
 *     - Cortex-R (ARM state): 8x `LDR pc,[pc,#imm]`
 *     - Cortex-M: 8-byte aligned initial SP + Thumb reset vector + dense odd pointers
 *  2. **Vendor**: signature result, then distinctive image strings (`STM32`, `MCUXpresso`,
 *     `MSPM0`, `nRF`, `ESP-IDF`, `Telink`, ...), then board/file-name tokens.
 *  3. **MCU model**: board token -> part number tables (STM32Cube board names, NXP FRDM/EVK/LPC
 *     boards, TI AM2x, ...), then vendor regexes over name and strings.
 *
 * Read-only: only the image bytes and the program name are read.
 */
@WithTableColumn("isa", "text")
@WithTableColumn("isa_evidence", "text")
@WithTableColumn("vendor", "text")
@WithTableColumn("vendor_evidence", "text")
@WithTableColumn("mcu", "text")
@WithTableColumn("mcu_evidence", "text")
@WithTableColumn("has_ghidra_language", "bigint")
@WithTableColumn("confidence", "double precision")
@WithConfigClass(VendorMcuIdentifierConfig::class)
class VendorMcuIdentifier(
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
    private val prog: Program get() = requireNotNull(program) { "VendorMcuIdentifier needs a program" }

    private var bytes: ByteArray = ByteArray(0)
    private var isa = "unknown"
    private var isaEvidence = ""
    private var vendor = ""
    private var vendorEvidence = ""
    private var mcu = ""
    private var mcuEvidence = ""
    private var hasGhidraLanguage = 0L
    private var confidence = 0.0

    override suspend fun startProcess() {
        val conf = (config as? VendorMcuIdentifierConfig) ?: VendorMcuIdentifierConfig()
        readImage(conf.maxScanBytes)
        if (bytes.isEmpty()) {
            logger.error("VendorMcuIdentifier: '{}' has no memory image", prog.name)
            failureSign = FAILED
            return
        }

        identifyIsa()
        // Pipeline gate (TODO.md §8): only these ISAs have a Ghidra language that can actually
        // disassemble the image (verified on 11 copies in bins_2_gen for riscv32 / xtensa /
        // aarch64; tc32, pru and c6000 have no Ghidra language at all). Downstream modules
        // (re-import, FunctionFinder) must not be run on a 0 here.
        hasGhidraLanguage = when (isa) {
            "cortex-m", "arm32-r", "riscv32", "xtensa", "aarch64" -> 1L
            else -> 0L
        }
        identifyVendor(conf)
        identifyMcu(conf)

        logger.info(
            "VendorMcuIdentifier: '{}' isa={} ({}) vendor={} ({}) mcu={} ({})",
            prog.name, isa, isaEvidence, vendor.ifEmpty { "?" }, vendorEvidence.ifEmpty { "-" },
            mcu.ifEmpty { "?" }, mcuEvidence.ifEmpty { "-" },
        )
        updateData(
            mapOf(
                "isa" to isa,
                "isa_evidence" to isaEvidence,
                "vendor" to vendor,
                "vendor_evidence" to vendorEvidence,
                "mcu" to mcu,
                "mcu_evidence" to mcuEvidence,
                "has_ghidra_language" to hasGhidraLanguage,
                "confidence" to confidence,
            )
        )
    }

    // ------------------------------------------------------------------ image

    private fun readImage(limit: Int) {
        val mem = prog.memory
        val start = mem.minAddress ?: return
        val end = mem.maxAddress ?: return
        val size = (end.offset - start.offset + 1).coerceAtMost(limit.toLong()).toInt()
        if (size <= 0) return
        bytes = ByteArray(size)
        // Read block by block from the image start; a raw image is one block but a gap must not
        // leave the whole buffer zeroed (that silently turned real signatures into "unknown").
        var filled = 0
        for (block in mem.blocks.sortedBy { it.start }) {
            val off = block.start.offset - start.offset
            if (off < 0) continue
            if (off >= size) break
            val len = minOf(block.size, (size - off).toLong()).toInt()
            if (len <= 0) continue
            runCatching { mem.getBytes(block.start, bytes, off.toInt(), len) }.onSuccess { filled += len }
        }
        if (filled == 0) bytes = ByteArray(0)
    }

    private fun u16(o: Int): Int =
        (bytes[o].toInt() and 0xFF) or ((bytes[o + 1].toInt() and 0xFF) shl 8)

    private fun u32(o: Int): Long =
        (bytes[o].toLong() and 0xFF) or
            ((bytes[o + 1].toLong() and 0xFF) shl 8) or
            ((bytes[o + 2].toLong() and 0xFF) shl 16) or
            ((bytes[o + 3].toLong() and 0xFF) shl 24)

    private fun asc(o: Int, n: Int): String = String(bytes, o, n, Charsets.ISO_8859_1)

    // ------------------------------------------------------------------ ISA

    private fun isCmSp(v: Long): Boolean {
        if (v < 0x1000L || v > 0xFFFFFF00L || (v and 3L) != 0L) return false
        if (v >= 0x40000000L && v < 0x60000000L) return false   // peripheral space
        if (v >= 0xE0000000L && v < 0xE0100000L) return false   // Cortex-M PPB
        return true
    }

    private fun isThumbPtr(v: Long): Boolean = (v and 1L) == 1L && v >= 0x41L && v < 0xFFFFFFF0L

    /**
     * Scan 4-byte aligned offsets for a Cortex-M vector table; returns the offset or -1.
     *
     * Word0 must be an 8-byte aligned RAM-like stack pointer and word1 an odd Thumb reset vector.
     * The walk then requires Thumb pointers to be the majority; it stops at the first run of 3
     * consecutive non-pointer non-zero words, so data or a literal pool right after a short table
     * no longer disqualifies a real table (measured: RA4M1 / SAM-D images have 9-14 even non-zero
     * words inside their first 48 slots and were rejected by a stricter per-slot count).
     */
    private fun findVectorTable(limit: Int = 0x40000, depth: Int = 48): Int {
        val n = minOf((bytes.size - depth * 4).coerceAtLeast(0), limit) / 4
        for (i in 0 until n) {
            val o = i * 4
            val sp = u32(o)
            if ((sp and 7L) != 0L) continue
            val rv = u32(o + 4)
            if (!isCmSp(sp) || !isThumbPtr(rv)) continue
            var odd = 0
            var evenNonZero = 0
            var run = 0
            var j = 2
            while (j < depth) {
                val e = u32(o + j * 4)
                if (e == 0L) {
                    run = 0
                } else if ((e and 1L) == 1L) {
                    odd++
                    run = 0
                } else {
                    evenNonZero++
                    run++
                    if (run >= 3) break
                }
                j++
            }
            if (odd >= 6 && odd >= evenNonZero) return o
        }
        return -1
    }

    private fun hasA64Vbar(limit: Int = 0x40000): Boolean {
        val n = minOf(bytes.size, limit) / 4
        if (n < 9) return false
        var i = 0
        while (i + 8 < n) {
            if ((u32(i * 4) and 0xFC000000L) == 0x14000000L) {
                var ok = true
                for (k in 1..7) if (u32((i + k) * 4) != 0xD503201FL) { ok = false; break }
                if (ok) return true
            }
            i++
        }
        return false
    }

    private fun hasArmVecBlock(limit: Int = 0x200): Boolean {
        val n = minOf(bytes.size, limit) / 4
        if (n < 16) return false
        for (i in 0..(n - 16)) {
            var ok = true
            for (k in 0..7) {
                if ((u32((i + k) * 4) and 0xFFFFFF00L) != 0xE59FF000L) { ok = false; break }
            }
            if (ok) return true
        }
        return false
    }

    private fun isTelinkHeader(): Boolean =
        bytes.size >= 16 && asc(8, 4) == "KNLT" &&
            (bytes[14].toInt() and 0xFF) == 0x88 && (bytes[15].toInt() and 0xFF) == 0x00

    /** ESP-IDF image header; returns the chip id or -1. */
    private fun espChipId(): Int {
        if (bytes.size < 24) return -1
        if ((bytes[0].toInt() and 0xFF) != 0xE9) return -1
        val segCount = bytes[1].toInt() and 0xFF
        if (segCount < 1 || segCount > 16) return -1
        val entry = u32(4)
        if (entry < 0x3F000000L || entry > 0x60000000L) return -1
        return u16(12)
    }

    private fun isC6Vector(): Boolean {
        if (bytes.size < 32) return false
        for (k in 1..6) if (u32(k * 4) != 0x8C6E8C6EL) return false
        return u32(28) == 0xEFC00000L
    }

    private fun isPruJump(): Boolean = bytes.size >= 4 && u32(0) == 0x2EFFBB80L

    private fun identifyIsa() {
        // not-an-image gates (ESP partition table, text/hex dump)
        if (bytes.size >= 2 && bytes[0].toInt() == 0xAA && bytes[1].toInt() == 0x50) {
            isa = "none"; isaEvidence = "not_an_image: esp_partition_table"; confidence = 0.0; return
        }
        if (isTelinkHeader()) {
            isa = "tc32"; isaEvidence = "telink_header(KNLT@8, e_machine 0x8800)"; confidence = 0.99; return
        }
        val chip = espChipId()
        if (chip >= 0) {
            isa = when (chip) {
                0, 2, 9 -> "xtensa"
                5, 12, 13, 16, 18, 23, 28 -> "riscv32"
                else -> "xtensa"
            }
            isaEvidence = "esp_image(chip=$chip)"; confidence = 0.98; return
        }
        if (isPruJump()) { isa = "pru"; isaEvidence = "pru_jmp(0x2EFFBB80)"; confidence = 0.95; return }
        if (isC6Vector()) { isa = "c6000"; isaEvidence = "c6_fill(6x 8C6E8C6E + EFC00000)"; confidence = 0.95; return }
        if (hasA64Vbar()) { isa = "aarch64"; isaEvidence = "a64_vbar(B + 7x NOP)"; confidence = 0.95; return }
        if (hasArmVecBlock()) { isa = "arm32-r"; isaEvidence = "arm_vec_block(8x LDR pc)"; confidence = 0.90; return }
        val vt = findVectorTable()
        if (vt >= 0) {
            isa = "cortex-m"; isaEvidence = "cm_vector_table@0x" + Integer.toHexString(vt); confidence = 0.95; return
        }
        isa = "unknown"; isaEvidence = "no container signature"; confidence = 0.2
    }

    // ------------------------------------------------------------------ vendor

    private val vendorTokens: List<Pair<String, Regex>> = listOf(
        "STMicroelectronics" to Regex("stm32|stm8|cubeide|stm32cube", RegexOption.IGNORE_CASE),
        "Espressif" to Regex("esp32|esp-idf|espressif|esp8266", RegexOption.IGNORE_CASE),
        "Nordic Semiconductor" to Regex("nrf5|nrf52|nrf53|nrf54|nrf91|nrfx|nordic", RegexOption.IGNORE_CASE),
        "Renesas" to Regex("renesas|ra[468]m|ek_ra|fsp_|ra-fsp", RegexOption.IGNORE_CASE),
        "Infineon" to Regex("infineon|xmc1|xmc4|psoc|cy8c|cyw|pmg1|fx20|fx2g3|mtb-example", RegexOption.IGNORE_CASE),
        "NXP" to Regex("nxp|mcuxpresso|fsl_|imxrt|lpc8|lpc5|mcxn|mcxa|mcxc|mcxe|mcxw|frdm|s32k|kinetis", RegexOption.IGNORE_CASE),
        "Microchip" to Regex("microchip|samd|sam_d|samda|sam_e|sam_da|atmel|xpro", RegexOption.IGNORE_CASE),
        "Silicon Labs" to Regex("silabs|silicon ?labs|efr32|efm32", RegexOption.IGNORE_CASE),
        "Telink" to Regex("telink|tlsr|tc32|tc_platform", RegexOption.IGNORE_CASE),
        "Texas Instruments" to Regex("texas instruments|ti\\.com|mspm0|driverlib|am2[0-9]|am6[0-9]|tirtos|pru", RegexOption.IGNORE_CASE),
    )

    private fun vendorFromIsa(): Pair<String, String>? = when (isa) {
        "tc32" -> "Telink" to "isa:tc32"
        "xtensa", "riscv32" -> "Espressif" to "isa:esp_image"
        "pru", "c6000" -> "Texas Instruments" to "isa:$isa"
        else -> null
    }

    /** First printable string (>= minLen) that contains [re]. */
    private fun stringMatching(re: Regex, minLen: Int): String? {
        var i = 0
        while (i < bytes.size) {
            var j = i
            while (j < bytes.size) {
                val c = bytes[j].toInt() and 0xFF
                if (c < 0x20 || c > 0x7E) break
                j++
            }
            if (j - i >= minLen) {
                val s = String(bytes, i, j - i, Charsets.ISO_8859_1)
                if (re.containsMatchIn(s)) return s
            }
            i = if (j > i) j + 1 else i + 1
        }
        return null
    }

    private fun identifyVendor(conf: VendorMcuIdentifierConfig) {
        vendorFromIsa()?.let { (v, why) -> vendor = v; vendorEvidence = why; return }

        if (conf.scanStrings) {
            for ((name, re) in vendorTokens) {
                val s = stringMatching(re, conf.minStringLength) ?: continue
                vendor = name; vendorEvidence = "string: " + s.take(48); return
            }
        }
        val nameHay = prog.name
        for ((name, re) in vendorTokens) {
            if (re.containsMatchIn(nameHay)) {
                vendor = name; vendorEvidence = "name token"; return
            }
        }
    }

    // ------------------------------------------------------------------ MCU model

    /** NXP board token -> part number (from bin_probe/fixup_mcu.py NXP map). */
    private val nxpBoards: Map<String, String> = mapOf(
        "frdmk32l3a6" to "K32L3A6", "imx943evk" to "i.MX 943", "imx943" to "i.MX 943",
        "twrkm35z75m" to "KM35Z75M", "frdmk22f" to "K22F", "frdmk32l2a4s" to "K32L2A4",
        "twrkm34z50mv3" to "KM34Z50M", "frdmk32l2b" to "K32L2B", "twrkm34z75m" to "KM34Z75M",
        "mcxn5xxevk" to "MCX N5xx", "imx952evk" to "i.MX 95", "mcxn9xxevk" to "MCX N9xx",
        "frdmimx937" to "i.MX 93", "frdmimx952" to "i.MX 95", "frdmimx95" to "i.MX 95",
        "lpc845breakout" to "LPC845", "lpcxpresso804" to "LPC804", "lpcxpresso824max" to "LPC824",
        "lpcxpresso845max" to "LPC845", "lpcxpresso860max" to "LPC860",
        "lpcxpresso55s69" to "LPC55S69", "lpcxpresso55s16" to "LPC55S16",
        "lpcxpresso55s06" to "LPC55S06", "lpcxpresso55s28" to "LPC55S28", "lpcxpresso55s36" to "LPC55S36",
        "evkbimxrt1050" to "i.MX RT1050", "evkbmimxrt1050" to "i.MX RT1050",
        "evkbimxrt1060" to "i.MX RT1060", "evkbmimxrt1060" to "i.MX RT1060",
        "evkcmimxrt1060" to "i.MX RT1060", "mimxrt1060-evk" to "i.MX RT1060",
        "evkbimxrt1170" to "i.MX RT1170", "evkbmimxrt1170" to "i.MX RT1170",
        "mimxrt1170-evk" to "i.MX RT1170", "evkbmimxrt1160" to "i.MX RT1160",
        "mimxrt1160-evk" to "i.MX RT1160", "evkbmimxrt595s" to "i.MX RT595",
        "mimxrt595-evk" to "i.MX RT595", "mimxrt685-evk" to "i.MX RT685",
        "evkbmimxrt700" to "i.MX RT700", "mimxrt700-evk" to "i.MX RT700",
        "mimxrt1180-evk" to "i.MX RT1180", "evkbmimxrt1180" to "i.MX RT1180",
        "evk9mimx8ulp" to "i.MX 8ULP", "mimx8ulp-evk" to "i.MX 8ULP",
        "frdmmcxn947" to "MCX N947", "mcxn947" to "MCX N947", "frdmmcxn236" to "MCX N236",
        "frdmmcxa153" to "MCX A153", "frdmmcxa156" to "MCX A156", "frdmmcxa276" to "MCX A276",
        "frdmmcxa346" to "MCX A346", "frdmmcxc242" to "MCX C242", "frdmmcxe31b" to "MCX E31B",
        "frdmmcxw72" to "MCX W72", "frdmmcxw23" to "MCX W23", "frdmrw612" to "RW612",
        "evkbmimxrt1040" to "i.MX RT1040", "mimxrt1024-evk" to "i.MX RT1024",
        "mimxrt1020-evk" to "i.MX RT1020", "mimxrt1015-evk" to "i.MX RT1015",
        "mimxrt1010-evk" to "i.MX RT1010", "frdmke17z" to "KE17Z", "frdmkw45b" to "KW45",
        "imx93evk" to "i.MX 93", "imx8mmevk" to "i.MX 8M Mini",
        "lpcxpresso51u68" to "LPC51U68", "lpcxpresso54628" to "LPC54628",
        "lpcxpresso54114" to "LPC54114", "lpcxpresso54608" to "LPC54608",
        "lpcxpresso54s018" to "LPC54S018", "lpcxpresso54s018m" to "LPC54S018M",
        "lpcxpresso802" to "LPC802",
    )

    /** STM32Cube board token -> part number (from bin_probe/fixup_mcu.py). */
    private val stBoards: Map<String, String> = mapOf(
        "stm32f769i" to "STM32F769", "stm32756g" to "STM32F756", "stm32f767zi-nucleo" to "STM32F767",
        "stm324x9i" to "STM32F4x9", "stm32469i" to "STM32F469", "stm324xg" to "STM32F4xG",
        "stm32446e" to "STM32F446", "stm32f411re-nucleo" to "STM32F411",
        "stm32f412g-discovery" to "STM32F412", "stm32f413zh-nucleo" to "STM32F413",
        "stm32f723e-discovery" to "STM32F723", "stm32746g-discovery" to "STM32F746",
        "stm32f412zg-nucleo" to "STM32F412", "stm32f722ze-nucleo" to "STM32F722",
        "stm32f413h-discovery" to "STM32F413", "stm32f429zi-nucleo" to "STM32F429",
        "stm32f769i-discovery" to "STM32F769", "stm32f429i-discovery" to "STM32F429",
        "stm32f746zg-nucleo" to "STM32F746", "stm32f446ze-nucleo" to "STM32F446",
        "stm32f4-discovery" to "STM32F407", "stm32f401-discovery" to "STM32F401",
        "stm32f411e-discovery" to "STM32F411", "stm32f7508-disco" to "STM32F750",
        "stm32f410xx-nucleo" to "STM32F410", "stm32446e-nucleo" to "STM32F446",
        "stm32f7308-disco" to "STM32F730", "stm32f401re-nucleo" to "STM32F401",
    )

    /**
     * Board token of a demo name.
     *
     * Program names in this project are flattened paths of the form
     * `<binaryId>-MCU_0000821__stm32446e_eval_examples_uart_uart_printf.bin` (or just
     * `MCU_0000115__fx20_...`), while bin_probe read the demo directory name. The board token
     * is the first underscore-separated word after the `MCU_<id>__` prefix.
     */
    private fun boardToken(raw: String): String {
        val base = raw.substringAfterLast('/').substringBeforeLast('.')
        val after = if (base.contains("__")) base.substringAfter("__") else base
        return after.split('_').firstOrNull()?.lowercase() ?: ""
    }

    private fun stm32FromBoardToken(tok: String): String {
        val t = tok.lowercase()
        stBoards[t]?.let { return it }
        stBoards.entries.firstOrNull { it.key == t }?.let { return it.value }
        var m = Regex("nucleo[-_]([a-z])(\\d)([a-z])(\\d)").find(t)
        if (m != null) return "STM32" + m.groupValues.drop(1).joinToString("") { it.uppercase() }
        m = Regex("nucleo[-_]([a-z]{1,2})(\\d{2,3})").find(t)
        if (m != null) return "STM32" + m.groupValues[1].uppercase() + m.groupValues[2]
        m = Regex("stm32([a-z])(\\d)([a-z])(\\d)").matchAt(t, 0)
        if (m != null) return "STM32" + m.groupValues.drop(1).joinToString("") { it.uppercase() }
        m = Regex("stm32([a-z]{1,2})(\\d{2,3})").find(t)
        if (m != null) return "STM32" + m.groupValues[1].uppercase() + m.groupValues[2]
        // legacy board naming: stm32446e / stm32756g / stm32469i -> STM32F446 / F756 / F469
        m = Regex("stm32(\\d)(\\d{2})").find(t)
        if (m != null) return "STM32F" + m.groupValues[1] + m.groupValues[2]
        return ""
    }

    private fun identifyMcu(conf: VendorMcuIdentifierConfig) {
        val name = prog.name
        val low = name.lowercase()
        val hay = low + " " + if (conf.scanStrings) printableHay(conf.minStringLength) else ""

        when (vendor) {
            "STMicroelectronics" -> {
                val tok = boardToken(name)
                val p = stm32FromBoardToken(tok)
                if (p.isNotEmpty()) { mcu = p; mcuEvidence = "board token: $tok"; return }
                Regex("stm32[a-z]?[0-9][a-z][0-9]{2}").find(hay)?.let {
                    mcu = it.value.uppercase(); mcuEvidence = "regex in name/strings"; return
                }
            }
            "Renesas" -> {
                Regex("(?<![a-z0-9])ra(\\d)([a-z])(\\d)").find(hay)?.let {
                    mcu = "RA" + it.groupValues[1] + it.groupValues[2].uppercase() + it.groupValues[3]
                    mcuEvidence = "regex in name"; return
                }
            }
            "Silicon Labs" -> {
                // SDK strings carry part numbers like "EFR32BG22" / "EFM32GG11" / "EFR32xG24".
                Regex("(efr32|efm32)[a-z]{2}(\\d{2})").find(hay)?.let {
                    mcu = (it.groupValues[1] + it.groupValues[2]).uppercase()
                    mcuEvidence = "regex in strings"; return
                }
                Regex("(efr32)xg(\\d{2})").find(hay)?.let {
                    mcu = "EFR32xG" + it.groupValues[2]; mcuEvidence = "regex in strings"; return
                }
                if (hay.contains("efr32")) { mcu = "EFR32"; mcuEvidence = "family from strings"; return }
                if (hay.contains("efm32")) { mcu = "EFM32"; mcuEvidence = "family from strings"; return }
            }
            "Microchip" -> {
                Regex("sam_?da_?(\\d)").find(hay)?.let { mcu = "SAMDA" + it.groupValues[1]; mcuEvidence = "regex in name"; return }
                Regex("sam_?d_?(\\d{2})").find(hay)?.let { mcu = "SAMD" + it.groupValues[1]; mcuEvidence = "regex in name"; return }
                Regex("sam_?(?:[ceg])_?(\\d{2})").find(hay)?.let { mcu = "SAM" + it.groupValues[1]; mcuEvidence = "regex in name"; return }
            }
            "Nordic Semiconductor" -> {
                Regex("(?<![a-z0-9])(nrf\\d{2}[a-z]?\\d{2,3})").find(hay)?.let {
                    mcu = it.groupValues[1].uppercase(); mcuEvidence = "regex in name"; return
                }
            }
            "Espressif" -> {
                Regex("(esp32[a-z0-9]*)").find(hay)?.let {
                    mcu = it.groupValues[1].uppercase(); mcuEvidence = "regex in name"; return
                }
            }
            "Telink" -> {
                Regex("(tlsr\\d{4}[a-z]?|tc\\d{3}x|b8[0-9]{1,2})").find(hay)?.let {
                    mcu = it.groupValues[1].uppercase(); mcuEvidence = "regex in name"; return
                }
                mcu = "TC32"; mcuEvidence = "vendor default"; return
            }
            "Infineon" -> {
                Regex("(xmc\\d{4})").find(hay)?.let { mcu = "XMC" + it.groupValues[1].drop(3); mcuEvidence = "regex in name"; return }
                Regex("(cy8c\\d{4}[a-z0-9]*|cyw\\d{4,6})").find(hay)?.let {
                    mcu = it.groupValues[1].uppercase(); mcuEvidence = "regex in name"; return
                }
                for ((k, v) in listOf("fx20" to "FX20", "fx2g3" to "FX2G3", "pmg1" to "PMG1", "psoc6" to "PSoC6",
                    "psoc4" to "PSoC4", "xmc" to "XMC", "airoc" to "AIROC")) {
                    if (low.contains(k)) { mcu = v; mcuEvidence = "family token: $k"; return }
                }
            }
            "Texas Instruments" -> {
                Regex("(?<![a-z0-9])(mspm0[a-z]\\d{3})").find(hay)?.let {
                    mcu = it.groupValues[1].uppercase(); mcuEvidence = "regex in name"; return
                }
                Regex("(?<![a-z0-9])(am\\d{3}[a-z]?)").find(hay)?.let {
                    mcu = it.groupValues[1].uppercase(); mcuEvidence = "regex in name"; return
                }
            }
            "NXP" -> {
                // Board token table (from bin_probe/fixup_mcu.py NXP map).
                val tok = boardToken(name).lowercase()
                nxpBoards[tok]?.let { mcu = it; mcuEvidence = "board token: $tok"; return }
                // MCUXpresso SDK paths in the image name the device family, e.g.
                // "devices/Kinetis/KE/MKE16..." or "devices/Kinetis/K32L/K32..." or
                // "devices/i.MXRT1052/..." or "devices/LPC845/...".
                Regex("devices/(?:kinetis|ke|k[bs]|[a-z0-9.]+)?/?([a-z0-9.]+)/(m?k[a-z0-9]+)")
                    .find(hay)?.let {
                        mcu = it.groupValues[2].uppercase(); mcuEvidence = "sdk path: " + it.value.take(40); return
                    }
                Regex("(?:m)?(ke\\d{2}|k[27][a-z0-9]*|k32l[a-z0-9]*)").find(hay)?.let {
                    mcu = it.value.uppercase(); mcuEvidence = "kinetis token"; return
                }
                Regex("(imxrt\\d{4}|imx\\d{1,2}[a-z]{2,4}|lpc\\d{3,4}|mcx[nadcewl]?\\d{2,3}|s32k\\d{3}|rw\\d{3})")
                    .find(hay)?.let {
                        mcu = it.groupValues[1].uppercase(); mcuEvidence = "regex in name/strings"; return
                    }
                if (low.contains("sbl_")) { mcu = "S32"; mcuEvidence = "sbl bootloader token"; return }
            }
        }
        // vendor-independent last resort
        Regex("stm32[a-z]?[0-9][a-z][0-9]{2}").find(hay)?.let {
            mcu = it.value.uppercase(); mcuEvidence = "generic stm32 regex"; return
        }
    }

    /** Space-joined printable strings of the scanned window (lowercased hash-free evidence). */
    private fun printableHay(minLen: Int): String {
        val sb = StringBuilder()
        var i = 0
        while (i < bytes.size && sb.length < 4096) {
            var j = i
            while (j < bytes.size) {
                val c = bytes[j].toInt() and 0xFF
                if (c < 0x20 || c > 0x7E) break
                j++
            }
            if (j - i >= minLen) { sb.append(String(bytes, i, j - i, Charsets.ISO_8859_1)).append(' ') }
            i = if (j > i) j + 1 else i + 1
        }
        return sb.toString().lowercase()
    }

    override fun result(): Map<String, Any?>? {
        if (isa == "none" && vendor.isEmpty()) return null
        return mapOf(
            "isa" to isa,
            "isa_evidence" to isaEvidence,
            "vendor" to vendor,
            "vendor_evidence" to vendorEvidence,
            "mcu" to mcu,
            "mcu_evidence" to mcuEvidence,
            "has_ghidra_language" to hasGhidraLanguage,
            "confidence" to confidence,
        )
    }
}
