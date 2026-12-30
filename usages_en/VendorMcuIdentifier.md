# VendorMcuIdentifier

## Category

- IoT Firmware

## Description

Identifies the ISA, vendor and MCU model of a raw MCU/SoC firmware image from its bytes and
program name. It is the read-only gate ("S0") for a multi-stage firmware pipeline: no
disassembler is required, so it also answers for architectures Ghidra cannot decode (Telink
TC32, TI PRU/C6000).

## Configuration

Configuration class: `org.iotsplab.akiba.process.VendorMcuIdentifierConfig`

```json
{
  "maxScanBytes": 262144,  // Leading bytes scanned for signatures and strings
  "scanStrings": true,     // Use printable strings as vendor evidence
  "minStringLength": 8,    // Minimum printable string length used as evidence
  "verbose": false         // Log evidence from every stage
}
```

## Database Columns

- `isa TEXT`: `cortex-m`, `arm32-r`, `riscv32`, `xtensa`, `aarch64`, `tc32`, `pru`, `c6000` or `unknown`.
- `isa_evidence TEXT`: why the ISA was chosen.
- `vendor TEXT`, `vendor_evidence TEXT`: identified vendor and its evidence.
- `mcu TEXT`, `mcu_evidence TEXT`: identified MCU model and its evidence.
- `has_ghidra_language BIGINT`: `1` when this build has a Ghidra language that can disassemble the ISA, else `0`.
- `confidence DOUBLE PRECISION`: identification confidence.

## Supplementary Explanation

Layered evidence, cheapest first: container/dispatch signatures (TC32 `KNLT`, ESP-IDF magic
`0xE9`, PRU `0x2EFFBB80`, C6000 branch + `0x8C6E8C6E` + `0xEFC00000`, AArch64 VBAR, Cortex-R
LDR-pc block, Cortex-M vector table), then distinctive image strings (`STM32`, `MCUXpresso`,
`MSPM0`, `nRF`, `ESP-IDF`, `Telink`, ...), then board/file-name tokens and part-number
tables/regexes. Read-only: only image bytes and the program name are read.

Downstream stages use `isa` and `has_ghidra_language`: only ISAs with a Ghidra language
(`cortex-m`, `arm32-r`, `riscv32`, `xtensa`, `aarch64`) should be re-imported and passed to
content recovery; `tc32`/`pru`/`c6000` remain analysis-only records.

## Algorithm

1. **Image read and ISA classification order.** Read up to `maxScanBytes` bytes block-by-block
   from the image start (a gap does not zero the buffer). Classification is a first-match chain:
   - `0xAA 0x50` header → not an image (`none`), reject an ESP partition table;
   - Telink `KNLT` at offset 8 + `e_machine 0x8800` at 14 → `tc32`;
   - ESP-IDF (`0xE9`, segment count 1–16, entry in `0x3F000000..0x60000000`) → read chip id at
     12: ESP32 variants map to `xtensa`, ESP32-C3/C6/H2/etc. map to `riscv32`; confidence 0.98;
   - PRU first word `0x2EFFBB80` → `pru`; C6000 six `0x8C6E8C6E` words + `0xEFC00000` → `c6000`;
   - AArch64 VBAR block (`B` + 7 NOPs at 0x80-byte stride) → `aarch64`;
   - Cortex-R 8× `LDR pc,[pc,#imm]` block → `arm32-r`;
   - Cortex-M vector table: 4-byte scan for an 8-byte aligned RAM-like SP (excluding peripheral
     `0x4xxxxxxx` and Cortex-M PPB `0xE00xxxxx`), odd Thumb reset vector, then up to 48 slots
     where Thumb pointers dominate (`odd >= 6` and `odd >= even`, tolerating a run of 3
     non-pointer non-zero words); → `cortex-m`;
   - otherwise `unknown` (confidence 0.2).
   `has_ghidra_language` is 1 only for `cortex-m`, `arm32-r`, `riscv32`, `xtensa`, `aarch64`.
2. **Vendor inference.** First use ISA evidence (TC32 → Telink; ESP-header Xtensa/RISC-V →
   Espressif; PRU/C6000 → Texas Instruments). Otherwise scan printable ASCII strings for
   vendor keyword regexes (`STM32`, `MCUXpresso`, `MSPM0`, `nRF`, `ESP-IDF`, `Telink`, ...),
   then scan the program name for the same tokens. The matched evidence string is stored.
3. **MCU model inference.** Build the haystack from the lowercased program name plus printable
   strings (first 4096 chars). Dispatch on vendor:
   - **STMicroelectronics:** board token after `MCU_<id>__` → STM32 board table, then regex
     `stm32`, including legacy names (`stm32446e` → `STM32F446`).
   - **NXP:** board-token table, MCUXpresso `devices/...` SDK paths, Kinetis/i.MX/LPC/MCX/S32K
     regexes, `sbl_` → `S32`.
   - **Renesas:** `RA<digit><letter><digit>`; **Silicon Labs:** `EFR32*/EFM32*` part numbers;
     **Microchip:** `SAMDA/SAMD/SAM*`; **Nordic:** `nRFxx`; **Espressif:** `ESP32*`;
     **Telink:** `TLSR/TCxxx` or default `TC32`; **Infineon:** `XMC/CY8C/CYW/family tokens`;
     **Texas Instruments:** `MSPM0*/AMxxx`.
   A generic `stm32...` regex is the final fallback.
4. **Gate and output.** If no image bytes were read the module fails; otherwise it writes the
   ISA/vendor/MCU fields with their evidence and `confidence` so the next pipeline stage can
   gate re-import and analysis (`has_ghidra_language`). The module never opens a transaction or
   changes the program.
