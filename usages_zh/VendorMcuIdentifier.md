# 厂商与 MCU 识别模块 —— VendorMcuIdentifier

## 分类

- 物联网固件

## 描述

从原始 MCU/SoC 固件镜像字节与 program 名称中识别 ISA、厂商和 MCU 型号。它是多阶段固件
流水线的只读“S0 gate”：不需要反汇编器，因此也能回答 Ghidra 无法解码的架构（Telink TC32、
TI PRU/C6000）。

## 配置

配置类：`org.iotsplab.akiba.process.VendorMcuIdentifierConfig`

```json
{
  "maxScanBytes": 262144,  // 扫描签名与字符串的前导字节数
  "scanStrings": true,     // 使用可打印字符串作为厂商证据
  "minStringLength": 8,    // 作为证据的字符串最小长度
  "verbose": false         // 记录每个阶段的证据
}
```

## 数据库列

- `isa TEXT`：`cortex-m`、`arm32-r`、`riscv32`、`xtensa`、`aarch64`、`tc32`、`pru`、`c6000` 或 `unknown`。
- `isa_evidence TEXT`：ISA 判定依据。
- `vendor TEXT`、`vendor_evidence TEXT`：厂商及证据。
- `mcu TEXT`、`mcu_evidence TEXT`：MCU 型号及证据。
- `has_ghidra_language BIGINT`：本构建是否有可反汇编该 ISA 的 Ghidra 语言，有则 `1`，否则 `0`。
- `confidence DOUBLE PRECISION`：识别置信度。

## 补充解释

按成本从低到高叠加证据：容器/分发签名（TC32 `KNLT`、ESP-IDF 魔数 `0xE9`、PRU
`0x2EFFBB80`、C6000 分支 + `0x8C6E8C6E` + `0xEFC00000`、AArch64 VBAR、Cortex-R LDR-pc
块、Cortex-M 向量表），然后镜像特征字符串（`STM32`、`MCUXpresso`、`MSPM0`、`nRF`、
`ESP-IDF`、`Telink` 等），最后是板名/文件名 token 与型号表和正则。只读：仅读取镜像字节和
program 名称。

下游阶段使用 `isa` 与 `has_ghidra_language`：只有具备 Ghidra 语言的 ISA（`cortex-m`、
`arm32-r`、`riscv32`、`xtensa`、`aarch64`）才应重新导入并交给内容扩充；`tc32`/`pru`/`c6000`
只保留为可分析记录。

## 算法逻辑

1. **镜像读取与 ISA 判定顺序。** 从镜像起始按块读取至多 `maxScanBytes` 字节（中间空隙不会
   把整个缓冲区清零）。判定按首个命中顺序：
   - 开头 `0xAA 0x50` → 非镜像 `none`（ESP 分区表）；
   - 偏移 8 为 Telink `KNLT` 且偏移 14 的 `e_machine` 为 `0x8800` → `tc32`；
   - ESP-IDF（`0xE9`、段数 1–16、入口位于 `0x3F000000..0x60000000`）→ 读偏移 12 的 chip id：
     ESP32 系列归 `xtensa`，ESP32-C3/C6/H2 等归 `riscv32`，置信度 0.98；
   - PRU 首字 `0x2EFFBB80` → `pru`；C6000 6 个 `0x8C6E8C6E` + `0xEFC00000` → `c6000`；
   - AArch64 VBAR 块（`B` + 7 个 NOP，0x80 字节步长）→ `aarch64`；
   - Cortex-R 8× `LDR pc,[pc,#imm]` 块 → `arm32-r`；
   - Cortex-M 向量表：4 字节步长搜索 8 字节对齐的 RAM 风格 SP（排除外设 `0x4xxxxxxx` 和
     Cortex-M PPB `0xE00xxxxx`）、奇数 Thumb reset 向量，再检查最多 48 项中 Thumb 指针占多数
     （`odd >= 6` 且 `odd >= even`，容忍连续 3 个非指针非零字）→ `cortex-m`；
   - 否则 `unknown`（置信度 0.2）。
   只有 `cortex-m`、`arm32-r`、`riscv32`、`xtensa`、`aarch64` 的 `has_ghidra_language=1`。
2. **厂商判定。** 优先使用 ISA 证据（TC32 → Telink；ESP 头 Xtensa/RISC-V → Espressif；
   PRU/C6000 → Texas Instruments）；否则在可打印字符串中匹配厂商关键词正则（`STM32`、
   `MCUXpresso`、`MSPM0`、`nRF`、`ESP-IDF`、`Telink` 等），再匹配 program 名称中的同样 token，
   并保存命中的证据串。
3. **MCU 型号判定。** 用 program 名称小写形式 + 可打印字符串（最多 4096 字符）作为 haystack，
   按厂商分支：
   - **STMicroelectronics**：`MCU_<id>__` 后的 board token 查 STM32 板名表，再走 `stm32` 正则，
     兼容旧式名（`stm32446e` → `STM32F446`）。
   - **NXP**：board token 表、MCUXpresso `devices/...` SDK 路径、Kinetis/i.MX/LPC/MCX/S32K
     正则，`sbl_` → `S32`。
   - **Renesas**：`RA<数字><字母><数字>`；**Silicon Labs**：`EFR32*/EFM32*` 型号；
     **Microchip**：`SAMDA/SAMD/SAM*`；**Nordic**：`nRFxx`；**Espressif**：`ESP32*`；
     **Telink**：`TLSR/TCxxx` 或默认 `TC32`；**Infineon**：`XMC/CY8C/CYW/家族 token`；
     **Texas Instruments**：`MSPM0*/AMxxx`。
   最后有通用 `stm32...` 正则兜底。
4. **Gate 与输出。** 若没有读到镜像字节则失败；否则写出 ISA/厂商/MCU 字段及证据和
   `confidence`，供下一阶段用 `has_ghidra_language` 决定是否重导入与分析。模块不开启事务、
   不修改 program。
