# 函数恢复模块 —— FunctionFinder

## 分类

- 物联网固件

## 描述

恢复 Ghidra 自动分析漏掉的函数。当前实现是架构无关的，不再局限于 Thumb/ARM 固件；
它替换了早期只做暴力 Thumb 搜索的实现，同时保持模块名与结果表不变。

## 配置

配置类：`org.iotsplab.akiba.process.FunctionFinderConfig`

```json
{
  "scanCallSites": true,          // 字节级调用点解码（Thumb BL/BLX/B.W、RISC-V JAL/C.JAL/C.J、AArch64 BL/B）
  "scanInstructionCalls": true,   // 从 Ghidra 已反汇编指令中收集直接调用目标
  "includeBranchTargets": true,   // 将无条件分支目标作为尾调用候选
  "restoreDeadLoops": true,       // 恢复死循环中断处理函数（目前为 Thumb 编码）
  "prologuePrefilter": false,     // 间隙候选先要求像函数序言再尝试
  "secondGapPass": true,          // 批分析结束后再跑一趟间隙扫描
  "alignmentOverride": 0,         // 间隙扫描步长；0 使用语言定义的指令对齐
  "verbose": false                // 在 debug 级别记录每个候选
}
```

## 数据库列

- `language TEXT`：program 的 Ghidra 语言 id。
- `isa TEXT`：实际选用的解码策略（`arm-thumb`、`arm`、`riscv`、`aarch64`、`xtensa`、`generic`）。
- `functions_before BIGINT`、`functions_after BIGINT`：运行前后的函数数量。
- `alignment BIGINT`：实际使用的间隙扫描步长。
- `call_sites BIGINT`：字节级解码出的调用点数量。
- `inst_call_sites BIGINT`：从已有指令中收集的直接调用目标数量。
- `prologue_candidates BIGINT`：通过可选序言预筛的间隙候选数量。
- `created_by_call BIGINT`、`created_in_gap BIGINT`：由调用目标 / 间隙扫描创建的函数数量。
- `removed_by_epilogue BIGINT`：未通过尾声检查而被回滚的候选函数数量。
- `dead_loops BIGINT`：恢复的死循环处理函数数量。
- `call_skipped_existing BIGINT`、`call_out_of_range BIGINT`、`call_no_function BIGINT`、`call_misaligned BIGINT`：调用目标处理结果统计。
- `inst_snapshots TEXT`、`elapsed_ms BIGINT`：阶段诊断快照与耗时。

## 补充解释

模块先在存在解码器的架构上从原始镜像里按字节解码调用目标，然后在一趟批处理中扫描已知函数
之间的空隙，并对间隙候选先做尾声检查再保留。批分析结束后再跑一趟间隙扫描，补回早期“每建一个
函数就分析一次”带来的级联发现。没有字节级解码器的架构则从 Ghidra 已反汇编指令中收集直接调用目标。

ARM 说明：只有向量表表明是 Thumb 固件时才启用字节级 Thumb 解码；Cortex-R（ARM 状态）走通用路径。
扫描只覆盖已初始化内存块；间隙候选失败时只清理到下一个已有指令，避免 RISC-V 这类变长指令集
误删已有代码。

读写属性：本模块会创建函数和代码单元，必须在副本上以 `writable()` 运行，不能作用于原始镜像。

## 算法逻辑

1. **准备与 ISA 配置。** 只收集已初始化内存块作为扫描区间（`blockRanges`）；间隙扫描步长
   默认取 `program.language.instructionAlignment`（Xtensa 1、RISC-V 2、AArch64 4），可用
   `alignmentOverride` 覆盖。按语言 id 选择 ISA 配置：
   - `ARM:*` 且判定为 Thumb → Thumb 字节级调用解码、死循环恢复；
   - `ARM:*` 非 Thumb → `arm32`，暂无字节级解码；
   - `RISCV:*` → RISC-V 字节解码；`AARCH64:*` → AArch64 字节解码；
   - 其它 → `generic`，只用指令级调用收集。
   Thumb 判据读取已初始化镜像的前 16 个向量字：第 0 个是初始 SP 跳过；奇数项 ≥ 2 且奇数项
   多于偶数项即判为 Thumb。这里**不要求**目标落在镜像内，因此加载基址为 0 的原始副本仍能识别
   向量值仍为 `0x08xxxxxx` 的固件。
2. **字节级调用点解码。** 在间隙扫描前，遍历已初始化内存中所有 2/4 字节对齐、且尚未被指令
   覆盖的位置：
   - **Thumb**：`BL`/`BLX`（T1）及可选 `B.W`（T4），由两个半字重组
     `S:J1:imm10:J2:imm11:0`（`I = NOT(J xor S)`），从 bit 24 符号扩展 25 位偏移，加到
     `PC = 地址 + 4`，并保留 bit 0（Thumb interworking 位）。
   - **RISC-V**：`JAL`（opcode `0x6F`，`rd=x1/x5` 算调用，`rd=x0` 仅作尾跳）按
     `imm[20|10:1|11|19:12]` 重组并从 bit 20 符号扩展；压缩 `C.JAL`/`C.J`（quadrant 01）
     按散列位拼出 11 位偏移并从 bit 11 符号扩展。
   - **AArch64**：`BL`/`B`（高 6 位 `0b100101`/`0b000101`）低 26 位左移 2，从 bit 27 符号扩展。
   解码出的目标交给函数创建；落在已有指令内部的地址视为解码误命中跳过。
3. **死循环恢复（Thumb）。** 在已初始化半字中查找 `0xE7FE`（`b .`）和 `0xF7FF 0xBFFE`
   （`b.w .`），对尚无函数/指令的位置创建处理函数；死循环没有普通跳转尾声，因此不做尾声检查。
4. **间隙扫描。** 在已有函数体之间（及首函数前、末函数后）扫描仅与已初始化块相交的空隙，按
   语言对齐步进；跳过已有指令/函数以及 0x00/0xFF 填充。对候选先用复用的 `Disassembler`
   以完整已初始化范围、开启流程跟踪反汇编并建函数，再做架构无关的 pcode 尾声检查
   （`defaultFunctionEpilogueMatcher`）。失败候选的回滚由 `AsmCodeClearer` **限制到下一个
   原有指令**，避免删掉与候选代码首尾相接的既有代码。`prologuePrefilter` 可只尝试
   `push` / `push {..,lr}` / `sub sp` 半字（默认关闭以保留召回）。
5. **批分析与第二趟间隙扫描。** `AutoAnalysisManager.initializeOptions()` 只调一次；
   第一趟间隙扫描后统一 `startAnalysis()` / `waitForAnalysis()`，随后再跑一趟间隙扫描
   （`secondGapPass` 开启时），补回早期逐候选分析带来的级联发现。
6. **指令级调用目标。** 分析结束后遍历所有指令：末条 pcode 为 `PcodeOp.CALL` 且首操作数为
   `Address` 即直接调用；在已初始化范围内的目标去重后直接建函数（同样不做间隙尾声检查）。
   该步骤放在分析**之后**，因为分析前这些目标仍是未定义字节。
7. **统计。** 记录运行前后函数数、解码调用点、指令调用目标、间隙候选、调用创建/间隙创建、
   尾声回滚、死循环及各类拒绝原因；`inst_snapshots` 分阶段记录指令数用于发现净指令损失。
