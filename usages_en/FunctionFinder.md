# FunctionFinder

## Category

- IoT Firmware

## Description

Recovers functions that Ghidra's auto-analysis missed, using a path that works across
architectures rather than only Thumb/ARM firmware. Replaces the earlier brute-force
Thumb-only implementation while keeping the same module name and table.

## Configuration

Configuration class: `org.iotsplab.akiba.process.FunctionFinderConfig`

```json
{
  "scanCallSites": true,          // Decode byte-level call sites (Thumb BL/BLX/B.W, RISC-V JAL/C.JAL/C.J, AArch64 BL/B)
  "scanInstructionCalls": true,   // Collect direct call targets from instructions Ghidra already disassembled
  "includeBranchTargets": true,   // Count unconditional branch targets as tail-call candidates
  "restoreDeadLoops": true,       // Restore dead-loop interrupt handlers (Thumb encodings today)
  "prologuePrefilter": false,     // Require a function-shaped prologue before trying a gap candidate
  "secondGapPass": true,          // Run the gap scan again after the batched analysis
  "alignmentOverride": 0,         // Gap scan step; 0 uses the language's reported instruction alignment
  "verbose": false                // Log per-candidate detail at debug level
}
```

## Database Columns

- `language TEXT`: Ghidra language id of the program.
- `isa TEXT`: ISA profile chosen for decoding (`arm-thumb`, `arm`, `riscv`, `aarch64`, `xtensa`, `generic`).
- `functions_before BIGINT`, `functions_after BIGINT`: function count before and after the run.
- `alignment BIGINT`: gap scan step actually used.
- `call_sites BIGINT`: byte-level call sites decoded.
- `inst_call_sites BIGINT`: direct-call targets collected from existing instructions.
- `prologue_candidates BIGINT`: gap candidates that passed the optional prologue prefilter.
- `created_by_call BIGINT`, `created_in_gap BIGINT`: functions created from call targets vs gap scans.
- `removed_by_epilogue BIGINT`: speculative gap candidates rejected by the epilogue test and rolled back.
- `dead_loops BIGINT`: dead-loop handlers restored.
- `call_skipped_existing BIGINT`, `call_out_of_range BIGINT`, `call_no_function BIGINT`, `call_misaligned BIGINT`: call-target outcomes.
- `inst_snapshots TEXT`, `elapsed_ms BIGINT`: diagnostic snapshots and runtime.

## Supplementary Explanation

The module first decodes call targets from the raw image where a decoder exists, then scans the
free gaps between known functions in one batched pass, running the epilogue test on gap
candidates before they are kept. A second gap pass after `AutoAnalysisManager.startAnalysis()`
restores the cascade that per-candidate analysis used to provide. For architectures without a
byte-level decoder it falls back to direct-call targets in instructions Ghidra has already
disassembled.

ARM note: byte-level Thumb decoding only runs when the vector table shows a Thumb firmware;
Cortex-R images (ARM state) are handled by the generic path. Only initialized memory blocks are
scanned, and failed gap candidates are cleared only up to the next existing instruction so a
variable-length ISA (RISC-V) cannot lose its existing code.

Read/write: this module creates functions and code units. Run it with `writable()` on a copy,
after the program has its correct language and base, and never on an original image.

## Algorithm

1. **Preparation and ISA profile.** Only initialized memory blocks are collected as address
   ranges (`blockRanges`). The gap-scan step comes from `program.language.instructionAlignment`
   unless `alignmentOverride` is set (Xtensa 1, RISC-V 2, AArch64 4). The ISA profile is chosen
   from the language id:
   - `ARM:*` + Thumb firmware → byte-level Thumb call decoder, dead-loop recovery;
   - `ARM:*` without Thumb → `arm32`, no byte decoder yet;
   - `RISCV:*` → RISC-V byte decoder; `AARCH64:*` → AArch64 byte decoder;
   - anything else → `generic`, instruction-level call collection only.
   Thumb detection reads the first 16 vector words of the initialized image: word 0 is the
   initial SP and is skipped; at least two odd-valued entries and more odd than even entries
   means Thumb. The targets are deliberately **not** required to lie inside the image, so a raw
   copy loaded at base 0 still recognizes an image whose vector values retain `0x08xxxxxx`.
2. **Byte-level call-site decoding.** Before gap scanning, every 2/4-byte aligned position in
   initialized memory that is not already covered by an instruction is inspected:
   - **Thumb** — `BL`/`BLX` (T1) and optionally `B.W` (T4): decode the two halfwords,
     reconstruct `S:J1:imm10:J2:imm11:0` with `I = NOT(J xor S)`, sign-extend the 25-bit
     offset from bit 24, add `PC = address + 4`, and keep bit 0 (Thumb interworking bit).
   - **RISC-V** — `JAL` (opcode `0x6F`, `rd = x1/x5` is a call; `rd = x0` only for branch
     targets): reassemble `imm[20|10:1|11|19:12]`, sign-extend from bit 20. Compressed
     `C.JAL` / `C.J` (quadrant 01) reassemble the scattered 11-bit offset and sign-extend from
     bit 11.
   - **AArch64** — `BL` / `B` (top 6 bits `0b100101` / `0b000101`): low 26 bits shifted left by
     2, sign-extended from bit 27.
   Each decoded target is passed to function creation; targets in the middle of an existing
   instruction are discarded as decoder false positives.
3. **Dead-loop recovery (Thumb).** Scan initialized halfwords for `0xE7FE` (`b .`) and
   `0xF7FF 0xBFFE` (`b.w .`) where no function/instruction exists yet, and create the handler
   without the epilogue check (a dead loop legitimately has no jump epilogue).
4. **Gap scan.** Between existing function bodies (and before the first / after the last
   function), scan only gaps intersected with initialized blocks, stepping by the language
   alignment. Skip addresses already in an instruction/function and zero/erase fill. Only when
   a candidate is tried: create function via a reused `Disassembler` with the full initialized
   range and flow-following enabled, then run the architecture-independent pcode epilogue test
   (`defaultFunctionEpilogueMatcher`). A failed gap candidate is rolled back with
   `AsmCodeClearer` **bounded by the next pre-existing instruction**, so code contiguous with
   the speculative body is never deleted. `prologuePrefilter` can restrict candidates to
   `push` / `push {..,lr}` / `sub sp` halfwords (off by default to preserve recall).
5. **Batched analysis and second gap pass.** `AutoAnalysisManager.initializeOptions()` runs
   once; `startAnalysis()` / `waitForAnalysis()` run once after the first gap pass, then a
   second gap pass runs (when `secondGapPass` is enabled) to recover the cascade that
   per-candidate analysis used to provide.
6. **Instruction-level call targets.** After analysis, iterate all instructions: a direct call
   is the last pcode op `PcodeOp.CALL` whose first operand is an `Address`; deduplicate targets
   inside the initialized range and create them as functions (again without the gap epilogue
   check). This runs **after** analysis because before it the targets are still undefined bytes.
7. **Data counters.** The module records functions before/after, decoded call sites, instruction
   call targets, gap candidates, created-by-call/in-gap, epilogue removals, dead loops and
   target rejection reasons; `inst_snapshots` records instruction counts at each stage to detect
   net code loss.
