# MCUFirmwareBaseLocator

## Category

- IoT Firmware

## Description

Read-only load-base and entry-point locator for raw MCU firmware across architectures. It
chains byte-level strategies (ESP image header, ARM Cortex-M vector table, string address
references, pointer clusters, and generic entry heuristics) and works even when Ghidra has no
language for the image (`DATA` / TC32 / PRU / C6000).

## Configuration

Configuration class: `org.iotsplab.akiba.process.MCUFirmwareBaseLocatorConfig`

```json
{
  "enableArmIvt": true,          // ARM Cortex-M interrupt-vector base/entry search
  "enableEspHeader": true,       // ESP-style image header (magic 0xE9, extended 0xEE)
  "enableStringBase": true,      // String-address-reference base search
  "enablePointerBase": true,     // Pointer-value cluster interval base search
  "minStringLength": 6,          // Minimum printable ASCII string length
  "minStringBaseCount": 8,       // Minimum strings before trying the string strategy
  "minStringMatchRatio": 0.08,   // Minimum fraction of strings referenced for a base
  "minLooseRatioForArm": 0.5,    // Minimum loose code-start ratio for an ARM candidate
  "functionStartWeight": 0.0,    // Optional function-start scoring weight (off by default)
  "maxVectorEntries": 128,       // Largest vector table read per candidate
  "maxPointerClusters": 6,       // Number of pointer-value clusters explored
  "baseAlignment": 4096,         // Primary base candidate alignment
  "fallbackAlignment": 256,      // Fallback alignment when primary yields no candidate
  "verbose": false               // Log every strategy result
}
```

## Database Columns

- `base_address BIGINT`: located load base.
- `entry_point BIGINT`: entry point, when known by the winning strategy.
- `method TEXT`: winning strategy (`esp-header`, `arm-ivt`, `string-base`, `pointer-cluster`, `fallback-zero`, etc.).
- `confidence DOUBLE PRECISION`: strategy confidence.
- `image_size BIGINT`, `strings BIGINT`, `pointers BIGINT`, `vector_count BIGINT`: evidence counts.
- `elapsed_ms BIGINT`: runtime.

## Supplementary Explanation

Strategy order: ESP header (4) > ARM vector table (3) > string pointer references (2) >
pointer clusters (1) > fallback zero (0). Every strategy reads only the raw image bytes, so the
module also answers for architectures Ghidra cannot decode. The ARM strategy is the same
interval/cluster search as `ArmBaseLocator`; for ARM-heavy workflows run `ArmBaseLocator` as a
refinement. The string strategy is a byte-level rebuild of `StringBaseFinder`'s idea without
the decompiler or Python clustering.

The module is read-only: it never opens a transaction, moves memory blocks or rewrites program
state. It returns a finding rather than applying a base; re-import or move blocks explicitly
with the located base in a later step. Legacy `ARMBaseFinder`/`StringBaseFinder` remain for
existing pipelines that mutate or apply bases; new pipelines should prefer this module plus
`ArmBaseLocator`.

## Algorithm

The module first copies the program memory into a byte array indexed from the image start (the
raw image's load base is not assumed to be 0) and optionally records defined function starts
for ARM scoring. It then runs up to four independent strategies on the bytes:

1. **ESP image header.** Require magic `0xE9` at 0, extended-header marker `0xEE` at 8, a
   segment count of 1–16 in the low nibble of byte 1, a non-zero entry at offset 4, and a segment
   table at offset 24. Each segment provides `(load_addr, size)`. If any segment contains the
   entry point, the segment's load address is reported as the base; otherwise the lowest segment
   load address is used. Confidence 0.9 (0.55 when no usable segment table exists, with the entry
   still trusted).
2. **ARM Cortex-M vector table.** Scan every 4-byte offset for a table head: an 8-byte aligned
   initial SP (`>= 0x1000`) and an odd Thumb reset vector. Walk up to `maxVectorEntries`,
   skipping 0/`0xFFFFFFFF`, clearing bit 0, and stopping when more than three distinct code
   clusters (upper 16 bits within `±0x10`) appear. Adjacent overlapping candidates are removed
   by containment dedupe, keeping the widest table of a region. For each table's reset cluster,
   enumerate bases in `(maxV - S, minV]` at `baseAlignment` then `fallbackAlignment`. Score each
   base by `(60 * looseRatio + 80 * strictRatio) * min(1, n / 16)`, +60 when the table
   starts at offset 0, +10 for primary alignment; require `looseRatio >= minLooseRatioForArm`;
   add optional `functionStartWeight` for vectors landing on defined function entries; add
   `strRatio * 120` when the base makes strings referenced by pointer words. The winning table's
   reset vector is the entry.
3. **String address references.** Scan NUL-terminated printable ASCII strings of at least
   `minStringLength` bytes and 4-byte aligned pointer-like words. Sample up to 300 strings and
   900 pointers, build a histogram of `ptr - stringOffset`, take its top 40 candidates, then
   recompute how many full string offsets are actually referenced at `stringOffset + base`.
   Require at least 3 matches and a match ratio of `minStringMatchRatio`; confidence is
   `min(0.85, ratio * 2)`.
4. **Pointer clusters.** Group pointer-like words by their top byte (separating flash, SRAM and
   peripheral address domains), keep the `maxPointerClusters` largest groups (at least 16 words),
   and enumerate bases in `(max - S, min]` at `baseAlignment` then `fallbackAlignment`. Rank by
   the fraction of the group that lands inside the image (`confidence = ratio * 0.6`).

**Candidate selection.** Strategy priority beats raw confidence: `esp-header` (4) >
`arm-ivt` (3) > `string-pointer` (2) > `pointer-cluster` (1) > `fallback-zero` (0); within one
strategy confidence decides. If no strategy finds anything, a `fallback-zero` candidate
(`base=0`, confidence 0.05) is emitted for link-time-zero images such as TC32/PRU dumps instead
of failing. On any strategy whose entry is unknown, `genericEntry(base)` looks in the first 512
bytes for a pointer-like word (clearing Thumb bit 0) that lands inside the image on bytes that
do not look like padding/ASCII; otherwise it reports the base itself when byte 0 looks like code.
