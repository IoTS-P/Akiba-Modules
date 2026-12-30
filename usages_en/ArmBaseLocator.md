# ArmBaseLocator

## Category

- IoT Firmware

## Description

Read-only load-base and reset-entry locator for ARM Cortex-M raw firmware images. It is the
ARM-specific counterpart of `MCUFirmwareBaseLocator` and the preferred replacement for the
mutating `ARMBaseFinder` path when only a finding is needed.

## Configuration

Configuration class: `org.iotsplab.akiba.process.ArmBaseLocatorConfig`

```json
{
  "maxVectorEntries": 128,     // Largest vector table read per candidate
  "minVectorEntries": 4,       // Minimum non-zero vector words (excluding MSP)
  "minClusterVectors": 3,      // Minimum reset-cluster vectors used to constrain the base
  "baseAlignment": 4096,       // Primary base alignment (1 KiB)
  "fallbackBaseAlignment": 256,// Fallback alignment when the primary one finds nothing
  "maxCodeClusters": 3,        // Maximum distinct upper-16-bit code clusters in one table
  "verbose": false             // Log every scored candidate
}
```

## Database Columns

- `base_address BIGINT`: load base of the image.
- `entry_point BIGINT`: reset vector of the winning table.
- `ivt_start BIGINT`: absolute address of the vector table (`base + ivt_image_offset`).
- `ivt_image_offset BIGINT`: vector table offset inside the image file.
- `vector_count BIGINT`, `distinct_vectors BIGINT`: vector slots and distinct vector values.
- `loose_code_hits BIGINT`, `prologue_hits BIGINT`: vector targets landing on plausible Thumb code / prologue halfwords.
- `score DOUBLE PRECISION`: candidate score.
- `tables_scanned BIGINT`, `elapsed_ms BIGINT`: diagnostics and runtime.

## Supplementary Explanation

For a raw image of size `S` loaded at base `B`, every vector word `V` must lie in `[B, B + S)`,
so `B` lies in `(maxV - S, minV]`; the module enumerates that interval at `baseAlignment` instead
of scanning every possible base. It uses the reset vector's own code cluster to bound the
interval, counts distinct vector values (Cortex-M tables repeat a default handler many times),
and scores candidates from the image bytes themselves (Thumb prologue halfwords at vector
targets) rather than from the function list, so it works before content recovery.

The module is strictly read-only: it opens no transaction, never moves memory blocks and never
changes the program's image base. It never modifies the program; pass its result to a later
re-import step when the base needs to be applied. Old `ARMBaseFinder` remains available for
existing pipelines that expect it to apply the base.

## Algorithm

1. **Vector-table candidate scan.** Starting at every 4-byte offset of the image, require a
   Cortex-M table head: word 0 is an 8-byte aligned initial SP (`>= 0x1000`, not `0xFFFFFFFF`);
   word 1 is an odd Thumb reset vector (`>= 0x100`, not `0xFFFFFFFF`). Walk up to
   `maxVectorEntries` slots, skipping zero/`0xFFFFFFFF` entries and clearing bit 0 of each code
   pointer. A word whose upper 16 bits introduce a **new code cluster** (more than `±0x10` from
   all clusters seen so far) is allowed only until `maxCodeClusters` is reached, then the table
   walk stops; tables with fewer than `minVectorEntries` entries are dropped. A table held as
   the image's first bytes gets a scoring bonus because Cortex-M raw images normally start with
   the vector table.
2. **Base interval from the reset cluster.** Only the distinct vectors whose upper 16 bits are
   within `±0x10` of the reset vector's cluster and within `span` of it are used — RAM pointers
   and small integers in real tables would otherwise widen the interval. For a candidate cluster
   and reset vector, the base `B` must satisfy `maxV - span < B <= minV`; the interval is
   enumerated at `baseAlignment` (default 1 KiB), and if that produces no candidate the
   `fallbackBaseAlignment` (256) pass is tried.
3. **Scoring.** For each `(base, table)` candidate, map every cluster vector to an image offset
   `v - B` and count:
   - **loose code starts** (`isLooseCodeStart`: push/push{lr}/sub-sp, literal loads, branches,
     movs, indexed loads/stores);
   - **strict prologues** (`isPrologue`: top byte `0xB4`/`0xB5`/`0xB0`);
   - group size `n`.
   The score is `(60 * looseRatio + 80 * strictRatio) * min(1, n / 16)` plus 60 when the table
   starts at offset 0 and +10 for the primary alignment. Ratio-based scoring with an evidence
   cap prevents a wide, mostly bogus table from outranking a small real one. Ties prefer the
   smaller base.
4. **Entry selection.** The entry is the reset vector of the table that covers the most distinct
   vectors at the winning base (tables starting at offset 0 get an additional preference);
   this is separate from the base-scoring table vote because images may carry both a flash table
   and a relocated SRAM copy.
5. **Read-only guarantee.** `FlatProgramAPI` is used only for address translation and reads.
   No transaction is opened, no memory block is moved and no program state is written; the
   result is recorded only through the module's output table.
