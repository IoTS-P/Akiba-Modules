# ARM 基址定位模块 —— ArmBaseLocator

## 分类

- 物联网固件

## 描述

面向 ARM Cortex-M 原始固件的只读基址与复位入口定位模块。它是 `MCUFirmwareBaseLocator`
在 ARM 上的专用精化版本；如果只需要定位结果而不修改 program，它优先于会移动内存块的旧
`ARMBaseFinder` 路径。

## 配置

配置类：`org.iotsplab.akiba.process.ArmBaseLocatorConfig`

```json
{
  "maxVectorEntries": 128,     // 每个候选最大读取的向量表项数
  "minVectorEntries": 4,       // 非零向量项最少数量（不含初始 SP）
  "minClusterVectors": 3,      // 用于约束基址的 reset 簇最少向量数
  "baseAlignment": 4096,       // 主基址对齐（1 KiB）
  "fallbackBaseAlignment": 256,// 主对齐无结果时的回退对齐
  "maxCodeClusters": 3,        // 单张表允许的不同高 16 位代码簇数量
  "verbose": false             // 记录每个候选的评分
}
```

## 数据库列

- `base_address BIGINT`：镜像加载基址。
- `entry_point BIGINT`：胜出向量表的 reset 向量。
- `ivt_start BIGINT`：向量表绝对地址（`base + ivt_image_offset`）。
- `ivt_image_offset BIGINT`：向量表在镜像文件内的偏移。
- `vector_count BIGINT`、`distinct_vectors BIGINT`：向量槽数量与去重后的向量数量。
- `loose_code_hits BIGINT`、`prologue_hits BIGINT`：命中合理 Thumb 代码 / 序言行半字的向量目标数量。
- `score DOUBLE PRECISION`：候选得分。
- `tables_scanned BIGINT`、`elapsed_ms BIGINT`：诊断信息与耗时。

## 补充解释

若镜像大小为 `S`、加载基址为 `B`，所有向量字 `V` 必须满足 `B <= V < B + S`，因此 `B` 位于
`(maxV - S, minV]`。模块按 `baseAlignment` 枚举该区间，而不是枚举所有可能基址；它只用 reset
向量所在的代码簇约束区间，按去重后的向量值计数（Cortex-M 表会重复同一个默认处理函数很多次），
并直接从镜像字节（向量目标处的 Thumb 序言行）评分，不依赖函数列表，因此在内容扩充前也可用。

模块严格只读：不开启事务、不移动内存块、不修改 program 的 image base，也不写入任何分析结果以外
的状态。需要应用基址时，把结果交给后续重导入步骤。旧 `ARMBaseFinder` 仍保留给依赖它自动移动
基址的既有流水线。

## 算法逻辑

1. **向量表候选扫描。** 从镜像每个 4 字节偏移处检查 Cortex-M 向量表头：word 0 为 8 字节对齐的
   初始 SP（`>= 0x1000` 且非 `0xFFFFFFFF`）；word 1 为奇数的 Thumb reset 向量（`>= 0x100`
   且非 `0xFFFFFFFF`）。最多读取 `maxVectorEntries` 项，跳过 0/`0xFFFFFFFF`，并清除每个代码
   指针的 bit 0。若某项的高 16 位引入新的代码簇（与已有簇相差超过 `±0x10`），允许的新簇数量
   不超过 `maxCodeClusters`，超过就停止读取；有效项不足 `minVectorEntries` 的表丢弃。镜像开头
   （偏移 0）的表获得额外评分，因为 Cortex-M 原始镜像通常以向量表开始。
2. **reset 簇约束基址区间。** 只用与 reset 向量高 16 位相差 `±0x10` 且在 `span` 范围内的去重
   向量作为簇——真实表中混入的 RAM 指针和小整数会显著放大区间。对候选簇和 reset 向量，基址
   `B` 必须满足 `maxV - span < B <= minV`；按 `baseAlignment`（默认 1 KiB）枚举区间，若该
   对齐方式没有候选，再尝试 `fallbackBaseAlignment`（256）。
3. **评分。** 对每个 `(base, table)` 候选，把簇内每个向量映射为镜像偏移 `v - B`，统计：
   - **宽松代码起点**（`isLooseCodeStart`：push/push{lr}/sub-sp、literal load、分支、movs、
     索引 load/store）；
   - **严格函数序言**（`isPrologue`：首字节 `0xB4`/`0xB5`/`0xB0`）；
   - 簇大小 `n`。
   得分为 `(60 * looseRatio + 80 * strictRatio) * min(1, n / 16)`，表位于偏移 0 时额外
   +60，主对齐方式额外 +10。按比例评分并加证据上限，避免宽而虚假的大表压过小而真实的表；
   同分时选择更小的基址。
4. **入口选择。** 入口取“在胜出基址下覆盖最多去重向量的表”的 reset 向量（偏移 0 的表额外
   优先）；它与基址评分时选中的表可以不同，因为镜像中可能同时存在 flash 表和重定位到 SRAM
   的副本。
5. **只读保证。** `FlatProgramAPI` 只用于地址转换和读取；不开启事务、不移动内存块、不写入
   program 状态，结果只写入模块输出表。
