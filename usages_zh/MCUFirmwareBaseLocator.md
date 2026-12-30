# 通用 MCU 固件基址定位模块 —— MCUFirmwareBaseLocator

## 分类

- 物联网固件

## 描述

面向多架构原始 MCU 固件的只读基址与入口定位模块。它串联多种字节级策略（ESP 镜像头、
ARM Cortex-M 向量表、字符串地址引用、指针簇、通用入口启发式），即使 Ghidra 不认识镜像架构
（`DATA` / TC32 / PRU / C6000）也能给出结果。

## 配置

配置类：`org.iotsplab.akiba.process.MCUFirmwareBaseLocatorConfig`

```json
{
  "enableArmIvt": true,          // ARM Cortex-M 中断向量表基址/入口搜索
  "enableEspHeader": true,       // ESP 风格镜像头（魔数 0xE9，扩展头 0xEE）
  "enableStringBase": true,      // 字符串地址引用基址搜索
  "enablePointerBase": true,     // 指针值簇区间基址搜索
  "minStringLength": 6,          // 可打印 ASCII 字符串最小长度
  "minStringBaseCount": 8,       // 尝试字符串策略前的最少字符串数量
  "minStringMatchRatio": 0.08,   // 接受基址所需的最少字符串引用比例
  "minLooseRatioForArm": 0.5,    // ARM 候选所需的最少宽松代码起点比例
  "functionStartWeight": 0.0,    // 可选的函数起点评分权重（默认关闭）
  "maxVectorEntries": 128,       // 每个候选最大读取的向量表项数
  "maxPointerClusters": 6,       // 尝试的指针值簇数量
  "baseAlignment": 4096,         // 主基址对齐
  "fallbackAlignment": 256,      // 主对齐无候选时的回退对齐
  "verbose": false               // 记录每种策略的结果
}
```

## 数据库列

- `base_address BIGINT`：定位出的加载基址。
- `entry_point BIGINT`：胜出策略给出的入口地址（已知时）。
- `method TEXT`：胜出策略（`esp-header`、`arm-ivt`、`string-base`、`pointer-cluster`、`fallback-zero` 等）。
- `confidence DOUBLE PRECISION`：策略置信度。
- `image_size BIGINT`、`strings BIGINT`、`pointers BIGINT`、`vector_count BIGINT`：证据统计。
- `elapsed_ms BIGINT`：耗时。

## 补充解释

策略优先级：ESP 头（4）> ARM 向量表（3）> 字符串指针引用（2）> 指针簇（1）> 零基址回退（0）。
所有策略只读取镜像字节，因此也能处理 Ghidra 无法解码的架构。ARM 策略与 `ArmBaseLocator`
相同，是区间/代码簇搜索；ARM 为主的工作流可用 `ArmBaseLocator` 进一步精化。字符串策略是
`StringBaseFinder` 思路的字节级重建，不依赖反编译器和 Python 聚类。

模块只读：不开启事务、不移动内存块、不修改 program 状态。它只返回定位结果，不应用基址；
需要应用时请把结果交给后续的重导入或显式移动步骤。旧 `ARMBaseFinder` / `StringBaseFinder`
仍保留给依赖其修改/应用基址行为的既有流水线；新流水线优先使用本模块与 `ArmBaseLocator`。

## 算法逻辑

模块先把 program 内存按镜像起始地址复制为字节数组（不假设加载基址为 0），并按需记录已定义
函数的起始偏移供 ARM 评分使用，然后依次运行最多四种独立策略：

1. **ESP 镜像头。** 要求偏移 0 为魔数 `0xE9`、偏移 8 为扩展头标记 `0xEE`、字节 1 低 4 位
   的段数为 1–16、偏移 4 的入口非 0，且偏移 24 有段表。每段给出 `(load_addr, size)`；若入口
   落在某段内则报告该段加载地址为基址，否则取最小段加载地址。置信度 0.9（无可用段表时 0.55，
   入口仍可信）。
2. **ARM Cortex-M 向量表。** 从每个 4 字节偏移扫描表头：8 字节对齐的初始 SP（`>= 0x1000`）
   与奇数 Thumb reset 向量。最多读取 `maxVectorEntries` 项，跳过 0/`0xFFFFFFFF`、清 bit 0，
   引入超过 3 个不同代码簇（高 16 位相差 `±0x10`）时停止。相邻重叠候选做包含去重，保留该区域
   最宽的表。对每张表的 reset 簇按 `baseAlignment` 再 `fallbackAlignment` 枚举
   `(maxV - S, minV]` 内的基址；得分为
   `(60 * looseRatio + 80 * strictRatio) * min(1, n/16)`，表在偏移 0 加 60，主对齐加 10；
   要求 `looseRatio >= minLooseRatioForArm`；可选 `functionStartWeight` 对落在已定义函数
   起点的向量加权；若基址使字符串被指针引用，再加 `strRatio * 120`。胜出表的 reset 向量即入口。
3. **字符串地址引用。** 扫描 NUL 结尾、长度 ≥ `minStringLength` 的可打印 ASCII 字符串与
   4 字节对齐指针字。最多采样 300 个字符串、900 个指针，统计 `ptr - stringOffset` 直方图，
   取前 40 个候选，再用全部字符串验证 `stringOffset + base` 是否被指针引用；要求至少 3 个
   命中且命中比例 ≥ `minStringMatchRatio`；置信度 `min(0.85, ratio * 2)`。
4. **指针簇。** 按指针字最高字节分组（区分 flash、SRAM、外设地址域），取最大的
   `maxPointerClusters` 组（每组至少 16 个字），按主对齐再回退对齐枚举 `(max - S, min]`
   内基址；按落入镜像内的比例排序（`confidence = ratio * 0.6`）。

**候选选择。** 策略优先级高于原始置信度：`esp-header`(4) > `arm-ivt`(3) > `string-pointer`(2)
> `pointer-cluster`(1) > `fallback-zero`(0)；同策略内比较置信度。所有策略都无结果时，为
TC32/PRU 这类链接基址为 0 的镜像输出 `fallback-zero` 候选（base=0，置信度 0.05），而不是失败。
若胜出策略未给出入口，`genericEntry(base)` 在前 512 字节中找落在镜像内、且起始字节不像填充或
ASCII 文本的指针字（清除 Thumb bit 0）；否则若字节 0 看起来像代码，就报基址本身。
