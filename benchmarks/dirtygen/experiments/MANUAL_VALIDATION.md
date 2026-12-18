# 当前测试范围与手动验证入口

本文件是范围索引，不复制运行手册。唯一的路径初始化、构建、执行、控制文件、
解析及完整性操作说明位于 [plans/README.md](plans/README.md)。
YAML 字段语义见 [README.md](README.md)。

所有仿真计划使用共享Server：必须在run前完成主手册的Server启动和READY检查，
结束或维护暂停后执行stop。固件build不会启动Server。random-inputs仅生成输入。

## 1. 实际交付的计划

[SAME_PTE 和多 hart 随机访问](MC_RANDOM_ACCESS.md) 从两份配置生成三个计划，另含
12 个 SAME_PTE Gate 请求、80 个随机 Gate 请求、1100 个正式请求和 275 个参考请求。
下表只列预先展开的计划。MC ACCESS V4 另有 80 个 Gate 和 280 个正式请求。

所有路径以下表的 `plans/` 为起点；完整任务、依赖及配置见
[catalog.yaml](plans/catalog.yaml)，目录均真实存在，不是占位 PLAN_DIR。

| 目录 | 仿真进程 | 范围 |
|---|---:|---|
| perf-single | 128 | 8个选择、B0–B3、I0–I3 |
| perf-mc-gate | 36 | H1/H2/H4、3 workload、B2/B3、architecture/RVLS |
| perf-mc-architecture | 144 | H1/H2/H4、3 workload、B0–B3、I0–I3 |
| wp-epoch-gate | 24 | legacy measurement、6配置、两backend及两mode |
| wp-epoch-architecture | 68 | legacy measurement、17配置、E0/E1 |
| mc-repeat-gate | 48 | REPEAT_PRIVATE/SHARED、H1/H2/H4、R1/4096，两backend及两mode |
| mc-repeat-architecture | 96 | REPEAT_PRIVATE/SHARED、H1/H2/H4、R1/8/128/4096、E0/E1 |
| rearm-optimized-gate | 8 | H1 UNIQUE/1、128，两backend及两mode |
| rearm-optimized | 16 | optimized measurement、H1四规模、E0/E1 |
| rearm-legacy | 16 | legacy measurement、H1四规模、E0/E1 |
| h1-random-gate | 12 | 3 pattern、workload seed 2、两backend及两mode |
| h1-random-architecture | 36 | 3 pattern × 3 seed × 2 backend × E0/E1 |
| h1-random-no-tracking | 9 | 同执行器的独立runtime reference |
| h1-random-ptw-tlb-gate | 12 | 启用PTW-TLB的random gate |
| h1-random-ptw-tlb-architecture | 36 | 启用PTW-TLB的random architecture |
| h1-random-ptw-tlb-no-tracking | 9 | 启用PTW-TLB的独立reference |
| buffer-boundary | 6 | H1/H2/H4、architecture/RVLS边界测试 |
| buffer-pressure | 18 | H1/H2/H4、三组压力配置、两mode |

`random-inputs/`是九份确定性输入及独立oracle的准备入口，不是仿真矩阵。
当前MC architecture计划明确含每个block的H1，因此为144进程，
**不是历史报告的108进程矩阵**；不要将二者数量或结果混称。

交付的任务数据未经新的硬件运行。各目录的离线路径检查不是功能PASS。
gate依赖由用户审核解析和trace结果后人工放行，执行器不会自动认证gate。

## 2. 离线工具验证

按运行手册进入 dirtygen 目录并初始化变量后：

```sh
make test-offline
python3 -m compileall -q tools tests
git diff --check
```

测试使用版本化合成输入与假进程，不启动真实矩阵。
两项ISA预建artifact集成默认跳过；需要时显式提供
`DIRTYGEN_ISA_TEST_INPUTS`，格式见
[isa-artifacts.example.yaml](../tests/data/isa-artifacts.example.yaml)。
缺少artifact不隐式构建。测试总数以本次实际输出为准。

## 3. 各阶段的结论边界

| 阶段 | 可以说明 | 不能说明 |
|---|---|---|
| execute | 命令退出状态、实际顺序和运行记录 | 固件或RVLS正确 |
| parse | 所选console协议、身份和固件错误信号 | 未采集的trace生命周期 |
| shdlt_validation | 所选物理事件生命周期 | 完整CAS/架构store关联 |
| wp_measurement_trace | MC REPEAT的ELF/执行身份、完整trace归属与所选功能配对 | 无trace时的物理事件；跨运行固定winner |
| comparison | 所选report配对与数值统计 | 全历史campaign认证 |
| files | 所列文件与冻结hash匹配 | 实验正确或性能因果 |

`NOT_COLLECTED`不等于0。NO_TRACKING仅为
`GUEST_WORKLOAD_ONLY / REFERENCE_ONLY`，不是第三个epoch backend。
失败数据由人工检查；不自动重试、诊断重放或筛除失败sample。

## 4. 尚未交付为可直接运行计划的范围

当前目录不包含core correctness、完整ISA、Spike minimum、PMP/observer、
PREFILLED、多轮历史重放，也没有单独的rearm跨实现/PTW-TLB跨配置/contention
分析计划。这些工具或fixture仍存在，但不能因模块可导入就宣称计划已交付。

现有analysis模块的完整数据契约在 [README.md](README.md)：
`perf_compare`、`perf_mc_compare`、`wp_epoch_compare`、`h1_random`、
`h1_random_ptw_tlb`、`wp_rearm_optimization`、`shdlt_contention`、
`perf_mc_results`。其中未列入实际目录的分析，需另行提供明确source/pair或
trace边界数据；不能用不存在的文件名作为可复制命令。
`single.yaml`、`pair.yaml`、`pair-comparison.yaml`和
`tests/data/`是接口/合成样例，不是完整实测矩阵。

## 5. 历史报告与生成产物

根目录 `SHDLT_*REPORT.md`、`SHDLT_*AUDIT*.md`、
`SHDLT_COMPLETE_AUDIT_HANDOFF.md`及`AUDIT.md`记录各自版本的事实，
不作为当前执行手册。旧路径按各报告的script-path provenance commit查询；
历史数字、命令和PASS/FAIL不改写成当前状态。

所有 `build/`、console、trace、ELF、执行记录、parsed report、comparison和hash
manifest均为生成产物。当前代码与单元测试不隐式依赖ignored目录。
运行前后的文件完整性由独立工具显式生成/核验；不能刷新旧清单来替代验证。
