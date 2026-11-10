# 手动验证：执行、解析、审计、统计、文件清单

各段由用户分别调用，上一段失败先人工定位，不自动重跑或修复输入。
本文是当前入口说明，不是一个自动总控程序。以下`build/`文件均是生成产物。

## 1. 工具自身的离线验证（可直接执行）

从VexiiRiscv根目录：

```sh
cd ext/NaxSoftware/benchmarks/dirtygen
make test-offline
python3 -m compileall -q tools tests
git diff --check
```

测试使用版本化合成输入和假进程，不启动真实矩阵。两项ISA预建artifact集成默认跳过；需要时显式提供`DIRTYGEN_ISA_TEST_INPUTS`，见`tests/data/isa-artifacts.example.yaml`，不会自动构建。

## 2. 用户数据与新运行

所有后续命令从dirtygen目录执行。先设置两个实际绝对路径：

```sh
WORKSPACE=/absolute/path/to/VexiiRiscv
PLAN_DIR=/absolute/path/to/user-plans
```

`PLAN_DIR`由用户提供，不是工具暗中创建的矩阵。`execution.yaml`列出完整argv/env/cwd、每项timeout及唯一输出目录；`parsing.yaml`列出对应execution.json、console及协议；各比较YAML列出完整source和pairs。不要把示意样例的少量任务当作完整矩阵。

`experiments/single.yaml`和`pair.yaml`是执行/解析/files样例；命令缺少具体CPU参数，只能作为编辑起点。`pair-comparison.yaml`是实际WP比较接口样例。当前不会按suite名自动补齐遗漏的任务，也不会认证用户选中的子集为全矩阵。

只在需要新数据时执行；已有标准report可直接进入第4节：

```sh
python3 -m tools.campaigns.execute --plan "$PLAN_DIR/execution.yaml" \
  --root "$WORKSPACE" --output "$WORKSPACE/build/manual-execution-state"
```

用户必须提供独立Mill/Spinal工作空间及测试名称。执行器的completed仅表示命令全部退出0，不代表固件PASS。并发、顺序、block barrier来自YAML，不在代码中补造。

暂停/恢复：指定`--control /absolute/control.json`，将其jobs改成0即停止新发射并等在途完成；恢复正数后使用同一命令加`--resume`。running/failed/completed状态不得伪装为paused恢复。

## 3. 解析与独立审计

```sh
python3 -m tools.reporting.parse --inputs "$PLAN_DIR/parsing.yaml" --root "$WORKSPACE"
```

解析坏console、失败退出或不完整记录会报错，不自动再执行。无需重复解析已经存在的标准report。

若本轮用户选择了真实ELF/trace，分别执行对应审计，例如：

```sh
python3 -m tools.audits.wp_rearm_optimized --inputs "$PLAN_DIR/rearm-elf.yaml" \
  --root "$WORKSPACE" --output "$WORKSPACE/build/manual-rearm-audit.json"
python3 -m tools.audits.shdlt_validation --inputs "$PLAN_DIR/lifecycles.yaml" \
  --root "$WORKSPACE" --output "$WORKSPACE/build/manual-lifecycles.json"
```

没有采集trace时不执行虚假的生命周期认证；保持NOT_COLLECTED。完整物理/CAS/有效提交关联用第4节contention工具，不把lifecycle-only检查等同完整正确性认证。各ELF审计数据格式见README，缺失ELF不触发构建。

## 4. 全部当前统计入口的命令组合

以下覆盖所有现有analysis模块，不表示下列YAML已存在或覆盖所有历史source。每份用户YAML必须列出其所需的全部配置、block和repetition；选择多少行就只分析多少行。输出目录需不存在，每次手动验证换一个新的输出父目录：

```sh
OUT="$WORKSPACE/build/manual-analysis"
python3 -m tools.analysis.perf_compare --inputs "$PLAN_DIR/perf.yaml" --root "$WORKSPACE" --output "$OUT/perf"
python3 -m tools.analysis.perf_mc_compare --inputs "$PLAN_DIR/perf-mc.yaml" --root "$WORKSPACE" --output "$OUT/perf-mc"
python3 -m tools.analysis.wp_epoch_compare --inputs "$PLAN_DIR/wp-epoch.yaml" --root "$WORKSPACE" --output "$OUT/wp-epoch"
python3 -m tools.analysis.h1_random --inputs "$PLAN_DIR/random.yaml" --root "$WORKSPACE" --output "$OUT/random"
python3 -m tools.analysis.h1_random_ptw_tlb --inputs "$PLAN_DIR/ptw-tlb.yaml" --root "$WORKSPACE" --output "$OUT/ptw-tlb"
python3 -m tools.analysis.wp_rearm_optimization --inputs "$PLAN_DIR/rearm.yaml" --root "$WORKSPACE" --output "$OUT/rearm"
python3 -m tools.analysis.shdlt_contention --inputs "$PLAN_DIR/contention.yaml" --root "$WORKSPACE" --output "$OUT/contention"
python3 -m tools.analysis.perf_mc_results --inputs "$PLAN_DIR/mc-results.yaml" --root "$WORKSPACE" --output "$OUT/mc-results"
```

逐条检查退出码，任一失败先停止人工检查，不因后续命令成功覆盖前面的失败。也可在自行保存的shell命令清单开头加入`set -e`，这不是工具的自动重试策略。

| 数据族 | 用户数据与适用范围 |
|---|---|
| single perf | B0–B3标准report，显式baseline组合，示例`tests/data/analysis/perf.yaml` |
| MC perf | hart/workload/block组合，PREFILLED需要选定trace；示例`perf_mc.yaml` |
| WP/SHDLT | 同profile的WP/SHDLT、可选独立NO_TRACKING；示例`wp_epoch.yaml` |
| H1 random | 每个pattern/seed/block的同数组WP/SHDLT及reference |
| PTW-TLB | 同输入的with/without映射，绝不跨profile拼倍率；示例`tlb.yaml` |
| rearm | legacy/optimized同backend及各自backend对照；指令审计须单独提供 |
| contention | 真实samples/trace、明确PC边界及布局；没有trace则不能编造竞争率 |
| MC汇总 | 显式`comparisons: [{id: ..., file: ...}]`引用生成的comparison |

上述`tests/data`是合成测试数据，不是实际性能。NO_TRACKING只作reference，不作为第三epoch backend。Buffer boundary/pressure是独立正确性数据，使用第3节解析/trace审计，不硬塞进WP加速比。旧PTE-scan/旧profile历史结果保持原样，不提供自动恢复实验的入口。

## 5. 文件完整性单独执行

在选定文件不再变化后，`files.yaml`只列明确文件及新的manifest路径：

```sh
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/files.yaml" --root "$WORKSPACE"
python3 -m tools.audits.files verify --manifest "$WORKSPACE/build/manual-files.json" --root "$WORKSPACE"
```

上面的manifest必须与YAML中`files.manifest`相同，父目录应已存在。生成不能证明既有文件未被修改；验证历史完整性应使用已冻结清单，不重新生成期望值代替旧清单。hash PASS、分析成功与硬件正确性是三个不同结论。

## 6. 目前验证过什么

阶段7在显式选择的历史生成report上重算random、PTW-TLB、rearm、WP、single/MC perf，18份JSON与阶段6逐结构相等；不是所有历史campaign重新认证。完整运行计划仍须用户提供，旧隐式runner已经退役，不能直接用原命令发射新矩阵。

本次删除的两个无功能空壳为`campaigns/wp_epoch_control.py`与`isa/spike_isa_minimals.py`，删除前版本为`499097c`。前者由独立执行器control/resume替代；后者由用户明确的构建/Spike任务及独立文件清单取代。其他旧模块仍有库消费者，本轮不整文件删除。历史报告保留其原始命令与版本，不重写成当前CLI。
