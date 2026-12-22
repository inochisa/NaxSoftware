# SAME_PTE 与 MC RANDOM_ACCESS

在 NaxSoftware 的 `benchmarks/dirtygen` 目录执行。使用包含随机 store 标记的 VexiiRiscv checkout 和首次部署已建好的 RVLS。普通 V4 测试仍可用。下面三套计划使用相同的 MC ACCESS H1、H2、H4 Server，复用同一批 socket。先生成计划再编译。所有计划、固件、输入序列和实测报告均是生成产物。

| 计划 | ELF | 发射次数 | 内容 |
|---|---:|---:|---|
| mc-same-pte-gate | 6 | 12 | H1 UNIQUE_PRIVATE/P1，H2、H4 UNIQUE_SHARED/P1，两个后端及两种模式 |
| mc-random-gate | 40 | 80 | M=1 对照和 M=64 三模式 seed 2，两个后端及两种模式 |
| mc-random-architecture | 825 | 1375 | 275 份输入，每份 WP_DIRTY、SHDLT 各两个启动顺序和一个独立 NO_TRACKING |

SAME_PTE 每个 hart 写一次，共享一页，各写独立的 64 字节缓存行。正式对照直接取同版 `mc-access-architecture` 的 30 个配对，无需重跑完整 MC ACCESS。Gate 检查同版本 ELF、功能和 RVLS。已传回的 V4 数据可作为正式来源，保留原有目录结构。

## 输入与计时

[随机配置](mc-random.yaml) 继承 [MC ACCESS](mc-access.yaml) 的页池、硬件参数与启动顺序。H1 取 PRIVATE 一份，H2/H4 分 PRIVATE、SHARED。M 为每 hart 可访问的页数，取 1、2、4、8、16、32、64。每个 hart 执行同一段 guest 循环，共 512 次对齐 64 位 store。PRIVATE 写页 `hart*M+id` 的偏移 0，SHARED 写页 `id` 的偏移 `hart*64`。每次写入 `i+1`。每轮在 512 个 tracked 页中逐字复核最后写值和所有应保留的零。

- UNIFORM_RANDOM 每次独立有放回地选页。
- ROUND_ROBIN_BURST 从页 0 开始按段轮转。
- RANDOM_BURST 首段均匀选页，后续均匀排除上段页面。
- 两种 burst 每段重抽 X∈[1,8]，末段截断。M=1 使用同一随机执行器读取全零页号数组，每种 H 和布局只运行一份，三个模式复用，不生成虚构的随机种子或 burst。

`splitmix64-mc-v1` 使用无偏有界抽样。种子 2、17、101 与仿真 seed 2 分开。hart h 从同一初态跳过 h×2³² 个 PRNG 输出，H 和布局不改变同一 hart 的输入。SHA-256 的内容为按 hart 排列的 512 个小端 uint16 页号，忽略未运行 hart 的填充。每个构建目录的 `sequence.json` 保存首访顺序、末次写值、请求和截断的 burst 以及实际同页段。C 端仅从实际数组重算核对值，WP 与 SHDLT 使用真实 PTE 和有效日志产生 bitmap。

随机 epoch 使用 `SHDLT_DIRTYGEN_WP_MC_RANDOM_MEASUREMENT_V1`，共用 [V4 的逐 hart 成本与 rearm 协议](plans/README.md#mc-access-v4)。计入页号读取、地址计算、循环和 store，WP 包括真实异常和重试。SHDLT 退出时直接消费本地有效前缀。SHDLT 和独立 B0 参考的每 hart workload 退休数为 `9×512+5`。参考使用 `SHDLT_DIRTYGEN_MC_RANDOM_REFERENCE_V1`，同布局、代码和输入，仅记录 guest 窗口，绝不作为第三个 epoch 后端。

## 随机执行器的缓存布局

当前 L1 数据缓存按地址位 `[11:6]` 选择 64 个组。每个 hart 的页号数组占 16 组。三种固件为每轮结果分配相同的 512 字节槽，按 4 KiB 跨轮递增，进入 guest 前清零整个槽。跟踪固件的本地 rearm 记录紧随其后。NO_TRACKING 的有效结构仍为 352 字节。下面的组号均相对于各自 hart 的 L1。

| hart | 页号数组 | 结果槽 | rearm 记录 |
|---|---|---|---|
| 0、1 | 0–15、16–31 | 36–43 | 44 |
| 2、3 | 32–47、48–63 | 20–27 | 28 |

链接时固定 selection 在第 9 组，hart_state 在第 11–14 组，跟踪固件的 epoch_sync 在第 15 组。结果槽不再随轮次挤出本核页号行。hart 0 仍负责准备数据和页表，控制结构和目标访存也会影响它的缓存。逐轮差分保留正负号，不能把小幅负值直接解释为追踪提高了执行速度。

更新布局后重新生成 `mc-random` 计划，重建随机 Gate 和正式矩阵的全部固件，含独立参考。同一份对照只使用同版的三种固件。已有结果时，首次 build 追加 `--rebuild`，执行器会先把该计划的既有构建和运行产物移入 `history/`。不要用 `--resume` 接续旧布局。已通过且 ELF 未变的 SAME_PTE 和 MC ACCESS 可复用。

## 生成与离线验证

```bash
PATHS=experiments/plans/paths.yaml
WORKSPACE=$(python3 -m tools.shared.input_files workspace --paths "$PATHS")
RUNS=$(python3 -m tools.shared.input_files runs --paths "$PATHS")
PLANS="$PWD/build/mc-random-plans-v1"
(
  set -e
  python3 -m unittest tests.test_mc_random
  python3 -m tools.inputs.mc_access_plans --experiment mc-same-pte
  python3 -m tools.inputs.mc_access_plans --experiment mc-random
  python3 -m tools.inputs.mc_access_plans --experiment mc-same-pte --check
  python3 -m tools.inputs.mc_access_plans --experiment mc-random --check
)
```

## 每套计划的执行顺序

以下各段在同一 Bash 中运行。先令 `FAMILY=mc-same-pte-gate`。完成审核后换成 `mc-random-gate`。两个 Gate 的 46 组 mode 和 46 组 backend 核对都通过后才运行 `mc-random-architecture`。每次换计划重新设置 `PLAN_DIR` 和 `RUN_ROOT`。任一步失败就停止并查看对应任务的 console 和 execution.json。

```bash
FAMILY=mc-same-pte-gate
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
(
  set -e
  mkdir -p "$RUN_ROOT"
  printf '{"jobs":12}\n' > "$RUN_ROOT/control.json"
  python3 -m tools.campaigns.execute --stage build --plan "$PLAN_DIR/build.yaml" \
    --root "$WORKSPACE" --output "$RUN_ROOT/build-state" --control "$RUN_ROOT/control.json"
  python3 -m tools.audits.wp_measurement --inputs "$PLAN_DIR/artifacts.yaml" \
    --root "$WORKSPACE" --output "$RUN_ROOT/artifacts.json"
  python3 -m tools.audits.files generate --inputs "$PLAN_DIR/input-files.yaml" --root "$WORKSPACE"
  python3 -m tools.audits.files verify --manifest "$RUN_ROOT/input-files.json" --root "$WORKSPACE"
)
```

在首个 run 前启动一次 Server。已就绪、配置相同且未关停时只需 status。检查三个返回均为 READY。固件 build 不会启动 Server。已有其他测试占用同名 socket 时先确认其任务已经排空。

```bash
python3 -m tools.campaigns.servers start --plan "$PLAN_DIR/servers.yaml"
python3 -m tools.campaigns.servers status --plan "$PLAN_DIR/servers.yaml"
```

```bash
python3 -m tools.campaigns.execute --stage run --plan "$PLAN_DIR/execution.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/execution-state" --control "$RUN_ROOT/control.json"
```

`control.json` 是唯一并发控制。维护前在另一终端用临时文件原子替换为 `{"jobs":0}`，等待在途请求结束、执行器报告暂停。恢复时调回正数，按需重启 Server，确认 READY 后将原 run 命令追加 `--resume`。失败、重做与归档见[通用操作](plans/README.md)。单项无宿主超时，仿真时间上限 20 亿单位。E0/E1 决定任务列表中的发射顺序，允许重叠。

仅在当前计划报告 COMPLETED 后处理。Gate 采集精简的 MMU、trap、边界记录，随机 Gate 额外保留每次目标 store 的退休 PC。正式和参考均关闭 trace 与波形。

```bash
(
  set -e
  python3 -m tools.reporting.parse --inputs "$PLAN_DIR/parsing.yaml" --root "$WORKSPACE"
  python3 -m tools.audits.wp_measurement_trace --inputs "$PLAN_DIR/audit.yaml" \
    --root "$WORKSPACE" --output "$RUN_ROOT/audit.json"
  python3 -m tools.analysis.wp_epoch_compare --inputs "$PLAN_DIR/comparison.yaml" \
    --root "$WORKSPACE" --output "$RUN_ROOT/comparison"
  python3 -m tools.audits.files verify --manifest "$RUN_ROOT/input-files.json" --root "$WORKSPACE"
  python3 -m tools.audits.files generate --inputs "$PLAN_DIR/result-files.yaml" --root "$WORKSPACE"
  python3 -m tools.audits.files verify --manifest "$RUN_ROOT/result-files.json" --root "$WORKSPACE"
)
```

所有共享使用方都已排空，再关闭一次 Server。

```bash
python3 -m tools.campaigns.servers stop --plan "$PLAN_DIR/servers.yaml" --timeout none
```

## 一次打包全部测试数据

在远端 NaxSoftware 根目录执行。默认按五套计划的输入和结果清单打包，共 1,827 份执行记录。

```bash
python3 benchmarks/dirtygen/tools/audits/pack_mc_access.py -o mc-all-audit.tar.gz
```

| 单独打包选项 | 计划 | 执行记录 |
|---|---|---:|
| `--access-only` | mc-access-gate、mc-access-architecture | 80 + 280 |
| `--random-gates` | mc-same-pte-gate、mc-random-gate | 12 + 80 |
| `--random-architecture` | mc-random-architecture，含 275 份 NO_TRACKING | 1,375 |

省略 `-o` 时全量包写入 `benchmarks/dirtygen/build/manual-plans-v1/mc-all-audit.tar.gz`。缺少计划或必需文件时停止，已有压缩包不会被覆盖。只完成了仿真时加 `--raw`，仍要求所选计划的全部运行数据。需要额外收集工作区源码、计划和 RVLS 动态库时加 `--with-inputs`。全量包和随机正式包均可用 `--report-dir` 附上合并报告，不能与 `--raw` 同用。

## 仅下载 SAME_PTE 和 RANDOM_ACCESS 的 Gate 日志

在远端 NaxSoftware 根目录执行。两套 Gate 均已审核时使用下面的完整包。若仿真已全部结束、尚未解析，在命令末尾加 `--raw`，省略报告、比较和审核结果。输出已存在时用 `-o` 指定其他文件名。

```bash
python3 benchmarks/dirtygen/tools/audits/pack_mc_access.py --random-gates -o mc-random-gates.tar.gz
```

该选项按两套 Gate 清单收集 92 份 console、精简 trace 和执行记录，以及 ELF、随机序列、构建状态和输入清单。压缩包生成后会显示 SHA-256。

在本地将 `REMOTE` 改为远端 SSH 主机名，按实际情况修改 `NAX`。核对下载文件的 SHA-256 后解压至新目录，保留 `mc-same-pte-gate/` 和 `mc-random-gate/` 两个目录。

```bash
REMOTE=user@host
NAX=/mnt/code/inochi/shdlt/VexiiRiscv/ext/NaxSoftware
scp "$REMOTE:$NAX/mc-random-gates.tar.gz" .
sha256sum mc-random-gates.tar.gz
```

```bash
mkdir mc-random-gates && tar -xzf mc-random-gates.tar.gz -C mc-random-gates
```

## 下载 RANDOM_ACCESS 正式结果

在远端 NaxSoftware 根目录执行。完成正式矩阵的解析、审核和文件清单生成后，直接打包本轮结果。两套 Gate 和上一轮 V4 数据可单独保存在本地。

```bash
python3 benchmarks/dirtygen/tools/audits/pack_mc_access.py \
    --random-architecture -o mc-random-architecture.tar.gz
```

包内的 `mc-random-architecture/` 保持计划中的相对路径，含 WP、SHDLT 和 NO_TRACKING 共 1375 份执行记录、console 和逐项报告，以及 ELF、序列、audit.json、comparison 和文件清单。若只完成了仿真，可加 `--raw` 跳过解析与审核产物。

若已在远端生成包含本轮正式配对的合并报告，在完整打包命令后加 `--report-dir benchmarks/dirtygen/build/manual-plans-v1/mc-random-report`。包内会另存 `mc-random-report/`，含 AsciiDoc、摘要、输入清单和已有的配对与事件 CSV。该选项只收集指定报告，请确认其对应本轮数据。

在本地沿用上面的 `REMOTE` 和 `NAX`，下载后比对打包命令输出的 SHA-256，再解压。

```bash
scp "$REMOTE:$NAX/mc-random-architecture.tar.gz" .
sha256sum mc-random-architecture.tar.gz
```

```bash
mkdir mc-random-results && tar -xzf mc-random-architecture.tar.gz -C mc-random-results
```

## 合并结果

[报告输入](mc-random-report.yaml) 中 `mc-same-pte.architecture` 指向上一轮 V4 的生成目录。传回本地时可以在这份 YAML 的同目录副本中修改此项，替换下条命令的 `--inputs`。保留 Gate 的 artifacts、runs、audit.json 和 comparison。文件哈希审计独立运行，收集文件时也一并保留 input-files.json 与 result-files.json。

```bash
python3 -m tools.analysis.mc_random --inputs experiments/mc-random-report.yaml \
  --root "$WORKSPACE" --output "$RUNS/mc-random-report"
```

结果目录包含 `MC_RANDOM_ACCESS.adoc`、`summary.json`、`streams.csv` 和各计划的实测配对或 Gate 物理事件 CSV。各计划的 `comparison/` 仍保存逐 hart 成本、WP fault 明细与原始配对。默认要求四套证据齐全。用 `--partial` 可单独生成预览，未完成项只记录状态。用 `--overwrite` 显式重新生成分析目录。

E0 为 WP→SHDLT，E1 反向。每进程 1 次预热和 5 次测量。每个输入共 10 对，正式共 2750 对，NO_TRACKING 共 1375 个独立测量样本。倍率采用逐对 WP/SHDLT 的中位数，跨 seed 对各 seed 中位数再取中位数。D 为实际 canonical 页数，D/P 的 P 是可选页池大小，D/N 的 N 是所有 hart 的总 store 数。H1 和 M=1 的表格复用不增加样本数。Gate 物理事件按模式分开保存，不填入正式性能数据。
