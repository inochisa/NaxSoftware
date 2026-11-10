# 手动矩阵计划：路径与启动位置

所有计划的目录配置集中在 [paths.yaml](paths.yaml)。`workspace`、`benchmark`、
`plans`、`runs` 相对于 **paths.yaml 所在目录**，不是 shell 当前目录。
可以修改 `runs` 为其他相对目录或绝对目录；任务参数、构建目录、ELF、
Spinal workspace、解析输入和结果清单同时使用这一设置。

各阶段仍独立执行：构建、执行、解析、分析、文件校验不会隐式调用彼此。
YAML 中的 `${name}` 仅为显式路径绑定，不执行 shell、环境变量或命令替换。
不声明 `paths_file` 的旧输入保持原有语义。

## 进入 Python 项目根目录

先进入当前 checkout 的 `benchmarks/dirtygen`，所有后续 Python 命令在这里执行。
例如从 VexiiRiscv 根目录：

```bash
cd ext/NaxSoftware/benchmarks/dirtygen
BENCH="$PWD"
PATHS=experiments/plans/paths.yaml
WORKSPACE=$(python3 -m tools.shared.input_files workspace --paths "$PATHS")
PLANS=$(python3 -m tools.shared.input_files plans --paths "$PATHS")
RUNS=$(python3 -m tools.shared.input_files runs --paths "$PATHS")
FAMILY=perf-single
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
PARSE_INPUTS="$PLAN_DIR/parsing.yaml"
```

如果已经位于 dirtygen 目录，跳过第一条 `cd` 即可。无需配置 `PYTHONPATH`。
目录绑定与调用前的位置无关；`python3 -m tools...` 的模块入口统一从这里加载。

实际计划目录和依赖见 [catalog.yaml](catalog.yaml)，各目录 README 说明其范围。
YAML 是输入数据，不能直接作为 shell 脚本执行；所有工具通过同一个数据读取器解析路径。

## 构建、执行与维护暂停

以下命令只作为手动操作说明，交付计划时没有启动矩阵。
先完成所选目录 README 的输入准备及依赖。首次运行使用新输出目录：

```bash
mkdir -p "$RUN_ROOT"
printf '{"jobs":3}\n' > "$RUN_ROOT/control.json"
python3 -m tools.campaigns.execute --plan "$PLAN_DIR/build.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/build-state" --control "$RUN_ROOT/control.json"
```

构建成功后，buffer-boundary/buffer-pressure须先按各自README绑定实际ELF符号，
并将`PARSE_INPUTS`改为生成的parsing.json。其他矩阵继续使用原parsing.yaml。
然后独立执行：

```bash
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/input-files.yaml" --root "$WORKSPACE"
python3 -m tools.campaigns.execute --plan "$PLAN_DIR/execution.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/execution-state" --control "$RUN_ROOT/control.json"
```

维护前另一个终端中原子更新控制文件；执行器等待在途实例完成后进入 paused：

```bash
printf '{"jobs":0}\n' > "$RUN_ROOT/control.next"
mv "$RUN_ROOT/control.next" "$RUN_ROOT/control.json"
```

确认 paused 后才能退出维护。恢复时将 jobs 原子改回 3（或1/2以降低并发），使用同一条执行命令追加
`--resume`。恢复构建则对应 `build.yaml` 和 `build-state`。
failed/running 状态不能冒充正常暂停恢复；运行异常需要人工处理。
暂停期间不要修改计划、路径配置或移动已有运行目录：恢复会核对原输入和绝对路径。

## 独立处理结果

```bash
python3 -m tools.reporting.parse --inputs "$PARSE_INPUTS" --root "$WORKSPACE"
# 按各目录 README 单独运行适用的 trace 审计和比较命令。
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/result-files.yaml" --root "$WORKSPACE"
```

路径修改只作用于新运行；不会重写历史 manifest/哈希。生成的完整性清单记录当时
解析后的实际文件路径。历史产物迁移和已暂停运行迁移不由这次路径绑定自动处理。
本次路径检查不代表全部矩阵已通过硬件验证。

构建计划每个ELF独立一组；同时构建多少个ELF只由control.json决定，每次make内部为-j4。
仿真同时运行多少个组也只由control.json决定，组内backend/mode顺序以及block barrier不变。
控制文件jobs表示同时运行的组数，不是把每组内部的依赖任务并行启动。
jobs=0暂停；正整数控制实际发射量，没有计划中的1或3上限，--control为必填参数。
运行中调高会增加发射，调低会等待在途组收尾，不杀已有进程。
make -j4和Verilator两线程是单任务内部并行参数，不是额外的任务发射限制。
不要在已经暂停的旧运行中修改计划后续跑。
若此前因jobs超限而在任何任务启动前失败，保留failed状态目录，改用新的
`--output "$RUN_ROOT/build-state-retry1"`启动，不使用`--resume`。

每次切换`FAMILY`时重设`PLAN_DIR`、`RUN_ROOT`、`PARSE_INPUTS`，不要沿用上一族的状态。
所有目录中的ELF、console、trace、parsed report、comparison和hash清单均为生成产物。
单项解析成功、物理lifecycle审核、性能比较和文件hash一致是不同结论；测试范围及
未交付部分见[范围索引](../MANUAL_VALIDATION.md)。
