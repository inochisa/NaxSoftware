# 手动矩阵计划：路径与启动位置

所有计划的目录配置集中在 [paths.yaml](paths.yaml)。`workspace`、`benchmark`、
`plans`、`runs` 相对于 **paths.yaml 所在目录**，不是 shell 当前目录。
可以修改 `runs` 为其他相对目录或绝对目录；任务参数、构建目录、ELF、
Spinal workspace、解析输入和结果清单同时使用这一设置。

`paths.yaml`中的`mill`指定Mill启动文件（本机为`/usr/bin/mill`）。
计划显式使用`bash ${mill} --no-server ...`，兼容没有shebang的Mill启动脚本；
执行器仍使用参数数组，不启用`shell=True`。更换安装位置只需修改这一项。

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
python3 -m tools.campaigns.execute --stage build --plan "$PLAN_DIR/build.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/build-state" --control "$RUN_ROOT/control.json"
```

构建成功后，buffer-boundary/buffer-pressure须先按各自README绑定实际ELF符号，
并将`PARSE_INPUTS`改为生成的parsing.json。其他矩阵继续使用原parsing.yaml。
然后独立执行：

```bash
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/input-files.yaml" --root "$WORKSPACE"
python3 -m tools.campaigns.execute --stage run --plan "$PLAN_DIR/execution.yaml" \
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

## 明确选择编译、运行与重做

`--stage`必填，并必须匹配YAML中的`execution.stage`。
`build`编译固件ELF，不启动仿真；`run`调用TestBench，不隐式调用固件build计划。
TestBench自身仍可能编译Scala/RTL/Verilator模型（或命中其缓存），这里不声称
已把TestBench内部构建拆成另一阶段。其详细输出在任务的`console.log`。

| 操作 | 参数 | 行为 |
|---|---|---|
| 首次编译 | `--stage build` | 输出目录必须不存在 |
| 首次运行 | `--stage run` | 使用已有ELF，输出目录必须不存在 |
| 暂停后继续 | 原命令加`--resume` | 只接受paused且计划未变化 |
| 重新编译 | `--stage build --rebuild` | 归档已有产物与依赖结果，从空artifact目录重新编译 |
| 重新运行 | `--stage run --rerun` | 保留ELF，归档旧run/trace/分析结果，重新运行本阶段全部任务 |

```bash
# 只重新编译，不接着运行
python3 -m tools.campaigns.execute --stage build --rebuild --plan "$PLAN_DIR/build.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/build-state" --control "$RUN_ROOT/control.json"

# 只重新运行，不重新编译固件
python3 -m tools.campaigns.execute --stage run --rerun --plan "$PLAN_DIR/execution.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/execution-state" --control "$RUN_ROOT/control.json"
```

两条命令是独立选项，不是要求连续执行。`--resume`、`--rebuild`、`--rerun`互斥。
重做是整个所选阶段重新开始，不从failed任务处偷偷跳过之前的任务。
同一`RUN_ROOT`使用文件锁，禁止编译和运行同时修改其产物。
running状态即使看起来已退出也须先人工检查，执行器不会自动判死或改成完成。

归档范围由每份计划的`restart_paths`明确列出，只允许`RUN_ROOT`内部路径。
旧文件移动到`$RUN_ROOT/history/<时间>-<阶段>/`，不会删除；
`relocations.json`记录原位置和归档位置。历史文件内容不重写，其旧绝对路径引用
需结合该映射读取。重建会同时归档依赖旧ELF的本族运行结果，防止新ELF混用旧报告。
重跑只归档本族运行结果，不动ELF。其他族的交叉分析不会自动重算，用户需重新选择输入。
重做后应分别重新进行适用的符号绑定、输入清单、解析、审计、比较和最终清单步骤。

终端持续显示`[build]`或`[run]`、START/END、任务ID、日志路径、退出码、
已完成数和最终状态；console仍完整保存到各任务目录。

## 独立处理结果

```bash
python3 -m tools.reporting.parse --inputs "$PARSE_INPUTS" --root "$WORKSPACE"
# 按各目录 README 单独运行适用的 trace 审计和比较命令。
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/result-files.yaml" --root "$WORKSPACE"
```

路径修改只作用于新运行；不会重写历史 manifest/哈希。生成的完整性清单记录当时
解析后的实际文件路径。历史产物迁移和已暂停运行迁移不由这次路径绑定自动处理。
本次路径检查不代表全部矩阵已通过硬件验证。

构建和仿真计划统一使用`execution.tasks`扁平列表，每个ELF构建或仿真实例是独立任务。
同时运行多少个任务只由control.json决定，每次make内部仍为-j4。
没有backend/mode串行约束，也没有block barrier。E0/E1、I0–I3保留为输入/结果关联标签，
不再表示不重叠的启动顺序保证；配对仍按配置和repetition进行，不要求执行时间相同。
jobs=0暂停；正整数控制实际发射量，没有计划中的1或3上限，--control为必填参数。
运行中调高会增加发射，调低会等待在途任务收尾，不杀已有进程。
make -j4和Verilator两线程是单任务内部并行参数，不是额外的任务发射限制。
不要在已经暂停的旧运行中修改计划后续跑。
正在运行的执行器持有启动时的计划快照，不会热加载这里的新结构。旧分组运行正常暂停后，
可直接用当前扁平计划加`--resume`恢复，原root/output/control保持不变。
仅当完整任务列表（含顺序、命令、环境、路径、超时）和其他计划属性完全相同才允许迁移。
执行器先按旧计划检查成功记录，再将旧计划及已完成任务ID保存到状态的schedule_history，
只对剩余任务采用扁平调度。不要修改旧状态或为了换调度而重跑已完成任务。
若此前因jobs超限而在任何任务启动前失败，可使用`--stage build --rebuild`，
归档原failed记录后重建，不使用`--resume`。不要修改原失败记录以伪装成功。

每次切换`FAMILY`时重设`PLAN_DIR`、`RUN_ROOT`、`PARSE_INPUTS`，不要沿用上一族的状态。
所有目录中的ELF、console、trace、parsed report、comparison和hash清单均为生成产物。
单项解析成功、物理lifecycle审核、性能比较和文件hash一致是不同结论；测试范围及
未交付部分见[范围索引](../MANUAL_VALIDATION.md)。
