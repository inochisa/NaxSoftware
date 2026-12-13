# 手动矩阵计划：路径与启动位置

所有计划的目录配置集中在 [paths.yaml](paths.yaml)。`workspace`、`benchmark`、
`plans`、`runs` 相对于 **paths.yaml 所在目录**，不是 shell 当前目录。
可以修改 `runs` 为其他相对目录或绝对目录；任务参数、构建目录、ELF、
Spinal workspace、解析输入和结果清单同时使用这一设置。

`paths.yaml`中的`mill`指定Mill启动文件（本机为`/usr/bin/mill`）。
Server启动显式使用`bash ${mill} --no-server ...`，兼容没有shebang的Mill启动脚本；
执行器仍使用参数数组，不启用`shell=True`。更换安装位置只需修改这一项。

仿真计划均使用共享Server；random-inputs仅生成输入，不启动Server。
各计划按硬件参数与运行契约共享环境，任务的ELF、seed、RVLS与trace选项在socket请求中传入。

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
MILL=$(python3 -m tools.shared.input_files mill --paths "$PATHS")
FAMILY=perf-single
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
PARSE_INPUTS="$PLAN_DIR/parsing.yaml"
```

如果已经位于 dirtygen 目录，跳过第一条 `cd` 即可。无需配置 `PYTHONPATH`。
目录绑定与调用前的位置无关；`python3 -m tools...` 的模块入口统一从这里加载。

实际计划目录和依赖见 [catalog.yaml](catalog.yaml)，各目录 README 说明其范围。每 hart 固定工作量的 MC UNIQUE/REPEAT 使用[统一矩阵](../mc-access.yaml)、[功能 Gate](mc-access-gate/README.md)和[正式采样计划](mc-access-architecture/README.md)。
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
### 启动仿真Server（有 servers.yaml 的计划必做）

**全部仿真计划必须先启动其 servers.yaml 中的Server。固件build不会启动Server。**
random-inputs没有仿真阶段，下面的条件块会跳过它。
保持在dirtygen目录，执行：

```bash
if [ -f "$PLAN_DIR/servers.yaml" ]; then
  python3 -m tools.campaigns.servers start --plan "$PLAN_DIR/servers.yaml" &&
  python3 -m tools.campaigns.servers status --plan "$PLAN_DIR/servers.yaml"
fi
```

**任一步失败就停止，不执行下一段run命令。** `start`会等待模型编译及真实socket握手；
所选计划必须显示全部环境READY。已有Server时不要重复start，直接status；
部分环境已运行时，用 `--environment <id>` 仅启动缺少的环境。
配置不同或状态异常时先按日志处理。Mill启动参数、独立输出目录、模型参数和socket位置见所选目录的 `servers.yaml`。
`start`直接调用Mill，自动完成Scala增量编译和RTL模型构建，不需要手动预编译。
每个Server使用独立Mill输出目录及Spinal workspace，不争用根目录的`out/`锁。
此步骤不启动benchmark实例。

| 共享环境 | 硬件差异 |
|---|---|
| basic-h1 | H1，无额外HPM/PMP，PTW TLB关闭 |
| perf-mc-h1 / h2 / h4 | H1/H2/H4，4个额外HPM计数器 |
| pressure-h1 / h2 / h4 | 对应HPM环境另含2个PMP项 |
| ptw-h1 | H1，启用implicit PTW TLB，无额外HPM/PMP |

相同环境在不同计划中共用socket、Mill目录及模型目录；配置必须保持一致。
同时运行多个计划时，不要在另一个执行器仍会发射请求时stop共享Server。
`control.json.jobs`只控制所属执行器；多个执行器的并发相加。

带 trace 的任务在终态响应后将日志移到该任务的 `runs/<task>/`。MC ACCESS Gate 直接写 `audit-trace.log`，其他使用完整 RVLS 文本日志的计划写 `tracer.log`。
解析/审计只引用这一持久位置。重启Server会重建共享模型目录，因此异常断连后
应先检查并保存共享workspace中的未完成trace，再关闭/重启；不得把残留当作完整结果。
主性能计划仍不启用trace或wave。

旧直接Mill计划的paused状态不能用新socket计划resume：命令契约已改变。
正在执行旧计划时不要改其输入；待其结束，保留旧结果，需要新采样时使用`--rerun`。
已迁移的perf-mc-architecture任务命令及Server配置本次保持不变。

### 发射测试

确认上述前置步骤完成后，再独立执行：

```bash
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/input-files.yaml" --root "$WORKSPACE"
python3 -m tools.campaigns.execute --stage run --plan "$PLAN_DIR/execution.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/execution-state" --control "$RUN_ROOT/control.json"
```

若此前已经因未启动Server而失败，启动并确认READY后将上面的执行命令加 `--rerun`，
归档失败记录后重做；不要用 `--resume`，也不要删除记录来绕过状态检查。

### 结束后关闭Server

执行器完成、失败或已排空进入 paused 后，确认其他使用同一 Server 的计划也已停止发射，再单独执行关闭命令。
MC ACCESS 的单次仿真和关闭时排空在途请求均无宿主墙钟时限。Server 启动仍使用 `servers.yaml` 中的 `startup_timeout_seconds`。

```bash
if [ -f "$PLAN_DIR/servers.yaml" ]; then
  case "$FAMILY" in
    mc-access-gate|mc-access-architecture) stop_timeout=none ;;
    *) stop_timeout=21660 ;;
  esac
  python3 -m tools.campaigns.servers stop --plan "$PLAN_DIR/servers.yaml" --timeout "$stop_timeout"
fi
```

`stop`拒绝新任务、等待在途实例完成并确认Server进程退出。停止超时不会自动强杀，
应检查Server日志。不要靠删除socket文件关闭Server。

### 维护暂停与恢复

维护前另一个终端中原子更新控制文件；执行器等待在途实例完成后进入 paused：

```bash
printf '{"jobs":0}\n' > "$RUN_ROOT/control.next"
mv "$RUN_ROOT/control.next" "$RUN_ROOT/control.json"
```

确认 paused 后，有Server的计划还须执行上面的stop命令，再退出维护。
维护后先重新执行Server启动与READY检查（Mill自动处理是否需要重新编译），
然后将 jobs 原子改回 3（或1/2以降低并发），使用同一条执行命令追加
`--resume`。恢复构建则对应 `build.yaml` 和 `build-state`。
failed/running 状态不能冒充正常暂停恢复；运行异常需要人工处理。
暂停期间不要修改计划、路径配置或移动已有运行目录：恢复会核对原输入和绝对路径。

## 明确选择编译、运行与重做

`--stage`必填，并必须匹配YAML中的`execution.stage`。
`build`编译固件ELF，不启动仿真；`run`不隐式调用固件build计划。
有 `servers.yaml` 的计划连接已启动的Server，模型构建在上述独立启动阶段完成。
所有578个仿真任务仅发送socket请求，不再各自启动Mill。
任务输出在各自的`console.log`；共享Server构建日志在 `servers.yaml` 指定的state目录。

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

# 只重新运行，不重新编译固件；Server计划须先stop、重新start并确认READY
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

重新处理已完成的结果时，显式加`--overwrite`；默认仍拒绝覆盖。
解析器先验证本计划全部console，再逐文件替换report.json。
七个基于`--inputs`的性能分析入口（perf_compare、perf_mc_compare、wp_epoch_compare、
h1_random、h1_random_ptw_tlb、wp_rearm_optimization、perf_mc_results）先在临时目录
完成分析，成功后替换输出目录，旧目录保留为`comparison.previous-<唯一ID>`。
失败的分析不替换旧报告；不要对同一输出目录同时运行多个分析器。
文件清单的`generate --overwrite`只记录新的hash快照，不能代替对旧清单执行verify。
这些选项不会重跑测试或修改console、trace、ELF。解析和清单的旧JSON被替换，需保留时请先备份。

例如，已初始化路径变量后重新处理单个矩阵（失败立即停止）：

```bash
(
python3 -m tools.reporting.parse --inputs "$PARSE_INPUTS" --root "$WORKSPACE" --overwrite || exit 1
# 按矩阵选择分析器；这里以perf-single为例。
python3 -m tools.analysis.perf_compare --inputs "$PLAN_DIR/comparison.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/comparison" --overwrite || exit 1
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/result-files.yaml" \
  --root "$WORKSPACE" --overwrite || exit 1
)
```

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
