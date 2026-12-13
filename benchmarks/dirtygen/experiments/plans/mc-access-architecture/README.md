# mc-access-architecture

构建ELF：140；仿真进程：280。每请求独立复位，1 warmup + 5 measured，共 1680 raw、1400 measured。

UNIQUE 和 REPEAT 均取每 hart 1、2、4、8、16、32、64 七档。70 个配置在 E0、E1 各运行 WP 和 SHDLT，得到 700 个逐 repetition 配对。最大脏页集为 H4 UNIQUE_PRIVATE/P64 的 256 页；512 页满容量性能本轮未采集。正式运行关闭 trace，物理事件标记 NOT_COLLECTED。启动前确认本轮 mc-access-gate 通过。

H1 在 PRIVATE/SHARED 图中引用同一份实际 PRIVATE 样本。H2/H4 分别运行两种布局。UNIQUE 每 hart 顺序写 P 页，REPEAT 每 hart 对一页写 R 次。PRIVATE 按 hart 分页，SHARED 各 hart 在同一组页中写各自的 64 字节偏移。容量恒为 512 页。各 hart 本地 workload 周期差的最大值作为 runtime。

从 dirtygen 目录开始，在[通用运行说明](../README.md)中设置 WORKSPACE、PLANS、RUNS。参数来源为[统一矩阵](../../mc-access.yaml)，可用 `python3 -m tools.inputs.mc_access_plans --check` 核对展开文件。以下命令中的 RUN_ROOT 是本轮生成产物目录。如已有旧规模的输出，先结束旧执行器，在下方 build 命令追加 `--rebuild` 归档并重新构建。

```bash
FAMILY=mc-access-architecture
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
(
  set -e
  mkdir -p "$RUN_ROOT"
  printf '{"jobs":16}\n' > "$RUN_ROOT/control.json"
  python3 -m tools.campaigns.execute --stage build --plan "$PLAN_DIR/build.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/build-state" --control "$RUN_ROOT/control.json"
  python3 -m tools.audits.wp_measurement --inputs "$PLAN_DIR/artifacts.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/artifacts.json"
  python3 -m tools.audits.files generate --inputs "$PLAN_DIR/input-files.yaml" --root "$WORKSPACE"
  python3 -m tools.campaigns.servers start --plan "$PLAN_DIR/servers.yaml"
  python3 -m tools.campaigns.servers status --plan "$PLAN_DIR/servers.yaml"
)
```

`build` 仅编译本计划的固件 ELF。`servers start` 从当前 checkout 运行 Mill，为 H1/H2/H4 分别构建或复用 DUT 模型。全部请求使用 `--no-rvls-check`，输入清单只记录本次 architecture 测试的依赖。

两套计划共享 `mc-access-h1`、`mc-access-h2`、`mc-access-h4`，对应的 Unix socket 为 `/tmp/vexii-mc-access-h1.sock`、`/tmp/vexii-mc-access-h2.sock`、`/tmp/vexii-mc-access-h4.sock`。两阶段使用相同 seed 2、DBus ready 1.01、latency 0、20 亿周期上限。单个仿真没有宿主墙钟时限。构建与服务器启动仍有各自的超时。任务扁平发射，control.json 是唯一并发控制。维护时将 jobs 设为 0 排空，恢复见通用运行说明。

确认三个 Server 均为 READY 后发射测试。

```bash
python3 -m tools.campaigns.execute --stage run --plan "$PLAN_DIR/execution.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/execution-state" --control "$RUN_ROOT/control.json"
```

**手动关闭共享 Server。** 无论本次执行完成、失败或已暂停，先确认另一套计划也已停止发射。然后单独运行以下命令，等待在途请求排空。

```bash
python3 -m tools.campaigns.servers stop --plan "$PLAN_DIR/servers.yaml" --timeout none
```

**处理完整结果。** 仅在执行器报告 `[run] COMPLETED` 后解析、比较并生成文件清单。

```bash
(
  set -e
  python3 -m tools.reporting.parse --inputs "$PLAN_DIR/parsing.yaml" --root "$WORKSPACE"
  python3 -m tools.audits.wp_measurement_trace --inputs "$PLAN_DIR/audit.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/audit.json"
  python3 -m tools.analysis.wp_epoch_compare --inputs "$PLAN_DIR/comparison.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/comparison"
  python3 -m tools.audits.files verify --manifest "$RUN_ROOT/input-files.json" --root "$WORKSPACE"
  python3 -m tools.audits.files generate --inputs "$PLAN_DIR/result-files.yaml" --root "$WORKSPACE"
)
```
