# mc-access-gate

构建ELF：40；仿真进程：80。每请求独立复位，1 warmup + 5 measured，共 480 raw、400 measured。

UNIQUE 和 REPEAT 均取每 hart 1、64 两个端点。H4 UNIQUE_PRIVATE/P64 排在队列首位，四个 hart 合计执行 256 次 store，覆盖页号 0–255。每个配置执行 architecture 和 RVLS。40 组 mode 核对、40 组 backend 核对各含六轮。页号 496 起的第二张叶表由离线用例覆盖。

两个模式都用 `--mc-access-audit-trace` 在 Server 中直接写 `audit-trace.log`，每个 hart 只记录 epoch 和 workload 的四个边界 PC、trap 及全部 MMU 事件（包括 redo、CAS、物理预写生命周期和架构 store）。请求结束后，客户端把该文件移到 `runs/<task>/`。UART 和错误信息保存在 `console.log`，RVLS 仍逐指令锁步。需要逐指令诊断时，在独立目录和请求名下单项重放，将该标志替换为 `--with-rvls-log`，并将 `--trace-output` 指向新的 `tracer.log`。

更新后先排空并重启旧 Server，使其加载新的 TestBench。完整日志版 Gate 可以用原计划审计；新旧采集方式分别使用独立运行目录。

H1 在 PRIVATE/SHARED 图中引用同一份实际 PRIVATE 样本。H2/H4 分别运行两种布局。UNIQUE 每 hart 顺序写 P 页，REPEAT 每 hart 对一页写 R 次。PRIVATE 按 hart 分页，SHARED 各 hart 在同一组页中写各自的 64 字节偏移。容量恒为 512 页。各 hart 本地 workload 周期差的最大值作为 runtime。

从 dirtygen 目录开始，在[通用运行说明](../README.md)中设置 WORKSPACE、PLANS、RUNS。参数来源为[统一矩阵](../../mc-access.yaml)，可用 `python3 -m tools.inputs.mc_access_plans --check` 核对展开文件。以下命令中的 RUN_ROOT 是本轮生成产物目录。如已有旧规模的输出，先结束旧执行器，在下方 build 命令追加 `--rebuild` 归档并重新构建。

```bash
FAMILY=mc-access-gate
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
(
  set -e
  mkdir -p "$RUN_ROOT"
  printf '{"jobs":12}\n' > "$RUN_ROOT/control.json"
  python3 -m tools.campaigns.execute --stage build --plan "$PLAN_DIR/build.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/build-state" --control "$RUN_ROOT/control.json"
  python3 -m tools.audits.wp_measurement --inputs "$PLAN_DIR/artifacts.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/artifacts.json"
  python3 -m tools.audits.files generate --inputs "$PLAN_DIR/input-files.yaml" --root "$WORKSPACE"
  python3 -m tools.campaigns.servers start --plan "$PLAN_DIR/servers.yaml"
  python3 -m tools.campaigns.servers status --plan "$PLAN_DIR/servers.yaml"
)
```

`build` 仅编译本计划的固件 ELF。`servers start` 从当前 checkout 运行 Mill，为 H1/H2/H4 分别构建或复用 DUT 模型。RVLS 请求沿用公共 TestBench 的默认锁步行为，architecture 请求使用 `--no-rvls-check`。已部署库 `ext/rvls/build/apps/rvls.so` 的 SHA-256 由 Gate 输入清单记录。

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
