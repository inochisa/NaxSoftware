# mc-repeat-gate

REPEAT_PRIVATE / REPEAT_SHARED，H1/H2/H4，measurement + LEGACY_SHIFT_RESTART。
R=1/4096，architecture与RVLS；全部保留trace。

- 构建ELF：24；仿真进程：48（共享Server上的独立fresh-reset请求）。
- 每请求1 warmup + 5 measured，共288 raw、240 measured。
- 仅交付计划，尚未运行；离线测试通过不代表硬件PASS。
- 先完成阶段3构建/静态验证和提交闭合。
- H1也使用MC固件和perf-mc-h1，三个环境都有4个HPM计数器；seed2、ready1.01、latency0、2e9 cycles、请求timeout21600秒。
- 每hart独立cycle delta取max作为runtime；PRIVATE每hart页h/offset0，SHARED页0/offset h×64。每hartR次store，最终值为command.value XOR (R−1)。
- 任务扁平调度，control.json是唯一任务并发入口，建议jobs=3；无组内串行或block barrier。make -j4，Verilator两线程，无wave/G-PTW TLB。

所有命令从dirtygen目录执行。先按[父目录README](../README.md)设置WORKSPACE、PLANS、RUNS，然后：

```bash
FAMILY=mc-repeat-gate
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
mkdir -p "$RUN_ROOT"
printf '{"jobs":3}\n' > "$RUN_ROOT/control.json"
python3 -m tools.campaigns.execute --stage build --plan "$PLAN_DIR/build.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/build-state" --control "$RUN_ROOT/control.json"
python3 -m tools.audits.wp_measurement --inputs "$PLAN_DIR/artifacts.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/artifacts.json"
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/input-files.yaml" --root "$WORKSPACE"
```

artifact审核覆盖selection/R、backend代码窗口、五指令store循环、trap恢复、PTE更新、公共rearm、每hart HFENCE/reset和hart 0全局计时。

每步失败立即停止。固件构建不启动Server。启动会通过Mill编译模型，并等待真实socket READY：

```bash
python3 -m tools.campaigns.servers start --plan "$PLAN_DIR/servers.yaml"
python3 -m tools.campaigns.servers status --plan "$PLAN_DIR/servers.yaml"
python3 -m tools.campaigns.execute --stage run --plan "$PLAN_DIR/execution.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/execution-state" --control "$RUN_ROOT/control.json"
```

已存在同配置READY环境不重复启动。完成、失败或排空暂停后，确认没有其他计划使用这些共享Server，再关闭：

```bash
python3 -m tools.campaigns.servers stop --plan "$PLAN_DIR/servers.yaml" --timeout 21660
```

维护时按父目录说明将control.json改为`{"jobs":0}`；当前请求结束后暂停。继续前恢复jobs、重新start/status，再用原命令加`--resume`。failed状态由人工处理，不自动重试。

解析、审计、比较和hash是独立步骤，前一步成功才执行下一步：

```bash
python3 -m tools.reporting.parse --inputs "$PLAN_DIR/parsing.yaml" --root "$WORKSPACE"
python3 -m tools.audits.wp_measurement_trace --inputs "$PLAN_DIR/audit.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/audit.json"
python3 -m tools.analysis.wp_epoch_compare --inputs "$PLAN_DIR/comparison.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/comparison"
python3 -m tools.audits.files verify --manifest "$RUN_ROOT/input-files.json" --root "$WORKSPACE"
python3 -m tools.audits.files generate --inputs "$PLAN_DIR/result-files.yaml" --root "$WORKSPACE"
```

完整checker复用既有measurement trace解析，检查CAS/PTE/physical logger/slot/INDEX归属；24组backend、24组跨mode功能核对包含warmup。自然竞争winner、attempt及WP duplicate分布不要求跨运行相同，各运行内部须自洽。

comparison的runtime_speedup是逐配对WP/SHDLT runtime比值；既有speedup仍为epoch比值。绝对cycles含mean，倍率先逐配对再统计，禁止独立均值/中位数之比替代配对结果。

上述runs下的ELF、console、trace、JSON/CSV均为ignored生成产物，不是仓库源码依赖。默认拒绝覆盖；重解析/审计/比较显式使用`--overwrite`，构建/执行重做与维护规则见父目录README。
