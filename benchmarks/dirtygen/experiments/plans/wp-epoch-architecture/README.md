# wp-epoch-architecture

WP/SHDLT legacy measurement，E0/E1 architecture性能采样。

- 构建ELF：34；仿真进程：68。
- 前置人工完成：wp-epoch-gate。
- 任务并发仅由control.json的jobs控制（示例为3）；每个构建/仿真实例独立调度，无组内串行或block barrier；固件make -j4，共享Server的Verilator两线程、单项21600秒host timeout；无wave。
- 状态：仅离线检查，未运行此新计划，不是硬件PASS。

先按[父目录说明](../README.md)进入 dirtygen 目录并初始化 `WORKSPACE`、`PLANS`、`RUNS`，然后选择：

```bash
FAMILY=wp-epoch-architecture
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
PARSE_INPUTS="$PLAN_DIR/parsing.yaml"
```

然后按父目录README的固件构建→Server启动/READY→输入完整性→执行→Server排空关闭→解析→审计→比较→最终完整性步骤，逐项人工调用。控制文件为`$RUN_ROOT/control.json`，执行状态为`$RUN_ROOT/execution-state`。构建的状态另存`build-state`，暂停构建时只能恢复该状态。

独立比较：

```bash
python3 -m tools.analysis.wp_epoch_compare --inputs "$PLAN_DIR/comparison.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/comparison"
```
