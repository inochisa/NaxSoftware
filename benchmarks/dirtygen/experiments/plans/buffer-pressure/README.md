# buffer-pressure

H1/H2/H4 三种既有DBus/latency/seed压力配置，各architecture/RVLS。

- 构建ELF：3；仿真进程：18。
- 前置人工完成：无其他矩阵依赖。
- 任务并发仅由control.json的jobs控制（示例为3）；每个构建/仿真实例独立调度，无组内串行或block barrier；固件make -j4，共享Server的Verilator两线程、单项21600秒host timeout；无wave。
- 状态：仅离线检查，未运行此新计划，不是硬件PASS。

先按[父目录说明](../README.md)进入 dirtygen 目录并初始化 `WORKSPACE`、`PLANS`、`RUNS`，然后选择：

```bash
FAMILY=buffer-pressure
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
PARSE_INPUTS="$PLAN_DIR/parsing.yaml"
```

然后按父目录README的固件构建→Server启动/READY→输入完整性→执行→Server排空关闭→解析→审计→比较→最终完整性步骤，逐项人工调用。控制文件为`$RUN_ROOT/control.json`，执行状态为`$RUN_ROOT/execution-state`。构建的状态另存`build-state`，暂停构建时只能恢复该状态。

独立physical lifecycle审核（不是完整CAS/PTE归属或跨mode等价证明）：

```bash
python3 -m tools.audits.shdlt_validation --inputs "$PLAN_DIR/lifecycles.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/lifecycles.json"
```

构建完成后、生成输入hash清单前，从本轮ELF显式绑定store符号：

```bash
python3 -m tools.inputs.elf_bindings --inputs "$PLAN_DIR/elf-bindings.yaml" --root "$WORKSPACE"
PARSE_INPUTS="$RUN_ROOT/parsing.json"
```

该工具只读取实际ELF符号并填写模板中的null，不构建、不执行、不计算hash。
store_pc按boundary_mc_store减boundary_mc_guest_start绑定，因为guest被复制到GPA 0执行，不能使用ELF链接地址。
修正绑定或ELF重建后，给绑定命令加--overwrite重新生成parsing.json，再给解析命令加--overwrite替换报告；不需要重跑已有成功仿真。
既有input-files.json保留运行时记录，不通过重新冻结旧输入掩盖解析配置修正。
后续parser使用生成的`parsing.json`，不使用尚未绑定的模板。
不沿用历史PC，不要求人工猜测地址。该项按selection/case计数，不伪装成1+5性能协议。
