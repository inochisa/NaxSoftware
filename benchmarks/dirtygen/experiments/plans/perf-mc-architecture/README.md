# perf-mc-architecture

PRIVATE_STRONG/PRIVATE_WEAK/SAME_PTE，H1/H2/H4；B0–B3、I0–I3完整architecture矩阵（含各block H1）。

- 构建ELF：36；仿真进程：144。
- 前置人工完成：perf-mc-gate。
- 任务并发仅由control.json的jobs控制（示例为3）；无组内串行或block barrier。144个客户端任务共享H1/H2/H4三个Server，各实例fresh reset、独立测试名称。每个模型Verilator两线程，服务端单项21600秒host timeout，客户端另留60秒取消余量；无wave/trace请求。
- 状态：已通过离线回归、H2 Server生命周期烟测及独立Mill输出下H1/H2同时READY和关闭验证；未运行144项完整矩阵，不是benchmark硬件PASS。

先按[父目录说明](../README.md)进入 dirtygen 目录并初始化 `WORKSPACE`、`PLANS`、`RUNS`，然后选择：

```bash
FAMILY=perf-mc-architecture
PLAN_DIR="$PLANS/$FAMILY"
RUN_ROOT="$RUNS/$FAMILY"
PARSE_INPUTS="$PLAN_DIR/parsing.yaml"
```

固件构建、解析、审计、比较仍按父目录README执行；本计划的仿真执行须额外遵循下面的Server流程。控制文件为`$RUN_ROOT/control.json`，执行状态为`$RUN_ROOT/execution-state`。构建的状态另存`build-state`。

## Server构建、启动、连接及关闭

从dirtygen Python根目录执行。先完成固件build；`servers start`直接调用Mill，自动检查/编译Scala并启动仿真模型，不需要手动compile或生成classpath。

```bash
python3 -m tools.campaigns.servers start --plan "$PLAN_DIR/servers.yaml"
python3 -m tools.campaigns.servers status --plan "$PLAN_DIR/servers.yaml"

python3 -m tools.campaigns.execute --stage run --plan "$PLAN_DIR/execution.yaml" \
  --root "$WORKSPACE" --output "$RUN_ROOT/execution-state" --control "$RUN_ROOT/control.json"

# 正常结束、失败或暂停后，都显式排空关闭；不因执行命令失败而跳过此步。
python3 -m tools.campaigns.servers stop --plan "$PLAN_DIR/servers.yaml" --timeout 21660
```

`servers.yaml`集中定义Mill启动参数、模型参数、socket和workspace。每个Server有独立的`MILL_OUTPUT_DIR`和`SPINALSIM_WORKSPACE`，分别隔离Mill构建锁/Scala产物和RTL/Verilator产物；不是为144个任务复制144套构建。启动时依次拉起三个Server，只收到匹配环境的READY响应才返回。每次启动都由Mill处理增量编译，不直接运行Java、不读取旧classpath。需要指定JDK时使用Mill正常的JDK配置。Mill版本警告须由本机工具配置解决，不绕过构建锁。

状态/运行协议为V1；console使用base64帧隔离，只有显式DONE终态才算执行结束。旧的`echo 参数 | nc`不再是此Server的客户端协议。运行成功仅表示TestBench正常结束，功能结果仍由独立parser检查。

维护暂停：将control.json的jobs改为0，等执行器报告PAUSED，然后stop。维护后start，执行命令加`--resume`。新Server可以有新实例ID；ELF和模型配置不得变化。旧的直接Mill计划不能无条件迁移到这份新计划。

执行状态保存`servers.yaml`展开后的配置快照；恢复时或发射前检测到配置变化会拒绝继续。需要`--rerun`时先stop再start，避免在同一Server内重复使用已经消费的任务ID；不要在运行中编辑模型配置。

超时/取消由仿真线程协作退出，清理完成才发送DONE。客户端断连也请求取消。`stop`拒绝新任务并等待在途任务结束，超时不会默认强杀。若本地仿真库卡死，需人工处理对应Server进程组；该Server内所有任务都可能受影响，不能当成成功或自动重试。

生成产物：`${runs}/servers/perf-mc-h*/`保存Server日志、PID/实例记录和共享模型，任务console仍在各自`runs/<id>/`。`--rerun`不删除共享模型。陈旧socket不会自动删除；先确认原Server已退出。不同工作区同时运行时，应在各自`servers.yaml`中选择不同socket。

独立比较：

```bash
python3 -m tools.analysis.perf_mc_compare --inputs "$PLAN_DIR/comparison.yaml" --root "$WORKSPACE" --output "$RUN_ROOT/comparison"
```
