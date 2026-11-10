# Random input preparation

先按[运行手册](../README.md)进入 dirtygen 目录，初始化 `PLANS`、`RUNS`。
本目录仅准备输入，不启动仿真；九项pattern/seed由`sequences.yaml`列出。
新输出目录必须不存在。

```sh
python3 -m tools.inputs.h1_random_sequences \
  --inputs "$PLANS/random-inputs/sequences.yaml" --output-root "$RUNS/random-inputs"
python3 -m tools.audits.h1_random_sequences \
  --inputs "$PLANS/random-inputs/sequences.yaml" --input-root "$RUNS/random-inputs"
```

第一步生成数组、metadata及burst记录，第二步从实际数组独立生成oracle。
这些都是生成产物；不在parser中重算或隐式生成。
版本化的`normalized-*.yaml`是对应固定输入的解析描述。
如果修改生成参数，必须同步审核这些描述和下游任务身份，不能仅改目录名。
本目录没有`build.yaml`或`execution.yaml`，不要套用仿真任务命令。
