# 当前正确性举证：验证方式与结论边界

日期：2026-11-15。

本文件与本目录现有性能报告并列保存，不修改历史报告。
用户已报告完成正确性矩阵运行；本文件记录后处理方法，**不是本轮116个实例已经独立审核PASS的报告**。
以下命令不构建固件、不启动Server、不重跑仿真。

## 范围

| 计划 | 实例数 |
|---|---:|
| perf-mc-gate | 36 |
| wp-epoch-gate | 24 |
| rearm-optimized-gate | 8 |
| h1-random-gate | 12 |
| h1-random-ptw-tlb-gate | 12 |
| buffer-boundary | 6 |
| buffer-pressure | 18 |
| 合计 | 116 |

实际任务、输入和路径来自[计划目录](experiments/plans/README.md)与
[catalog.yaml](experiments/plans/catalog.yaml)，不是从历史性能报告推断。
本范围不含ISA全矩阵、PMP/observer、Spike minimum或所有历史correctness运行。

## 1. 初始化与产物位置

从VexiiRiscv根目录执行：

```bash
cd ext/NaxSoftware/benchmarks/dirtygen

WORKSPACE=$(python3 -m tools.shared.input_files workspace --paths experiments/plans/paths.yaml)
PLANS=$(python3 -m tools.shared.input_files plans --paths experiments/plans/paths.yaml)
RUNS=$(python3 -m tools.shared.input_files runs --paths experiments/plans/paths.yaml)
AUDIT_ROOT=$(mktemp -d "$RUNS/correctness-audit-XXXXXXXX")
echo "审核结果：$AUDIT_ROOT"
```

`RUNS`下的console、trace、ELF、JSON、CSV和comparison均为**生成产物**，不是版本化源码依赖。
新审核目录与现有性能矩阵目录同属`RUNS`；每次使用新目录，保留之前的审核结果。
逐任务解析报告仍写到相应矩阵的`runs/<task>/report.json`。

buffer-boundary和buffer-pressure必须已经使用本轮实际ELF完成符号绑定。
仅当`$RUNS/<family>/parsing.json`尚未生成时，执行：

```bash
FAMILY=buffer-boundary  # buffer-pressure使用同一命令，替换FAMILY
python3 -m tools.inputs.elf_bindings \
  --inputs "$PLANS/$FAMILY/elf-bindings.yaml" --root "$WORKSPACE"
```

ELF重建或绑定配置修正后，给上述命令加`--overwrite`重新生成绑定，再以`tools.reporting.parse --overwrite`重解析已有console。
store PC是`boundary_mc_store - boundary_mc_guest_start`，不是ELF链接地址；guest在GPA 0执行。
不得人工猜测store PC或将模板中的null作为有效地址。保留原运行input-files.json，不通过重写历史hash清单掩盖配置修正。

## 2. 输入完整性、UART和物理生命周期

整段在子shell中执行；任一步失败立即停止，不输出虚假完成状态：

```bash
(
for FAMILY in \
  perf-mc-gate \
  wp-epoch-gate \
  rearm-optimized-gate \
  h1-random-gate \
  h1-random-ptw-tlb-gate \
  buffer-boundary \
  buffer-pressure
do
  PLAN_DIR="$PLANS/$FAMILY"
  RUN_ROOT="$RUNS/$FAMILY"
  PARSE_INPUTS="$PLAN_DIR/parsing.yaml"

  case "$FAMILY" in
    buffer-boundary|buffer-pressure)
      PARSE_INPUTS="$RUN_ROOT/parsing.json"
      if [ ! -f "$PARSE_INPUTS" ]; then
        echo "缺少ELF符号绑定：$PARSE_INPUTS"
        exit 1
      fi
      ;;
  esac

  echo "=== VERIFY INPUT HASHES: $FAMILY ==="
  python3 -m tools.audits.files verify \
    --manifest "$RUN_ROOT/input-files.json" --root "$WORKSPACE" \
    > "$AUDIT_ROOT/$FAMILY-input-integrity.json" || exit 1

  echo "=== PARSE AND CHECK ORACLES: $FAMILY ==="
  python3 -m tools.reporting.parse \
    --inputs "$PARSE_INPUTS" --root "$WORKSPACE" --overwrite || exit 1

  echo "=== PHYSICAL LIFECYCLES: $FAMILY ==="
  python3 -m tools.audits.shdlt_validation \
    --inputs "$PLAN_DIR/lifecycles.yaml" --root "$WORKSPACE" \
    --output "$AUDIT_ROOT/$FAMILY-lifecycles.json" || exit 1

  echo "=== COMPLETED: $FAMILY ==="
done
)
```

解析器先验证该计划全部source，再替换report.json；需保留旧JSON时先备份，或去掉`--overwrite`。
生命周期审核不支持`--overwrite`，本流程通过新审核目录避免覆盖。

若输入清单因解析YAML修复而发生hash差异，应记录变更文件、原因和对应版本。
**不得刷新旧input-files.json来冒充运行前后未变化。** 清单缺失也应标为证据缺口，
事后生成的新快照只能证明生成时文件状态。

## 3. 已交付的WP/SHDLT配对检查

第2步全部成功后执行；这不是额外仿真：

```bash
(
for FAMILY in wp-epoch-gate rearm-optimized-gate; do
  python3 -m tools.analysis.wp_epoch_compare \
    --inputs "$PLANS/$FAMILY/comparison.yaml" --root "$WORKSPACE" \
    --output "$AUDIT_ROOT/$FAMILY-comparison" || exit 1
done
)
```

配对范围由comparison.yaml显式选择。不得将这些配对统计解释为所有计划的
architecture↔RVLS完整功能签名认证。

## 4. 报告判读

| 证据 | 可以说明 | 不能单独说明 |
|---|---|---|
| execution.json | 所选命令完成、退出码、超时/中断状态 | 所有架构语义正确 |
| runs/<task>/report.json | 对应UART身份、样本和固件oracle通过 | 未观测的内部事件正确 |
| *-lifecycles.json | 所选physical logger生命周期符合当前检查 | 完整CAS与架构store关联、预期事件一定出现 |
| *-input-integrity.json | 清单文件与冻结hash相同 | 功能正确或性能因果 |
| *-comparison/ | 计划指定字段的配对和统计通过 | 全历史或全部跨mode认证 |

生命周期结果应明确为`scope=PHYSICAL_LIFECYCLE_ONLY`。
当前通用工具检查pending/committed/superseded/error状态序列和记录格式；
它不独立认证RVLS final-drain，不证明完整CAS↔架构store归属。
零事件trace也可能通过这一有限检查；不能据此证明应有事件已发生。
故障注入测试允许的error事件亦不能不分场景地要求全部为零。

完整正确性举证还须结合实际RVLS启用配置、运行时检查和成功结束证据，
以及适用的专用CAS/store、INDEX、异常或跨mode检查。
没有对应证据的项目保留为未验证，不填零、不补写PASS。

## 当前交付状态

- 已提供：7套计划的报告验证命令、路径、前置条件及结论边界。
- 未在本文件编写过程中执行：最新116个实例的整套离线审核。
- 未执行：构建、TestBench、RVLS重跑或性能重采。
- 未覆盖：历史报告、原始console/trace、ELF和既有结果。

执行后应按实际输出补充PASS/FAIL与缺失项，而不是仅凭用户完成运行的说明自动认证。
