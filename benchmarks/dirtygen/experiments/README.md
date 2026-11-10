# 独立阶段的数据接口

实际计划、目录初始化和控制文件操作统一见 [plans/README.md](plans/README.md)，当前测试范围索引见 [MANUAL_VALIDATION.md](MANUAL_VALIDATION.md)。本文只定义数据接口。执行、解析、审计、分析和文件完整性检查各自独立；不提供自动串联的总控脚本。

`single.yaml`和`pair.yaml`是交接格式样例，不是可直接运行的已验证实验：输入ELF、完整CPU配置和运行目录必须由用户提供。独立执行器、解析入口和文件清单工具分别消费对应节；旧runner执行入口已退役，不再接受运行请求。

执行/解析/files节由对应工具单独选择，不隐式调用另一个节。比较器和审计器使用各自独立YAML；可用的WP比较样例为`pair-comparison.yaml`。`tools.shared.input_files.read(path)`读取mapping，并在显式声明`paths_file`时绑定命名路径；不生成矩阵、不计算hash、不判断实验PASS。

## 路径与身份

- 当前交付计划声明`paths_file`，其位置相对计划文件；命名路径定义相对路径配置文件，并可引用此前定义的`${name}`。绑定结果为绝对路径，应用于argv、env、cwd、输入、输出和manifest。配置入口为`plans/paths.yaml`。
- 未声明`paths_file`的旧数据保持原规则：输入/输出/cwd相对显式`--root`，argv中的相对路径相对任务cwd，YAML位置不改变解释。所有数据均不执行shell展开；argv是数组，env只覆盖列出的变量。
- task ID对应执行记录及解析source ID。E0/E1、I0–I3及backend/mode标签用于结果关联，不触发执行依赖。
- 原有`input-files.yaml`仍是文件别名表，路径继续相对现有调用者传入的root。它不承担执行计划职责；注释中的历史build路径均指既有生成产物。
- 文件绑定在每个进程中首次读取后固定。编辑YAML后开始新调用，不在同一次运行中热更新参数。`load(path)`提供一次读取后的映射，旧path/template/paths调用共享该读取结果；数据类型在加载边界判定一次，取单路径/列表时仍保留类型错误提示。

## 执行

`execution.tasks`是扁平的独立任务列表。`control.json`的`jobs`是唯一的任务并发控制；计划中不得设置`execution.jobs`。任务按列表顺序提交，没有组内串行或block barrier，也不提供任意DAG。任务数量从列表得到，不另存预期总数。输入准备、构建和gate放行仍由用户在阶段之间完成。

任务提供id、argv、cwd、env、timeout_seconds和独立output目录。输出已存在则停止，不能自动覆盖；任务非零退出/超时后停止新发射，在途任务收尾。暂停只停止新发射。恢复使用下述显式resume，不从历史目录猜测。

每个任务写execution.json及console.log。execution.json仅记录：task_id、实际argv/cwd/env覆盖、started_at、ended_at、exit_code（无法取得则null）、timed_out、interrupted、console路径。不记录功能PASS、hash或解析结果。不能把退出0当作固件正确。

## 解析

`parsing.sources`显式列出execution_record、console、protocol、expected和output。protocol选择现有协议读取逻辑，不新建通用规则表达式；expected只含用户选择的身份和采样期望。样例使用现有ABI的1 warmup+5 measured，不能仅改YAML就宣称固件支持其他次数。

解析一次产生既有标准report JSON，保留实际计时、错误字段和NOT_COLLECTED。实际命令失败、输出不完整或固件错误应报告来源并返回失败，不补行、不筛掉失败sample、不自动重跑。后续处理由人工决定。

## 审计、比较与文件清单

- 独立audit数据列出实际ELF/trace、符号绑定和事件作用域；缺失trace不得按零事件处理。格式按下文各审计器的真实接口。
- 独立comparison数据列出已解析source和配对两侧。正式规则和统计仍是现有算法；任务表决定输入集合。先逐repetition计算，再聚合；不能静默覆盖重复键，不提供eval或自定义公式DSL。
- files仅列出用户选择的文件及清单位置。生成和核验是用户分别调用的独立动作，不由执行/解析/统计自动触发。文件hash通过不代表实验正确。
- 不要求重新解析历史console；历史标准结果由用户显式选择。历史报告、失败目录及原始数据不改写。

## 当前验收边界

两份执行/解析样例用于接口演示，实际任务表位于`plans/`。测试用版本化`tests/data`和临时目录验证路径绑定、迁移及阶段隔离；交接测试使用假进程和真实比较器。交付计划尚未实际运行，路径与离线工具通过不构成硬件或全矩阵PASS。

## 独立文件清单工具（阶段2）

从`benchmarks/dirtygen`目录调用；以下路径由用户选择，不会启动其他阶段：

```sh
python3 -m tools.audits.files generate --inputs /path/to/plan.yaml --root /path/to/workspace
python3 -m tools.audits.files verify --manifest /path/to/workspace/output/files.json --root /path/to/workspace
```

生成读取YAML的`files.inputs`和`files.manifest`。也可用`--output`显式指定清单（相对当前工作目录）；输出父目录须已存在，已有文件拒绝覆盖。输入只支持明确文件列表，不扫描目录、不展开glob、不寻找替代文件。文件顺序按用户列表保留，重复/自引用拒绝。

生成格式为`{"files": [{"path": "...", "sha256": "..."}]}`。核验同时接受`files`路径/hash映射，或通过`--field output_sha256`选择既有results中的输出映射；不递归猜测其他嵌套manifest。所有记录中的相对文件路径均依据显式`--root`，不是清单所在位置。

核验只向stdout输出JSON：`scope=FILE_INTEGRITY_ONLY`、总体PASS/FAIL及逐文件MATCH/MISMATCH/UNREADABLE。退出0表示选定文件全部匹配，1表示失败；格式/文件读取错误写stderr并退出1。它不会改清单、刷新期望hash、删除文件或检查实验状态。历史实验FAIL与文件完整性PASS可以同时成立。

生成失败不会因输入缺失留下清单；写文件本身若被中断可能留下不完整文件，下一次仍拒绝覆盖，由用户检查处理。输入文件须在静止状态下核验；工具不提供运行中快照或锁定。

## 独立执行入口（阶段3）

```sh
python3 -m tools.campaigns.execute --stage run --plan /path/to/user.yaml --root /path/to/workspace --output /path/to/run-state --control /path/to/control.json
```

只读取execution节，原样启动argv，不经过shell。output是执行记录目录，不是任务输出根目录；每个task.output仍依据root解释。为避免覆盖，记录目录和各任务输出目录不得相同或互相嵌套，且首次执行必须不存在。父目录可自动建立。用户负责在命令/env中提供需要的Mill/Spinal独立工作区，执行器不隐式复制缓存。

`execution.stage`明确为`build`或`run`，CLI的`--stage`必须匹配。
编译和运行是独立调用，不自动串联；stdout及执行记录均记录stage。
正常首次运行仍拒绝已有输出；显式`--rebuild`/`--rerun`才允许先归档再重做。
归档清单来自`execution.restart_paths`，路径必须在执行状态目录的父目录内，
且不得包含control文件或仍标为running的状态目录。完整规则和命令只在
[运行手册](plans/README.md)维护；样例没有restart_paths时不提供重做功能。

必须传入`--control /path/to/control.json`，例如`{"jobs": 3}`。jobs允许任意非负整数，没有计划侧并发上限；实际发射量不超过剩余任务数。执行中调高会发射更多任务，调低不杀在途任务，等其收尾后再按新额度发射。设为0或发送SIGINT/SIGTERM后不再发射，等待在途任务完成后退出。恢复须由用户将control恢复正数并显式加入`--resume`，仅接受paused、相同计划/root及一致的成功执行记录；running/failed/completed拒绝恢复。执行记录只证明命令运行事实，不是源码/文件完整性证据。

仅为恢复既有运行保留旧`blocks/groups/tasks`格式及其原顺序约束；不能与新的`execution.tasks`混用。暂停恢复允许任务列表及其他属性完全不变的旧格式→扁平格式迁移，先验证旧执行记录，再保存schedule_history并切换剩余任务调度；不允许人工改写保存的计划。其他计划变化仍拒绝恢复。

任务超时会终止其进程组并记录失败，不重试；其他在途任务自然结束。非零退出、启动失败或control损坏同样停止新发射。completed只表示全部任务退出0，paused表示尚有任务未发射，failed表示执行失败。不存在功能PASS、自动trace、parser调用或hash计算。

验证使用短小假进程，不启动实际实验。旧campaign、ISA及preflight总控入口现已停止执行，直接调用会报退役提示；它们不转发到新入口，也不会自动诊断或重试。仍被离线分析器使用的历史数据结构、命令描述和检查函数保留为导入接口，后续解析/分析迁移单独处理。执行计划不调用这些旧模块，不按suite扩展隐藏矩阵。缓存复制、构建、仿真如有需要，须逐项写入用户命令数据。

## 独立console解析入口（阶段4）

```sh
python3 -m tools.reporting.parse --inputs /path/to/user.yaml --root /path/to/workspace
```

只读取parsing节，先检查所选source的执行记录：task_id、退出码、超时/中断、结束状态及console路径必须对应。然后复用既有解码器，输出其标准JSON，不包成新的campaign格式。支持WP ABI v1/v2、measurement单/多hart、NO_TRACKING、H1 random、旧epoch、perf/perf-mc、buffer boundary/MC、core ABI、fault atomicity、implicit VS PTE及ISA协议。

WP协议用原UART前缀指定protocol，expected提供workload、value、hart_count、backend及warmup/measured。backend沿用现有parser参数`wp-dirty`/`shdlt`；实际UART大写身份仍由parser核对。NO_TRACKING用`shdlt-dirtygen-no-tracking-reference-v1`并提供profile，不成为epoch backend。

H1 random另外显式提供input JSON路径，内容是已生成的meta/oracle/bitmap/last_values/sequence_sha256输入描述。解析只读取它，不在此重算序列/hash、不执行生成器；输入完整性另用文件工具检查，独立序列oracle另行审计。真实tracking结果仍来自console，不以该描述填补输出。

任何source解析失败都不发布本次选定集合的结果，错误指出source及console；不补行或重跑。输出已存在拒绝覆盖，写入I/O中断后由人工处理可能留下的文件。没有采集或审核trace的入口不会输出trace PASS或将事件填零：该入口只产出samples；trace应独立审核，再由显式数据选择其结果。

其他协议的expected参数：perf使用suite/schedule及可选config_id；perf-mc使用hart_count/workload/baseline；buffer boundary使用hart_count/profile/store_pc，buffer MC仅需hart_count；ISA使用family/hart_count/case。core、fault、implicit协议复用已有记录定义。case型输出可通过record_counts映射指定实际记录列表长度，不伪装成warmup/repetition。

WP原生记录直接处理，不再把measurement转为v2、再转为v1或用零填充未采集检查。固件已经通过status及明确错误字段报告的canonical/PTE/data、fault accounting、同步和计时错误，只检查实际错误信号；不重复构造器内部的算术验证。记录身份、完整性、数值格式及未采集状态仍在外部输入边界检查。没有对应固件错误信号的trace归属、物理/架构分离及SHDLT MC instret契约保留独立检查。

旧reporting CLI全部退役，不再把console解析与ELF/trace审计串联。Make的report/perf-report/perf-mc-report使用PARSE_INPUTS及PARSE_ROOT显式数据。stored-report重复校验已从random campaign及分析调用处删除；独立分析仍可核对计时公式，后续审计/比较阶段不在此完成。

## 独立输入与审计（阶段5）

输入生成和独立oracle分别调用，不再由Make串联。`prepare-h1-random-inputs`只生成，必须提供`RANDOM_INPUT_PLAN`；不会顺带输出oracle。

```sh
python3 -m tools.inputs.h1_random_sequences --inputs /path/to/sequences.yaml --output-root /path/to/new-inputs
python3 -m tools.audits.h1_random_sequences --inputs /path/to/sequences.yaml --input-root /path/to/new-inputs
```

`sequences`是显式case列表，每项为directory、pattern、workload_seed、simulation_seed、tracked_pages、operations和burst_x_uniform_integer。不按固定seed集合扩展矩阵，不读取时间或当前源码hash。目录名不编码语义。输入内容digest仍是固件descriptor所需的序列身份，不是整目录文件完整性认证。oracle从实际数组独立重算dirty set、last-write及实际连续段，并核对原始burst展开；不以生成器汇总字段作为答案。

本轮两word oracle支持最多128页；host数据的其他合法规模不代表现有固件target已支持新参数。输入数据不自动改变固件ABI。descriptor emitter只映射选定身份，不重新读数组或验证hash；文件核验另行执行。

ELF审计器使用`--inputs DATA --root ROOT --output FILE`，只读取既有ELF，可调用nm/objdump，不构建或仿真：

| 模块 | 数据 |
|---|---|
| audits.wp_epoch | pairs列表：profile/workload/wp/shdlt |
| audits.wp_epoch_timing | pairs列表另含v1_wp/v1_shdlt |
| audits.wp_measurement | configurations列表：profile/workload/value，以及measurement、validated两组backend→ELF路径 |
| audits.wp_rearm_optimized | configurations列表：value，以及optimized、legacy两组backend→ELF路径；可选mc_smoke给出optimized/legacy/workload/backend |
| audits.no_tracking | objects列表：profile/workload/value/hart_count/config_id/no_tracking/wp/shdlt |

这里backend路径键是`wp-dirty`和`shdlt`。pair本身的语义要求两者齐全，但不要求17组、34个artifact或特定页数集合。NO_TRACKING不再重新证明历史B0候选被拒绝。输出保留结构比较所用code-window/规范化指令digest；不生成整ELF文件清单hash，后者由files工具独立负责。

`audits.h1_random_elf`使用`--elf ELF --input NORMALIZED_INPUT --contract LAYOUT --backend BACKEND --output FILE`。INPUT为已有meta及sequence_sha256等描述，不重读历史输入目录。LAYOUT含addresses映射及code_page_bytes；现有布局示例为h1-random-layout.yaml。固定selection magic、真实SD解码、trap/AMO/HFENCE和ABI符号约定仍由代码检查，不能通过数据关闭。

`audits.shdlt_validation`现在只接受traces列表（每项trace及可选expected统计子集），检查physical lifecycle。自然竞争不要提供固定winner/attempt预期；合成受控fixture才使用精确计数。它不会核验历史HEAD、重复读取性能comparison或创建统一历史报告。输出scope明确为PHYSICAL_LIFECYCLE_ONLY，不声称CAS↔架构store归属已通过。

`analysis.shdlt_contention --inputs DATA --root ROOT --output DIR`独立接收samples、trace、hart_count、boundaries.start/end及layout（tracked_gpa/log_base/hart_stride/tracked_pages）。边界PC来自用户选定ELF的符号，不通过时间猜测epoch。按实际sample数量检查完整区间；pending/错误归属/错误slot仍失败，没有accept事件时保留NOT_COLLECTED语义，mismatch不自动等于并发竞争。输出目录中的JSON/CSV均为生成产物。

测试使用版本化合成数组/trace/符号数据，不依赖ignored历史构建目录；实际ELF未提供时不会启动隐式构建。下列分析CLI已与旧campaign认证加载链分离；全库最终验收另行进行。
## Selected-result analysis

`tools/analysis/h1_random.py`, `h1_random_ptw_tlb.py`, and
`wp_rearm_optimization.py` accept `--inputs PLAN --root ROOT --output NEW_DIRECTORY`.
They read parsed JSON results, not console/ELF/campaign certification chains.
Their inputs select sources explicitly:

```yaml
sources:
  - id: wp
    report: output/wp/report.json       # generated parser result
    samples_path: [samples]             # use [samples, samples] for wrapped reports
    repetitions: [0, 1, 2, 3, 4]
    expected: {harvest_backend: WP_DIRTY} # optional sample identity constraints
```

Warmup is excluded; missing or duplicate repetitions fail. No HEAD/file-hash
verification, fallback source, console replay, or execution occurs. Additional
provenance labels in the input document are preserved, not certified.

Pair selection depends on the calculation, not on a historical suite name:

- H1 random: each `pairs` entry has `block`, sequence metadata in `input`, and
  `wp`, `shdlt`, `reference` source IDs. The input includes pattern, workload seed,
  simulation seed, sequence identity, dimensions, dirty pages and burst statistics.
- PTW-TLB: each entry has `block`, `input`, and `without`/`with` maps from
  `wp-dirty`, `shdlt` and optional `reference` to source IDs. References must be
  selected for both profiles or neither. Backend comparisons never cross profiles.
- Rearm: each entry has `block`, `value` (dirty pages), and `legacy`/`optimized`
  maps from `wp-dirty`/`shdlt` to source IDs. Optional `instruction_evidence` names
  a separately generated audit result; the analyzer does not re-run that audit.
  Trace/CFG checks now live in `tools/audits/rearm_trace.py`.

`tests/data/analysis/tlb.yaml` is a complete small synthetic input example, not an
experiment result. All differences and ratios are computed per repetition before
median/MAD/inclusive-IQR aggregation; zero denominators yield null. Output counts
and tables describe selected data. Analysis PASS is not a correctness-gate PASS.

`perf_mc_results.py` accepts `comparisons: [{id: NAME, file: RESULT_JSON}]` with the
same CLI flags. It retains each block's supplied statistics and summarizes observed
physical events for every represented hart/workload/backend, without imposing a
historical H2/H4 or I0–I3 matrix.

### WP and baseline performance comparison

`wp_epoch_compare`, `perf_compare` and `perf_mc_compare` also use
`--inputs PLAN.yaml --root ROOT --output OUTPUT`. Their prior campaign-loader
CLIs are retired; historical commands/results remain in Git and are not rewritten.
All report/comparison paths below denote generated outputs, not source dependencies.

- A source can add `select: {baseline: B0}` to select rows from a multi-selection
  standard report. `expected` checks the selected rows; `repetitions` explicitly
  declares the measured set. Duplicate selected repetitions and empty/missing
  pairs fail. Warmups never participate. No hidden matrix or fallback source exists.
- WP epoch `pairs`: `{id, wp, shdlt, reference?, equal_fields, selection?}`.
  `equal_fields` names shared functional fields (canonical, PTE/data, rearm and
  acknowledgements); mechanism-specific fault/log counts are not compared as equal.
  WP/SHDLT identities remain enforced. `reference` is workload-only and separately
  labelled REFERENCE_ONLY, never another formal backend.
- Single perf `pairs`: `{id, baselines: {B0: SOURCE, B1: SOURCE, B2: SOURCE,
  B3: SOURCE}, equal_fields, selection?}`. The B0--B3 formulas retain their meaning;
  group membership, blocks, seeds and repetitions come from data.
- MC uses the same fields plus `kind: ordinary|prefilled`. PREFILLED selects B2/B3
  and `observation_match_fields` in parsed trace rows. A source may name `trace`,
  a generated JSON report with a `samples` array keyed by actual `sample` ID.
  A supplied trace must contain the selected samples; absent trace is unknown,
  never zero. PREFILLED requires trace because matching is observation-dependent.
- MC optional `scaling: [{reference: PAIR_ID, target: PAIR_ID, hart_count: N}]`
  pairs matching repetitions; it does not guess a reference block or infer harts.
- `selection` is a provenance label, preserved without reconstructing historical
  HEAD, source/hash or execution proofs. When feeding MC comparisons into
  `perf_mc_results`, include `hart_count`, `workload`, `isolation_block_id` there.

Tracked synthetic examples (not measured experimental data):
`tests/data/analysis/wp_epoch.yaml`, `perf.yaml`, `perf_mc.yaml`.
For example, from `benchmarks/dirtygen`:

```sh
python3 -m tools.analysis.perf_compare --inputs tests/data/analysis/perf.yaml \
  --root tests/data/analysis --output build/example-perf-comparison
```

Each comparator returns numerical analysis, not campaign certification. Parser,
trace audit and integrity checks remain separate user-invoked stages. Invalid
selection or missing data fails before output creation; no rerun is started.

## Offline acceptance

`make test-offline` runs all current Python tests, including the Svadu subdirectory.
Executor tests launch only small synthetic Python processes. The handoff fixture
`tests/data/handoff/plan.yaml` exercises explicit executor → parser → comparison
calls in a test; no production script orchestrates those stages. Trace auditing
and file hashing are called separately, with forbidden-call checks at boundaries.

Tests do not search ignored build directories for an ELF. Two optional ISA
integration cases are `NOT_RUN`/skipped by default. To run them, explicitly set
`DIRTYGEN_ISA_TEST_INPUTS` to a YAML manifest modelled on
`tests/data/isa-artifacts.example.yaml`. Its executable and ELFs are **generated
artifacts** supplied by the user; paths are relative to that manifest. Tests never
compile or download missing artifacts. The host executable must be trusted.
These optional cases are not part of the pure-Python acceptance claim.
