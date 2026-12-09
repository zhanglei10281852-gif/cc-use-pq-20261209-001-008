# 密径

密径为密码库迁移演练提供离线执行证据。它读取已获授权的自建程序产生的标记和对应 ELF 文件，按探针发生时的映射判定实际执行路径。报告按业务阶段区分通过、违反约定和证据不足，可回查原始记录，也可比较使用同一覆盖规则的两次演练。

## 运行

锁定 Node.js 22.23.4 和 npm 10.9.9。生产工具只使用 Node.js 标准库。原生演练使用 Linux x86-64、GCC 12.2.0、OpenSSL 3.0.22 和 binutils 2.40。两种提供方执行的是 SHA-256 和 SHA-512，分别用作旧路径与候选路径的演练标记。

    npm test
    npm run build
    npm run acceptance
    npm run acceptance:dual
    node src/cli.js --help

assemble 将执行标记、对应 ELF 与覆盖规则组装为可移动目录。输出目录由命令新建，父目录须已存在。analyze 复核材料并归档报告。show 读取报告和摘要。compare 按报告中的角色与阶段说明变化。explain 携带原始材料复核归档并查询指定的事件序号，最多同时查看连续 128 条记录。trace-request 按业务请求编号复核其跨进程各段、交接记录与全部探针；requests 只读取归档中的请求级判断与交接结论。

## 主备接管演练

`npm run acceptance:dual` 编译两个自建工作进程 `fixtures/native/dual_worker.c`（角色参数 `primary`、`backup`）与真实的 legacy（SHA-256）/candidate（SHA-512）提供方，由 `scripts/dual-rehearsal.js` 通过 stdin 命令锁步驱动两个进程，各自把 `/proc/self/maps` 真实映射、`provider_digest` 内标签地址的探针和阶段/交接记录写入标记文件，再按脚本顺序合并为同一条标记流。编排脚本不伪造地址：每个探针都经 ELF 符号表与映射区间重新归属。

五种演练编号共用 `fixtures/native/dual-policy.json`（相同规则摘要，可直接 compare）：

| 演练编号 | 脚本模式 | 叙事与结论 |
| --- | --- | --- |
| `dual-normal` | `normal` | 正常分工：主进程办理 REQ-N1/REQ-N2，备进程只做 `warmup` 同符号预热。无交接，`handoffReview.disposition=no-transfer`、`backupDuty=never-handed`，报告 `pass`；`backup/seal` 为 `transfer` 阶段且 `active=false`，不按缺额判失败。 |
| `dual-candidate` | `takeover` | 真实切换：REQ-T1 未提交的 seal 由主进程经 `HANDOFF` 交给备进程，备进程用 candidate 提供方完成接管段；主进程恢复后独立完成 REQ-T2。交接有效，`backupDuty=verified`，报告 `pass`。 |
| `dual-baseline` | `takeover-legacy` | 与 `dual-candidate` 角色标签、事件数、脚本完全相同，仅接管段加载 legacy 提供方；`backup/seal` 出现受限路径，报告 `violation`。 |
| `dual-gap` | `gap` | 交接真实存在，但备进程接管段在 `LOSS maps` 后探针全部归属 `mapping-loss`；`backupDuty=insufficient-evidence`、报告 `incomplete`，REQ-T2 仍独立 `pass`。“从未交接”与“接管但证据不足”是两个不同结论。 |
| `dual-failback` | `failback` | 切换—倒回弧线：REQ-F3 的 seal 先在备进程开始，`HANDOFF`（backup→primary）后由主进程产出新业务探针，备进程的迟到探针才到达并在旧段标记 `late`；迟到观察不进入主进程新段计数，`lateObservations=1`，报告仍 `pass`。 |

发布对照因此可以定位差异来源：`compare dual-baseline dual-candidate` 中 `backup/seal` 的 `changeCause=path`（承接边与活跃范围不变，仅 `role/symbol` 路径变化，处置 `resolved`）；`compare dual-normal dual-candidate` 中同一阶段 `changeCause=scope`（阶段由停用变活跃、新增 `seal:primary>backup:failover` 交接边，处置 `stable`）；`compare dual-candidate dual-gap` 保留 `not-comparable`/`unresolved` 待核。`trace-request` 输出按序号排列的请求证据，可查到交接之前主进程协商段仍有效的 legacy 证据、交接记录与接管段证据，倒回请求的事件顺序为“交接 → 新承接者探针 → 旧承接者迟到探针”。普通单进程演练（`scripts/rehearsal.js`、`scripts/acceptance.js`、`baseline/candidate/loss` 三模式）的用法与输出保持不变。

## 接口

执行标记清单包含 schema（固定为 1）、run、markers、images、policy。markers 是同目录内的标记文件相对路径，每个 images 元素有 alias、role、path。alias 用于连接运行记录，role 用于覆盖规则，例如候选密码库，同一角色可有多个不同构建。所有相对路径使用斜杠且需位于清单目录内。

标记文件为 UTF-8 制表符文本，第一行为 CIPHER-MARKERS 和版本 1，最后一行为 COMPLETE 和事件数。事件先列名称、单调纳秒时钟、进程号，然后列以下字段。地址、偏移和时钟以无前缀的小写十六进制文本表示，进程号、线程号和丢失数量用十进制。

| 事件 | 自定义字段 |
| --- | --- |
| OPEN | 进程角色 |
| EXIT | 无 |
| MAP | 映射编号、起址、终址、文件偏移、执行件别名，匿名映射用 - |
| UNMAP | 映射编号 |
| RESET | 现有可执行映射的完整快照，每五列一组 |
| ENTER | 线程号、业务阶段、阶段实例；可选第四列业务请求编号 |
| LEAVE | 线程号、阶段实例；可选第三列业务请求编号，须与进入一致 |
| HANDOFF | 业务请求、业务阶段、交出阶段实例、接入阶段实例、交接原因、交出进程角色、接入进程角色 |
| PROBE | 线程号、探针地址 |
| LOSS | 丢失范围 maps、probes 或 both，以及丢失数量 |

同一业务请求可在多个进程实例上各有一个或多个阶段段；HANDOFF 把同一请求的段按顺序连接，并声明职责在两个进程角色之间的转移方向。没有请求编号的阶段维持单进程演练语义。

另可直接提交规范化材料。manifest.json 的字段为 schema、trace、artifacts、policy。artifacts 元素包含 ELF 的 identity（内部 GNU build ID）、role、path 和 sha256。trace 是 NDJSON，首行为 kind=header、version=1、run、machine=x86_64、clock=monotonic-ns、pageSize=4096。文件以包含 kind=seal、events、sha256 的末行封存，其中摘要覆盖其前所有原始字节和换行。中间事件有 kind、seq、ns、pid，序号从 1 连续递增，时钟非递减。事件名称和额外字段如下。

| kind | 额外字段 |
| --- | --- |
| process-open / process-close | process / 无 |
| map / unmap | map 对象 / id |
| map-reset | maps 数组 |
| phase-enter / phase-leave | tid、phase、episode、可选 request / tid、episode、可选 request |
| handoff | request、phase、fromEpisode、toEpisode、cause、fromProcess、toProcess |
| probe | tid、pc |
| loss | scope、lost |

map 的字段按编号、范围、文件偏移、构建身份分别为 id、start、end、offset、image。起址包含、终址排除。image 缺失时使用 null。映射按 4 KiB 对齐。进程编号须先关闭才能在同一采集中复用。每个线程同一时刻运行一个业务阶段，阶段实例在一个进程实例中唯一；带 request 的阶段属于一个业务请求，同一请求的段可落在不同进程实例，交接由 handoff 事件显式连接。出现 maps 或 both 丢失后，映射状态需要 RESET 才能恢复可信。丢失发生时打开的受审计阶段保留证据缺口。封存记录可以验证材料字节完整性，来源信任由接收方另行核验。

policy 包含规则 id 和 stages 阶段列表，另可含可选 topology（`{primary, backup}` 两个进程角色）。每项 stage 按 process、phase 确定生效范围，可选布尔 `transfer` 表示该 `(process, phase)` 只在 handoff 把该阶段职责接入此角色时承担最低阶段数；没有任何接入交接时该阶段 `active=false`，不把“职责从未移交”计成缺额。episodes 是最低完整阶段次数，minimum 是每次阶段中预期路径的最低命中数。required、forbidden、context 分别列出预期、受限、背景路径，每条包含 role 和 symbol。一个探针即使落在多个同类符号的公共地址，也只计一次命中。不同规则类别的重叠符号无法单独证明某个路径。受限路径的确证可以支持违规结论，其他缺口会保留在同一结论中。采集达到约定覆盖前，缺失证据保持待核。范围外探针单独计数。请求级追踪按实际承接者归属每个段：有效交接的接入段是所交接阶段的权威履行段，交出段若属同一阶段则降为此前尝试；交接之后旧承接者到达的探针在旧段标记 `late` 并计数，绝不并入新承接者段；交接引用无法解析时交接 `valid=false`，请求结论保留 `handoff-reference-unresolved` 缺口。备进程预热阶段即使走过相同符号，也只按其自身预热规则判定，不能证明接管段履行了业务承诺。

报告保留各类探针计数、每个阶段实例每类至多 20 条定位证据，以及该阶段观察到的符号集合；另含 `requests`（每个业务请求的有序段、每段结论/计数/证据、`authoritative` 与 `transferRole`、迟到探针数）和 `handoffReview`（交接明细、有效性、`takeovers`/`failbacks`、迟到观察数、总体 `disposition` 与备进程职责结论 `backupDuty`：`never-handed`、`verified`、`insufficient-evidence`、`violation` 或 `not-configured`）。归档编号在归档目录中唯一，重复提交同一报告返回已有摘要，提交其他内容需要新演练编号。归档目录所在文件系统需支持同目录硬链接及普通文件同步。compare 要求规则摘要和采集架构一致，对证据不足的变化保留待核状态；除原有证人增减与 disposition 外，每个阶段给出 `changeCause`（`path` 表示承接范围不变而实际提供方/符号变化，`scope` 表示阶段活跃状态或交接目标变化，`path+scope` 表示二者同时，`none` 或 `unresolved`），并给出 `handoffScope` 的交接边增减。explain 要求报告与重读出的采集、执行件和规则完全一致，可查看样本证据之外的记录；`trace-request` 同样复核整份归档摘要并返回该请求的全部相关事件（交接、带请求的阶段起止、其各段探针，以及段时间窗内的 loss），`requests` 可直接列出归档中所有请求的独立判断。

输入为单机单时钟。ELF 解析支持带 GNU build ID 的小端 x86-64 ELF64，使用可执行程序段和本地符号表，不装载待分析的文件。采集文件上限 16 MiB 和 75,000 条事件，执行件单文件上限 32 MiB，单次演练执行件总计上限 96 MiB。归属结论仅涵盖输入中实际记录的阶段和探针。
