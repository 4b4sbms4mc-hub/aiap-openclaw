# AIAP Weave 0.1 · 组织版

本目录代码和测试属于官方多人扩展，适用随附的 PolyForm-Noncommercial-1.0.0 或与作者另行签订的商业许可。依赖的 AIAP Core 使用其自身许可证。

在可信本地服务账户下运行。每个家庭、企业、小组有独立的 Core 目录，以其中的 general 空间作为组内共识空间。个人 Core 由个人单独运行。服务数据目录和本地操作系统账户只交给可信宿主；向实际成员提供工具接入时需要另行绑定已认证身份。本版入口是本地 Python 或 JSON Lines，不提供网络服务。

## 节点与记忆的关系

每个 Core 内部是一张分层的记忆关系网。节点是记忆，M0、M1、M2 表示层级，包含、应用、派生等关系把相关记忆连起来。一条记忆可以关联多条其他记忆。

多人扩展维护个人与群组之间的授权关系网。成员身份、管理角色和委派记录在具体关系上。同一个人可以加入两个家庭，同时管理一家企业。群组可以建立或解除协作，每次访问按对应群组和当前有效授权判断。

例如，成员把陪诊安排提交到联合照护组，另一名有审批权的成员批准后，安排进入照护组的共享 Core。提案人随后退出，安排仍归照护组，其余获授权成员可以继续检索。这里的网状结构描述节点之间的逻辑关系。第一版的运行范围为单台可信主机。

## 运行

使用安装了 aiap-core-service 1.1.0rc5 的 Python，从本目录执行：

    python -m unittest discover -v
    python local.py /path/to/private/new-group-store register
    python local.py /path/to/private/new-group-store serve

register 由本机操作员执行一次，返回成员编号、primary 凭据编号、到期时间和仅在签发时返回的 token。serve 每行接收一个 JSON 对象并返回一行 JSON。将凭据通过标准输入传入。成员接口只接受操作白名单。不向成员提供数据库文件或本机账户访问权。

    {"token":"<成员凭据>","operation":"create_group","params":{"name":"家庭 A","kind":"family"}}
    {"token":"<管理员凭据>","operation":"invite","params":{"grp":"<家庭编号>","person":"<受邀成员编号>"}}
    {"token":"<受邀者凭据>","operation":"accept","params":{"edge":"<邀请编号>"}}
    {"token":"<成员凭据>","operation":"propose","params":{"grp":"<家庭编号>","text":"家庭例会安排在周日"}}
    {"token":"<审批人凭据>","operation":"pending","params":{"grp":"<家庭编号>"}}
    {"token":"<审批人凭据>","operation":"review","params":{"grp":"<家庭编号>","delta":"<提案编号>"}}
    {"token":"<审批人凭据>","operation":"decide","params":{"grp":"<家庭编号>","delta":"<提案编号>","approve":true}}
    {"token":"<成员凭据>","operation":"search","params":{"grp":"<家庭编号>","query":"例会"}}

## 成员登录凭据（开发分支）

本地宿主签发的成员 token 有效期为 **15 分钟**，每次 JSON Lines 请求都在治理事务开始时重新验证。成员编号长期保留；同一个人可同时持有多个具名凭据，例如 primary 和 desktop。slot 用作操作员区分客户端的标签，持有 token 即可使用对应成员身份。成员 bearer 由可信宿主人工签发。需要自动续期的共享空间只读客户端可使用下述独立 runtime 配对。

| 宿主操作 | 命令（在本目录运行） |
|---|---|
| 查当前凭据及历史，返回编号、标签、期限、状态和替换关系 | `python local.py <目录> list-credentials --person <成员编号>` |
| 为同一成员添加另一个客户端 | `python local.py <目录> issue-credential --person <成员编号> --slot desktop` |
| 替换该客户端当前或已过期的凭据 | `python local.py <目录> rotate-credential --person <成员编号> --credential <旧凭据编号>` |
| 吊销一份凭据，其他客户端继续使用 | `python local.py <目录> revoke-credential --person <成员编号> --credential <凭据编号>` |
| 吊销该成员此刻已有的全部登录凭据 | `python local.py <目录> revoke-credential --person <成员编号> --all` |

列表默认每页 50 条，`--limit` 可取 1–100，将返回的 next_after 传给 `--after` 获取下一页。每个 slot 同时只保留一份未吊销凭据。轮换会在一个事务中吊销旧编号并签发新编号。若轮换后未收到输出，可查列表找到该 slot 最新未吊销的编号，再对该编号轮换；重试旧编号不会撤销后继凭据。签发或轮换返回的新 token 仅交给预定客户端，serve 接收标准输入中的 token，管理命令接受公开编号。令牌到期后通过宿主轮换，继续使用原成员、工作区和交接记录。

升级前可运行 `python local.py <目录> preview-credential-upgrade`，只读查看成员数和待迁移令牌数。预览不启动过渡期；升级后用同一命令可查原有令牌的统一截止时间（UTC Unix 秒）。

**从旧库升级**：先停止旧版 serve 和 register 进程。新版首次成功打开治理库时把旧 token 摘要迁入 primary，旧 token 从迁移时起再有效 15 分钟。list-credentials 中 source 为 legacy 的条目显示具体截止时间。重启不会延长期限；到期后可按原凭据编号轮换。如需提前结束过渡，可立即轮换或吊销。此升级改变治理库结构，旧版二进制不能继续使用升级后的库。

## 本地 runtime 配对和按需续期（开发分支）

可信宿主操作员先核对客户端的 Ed25519 公钥和目标企业或家庭的直接成员关系编号，然后执行以下命令。公钥参数使用 32 字节原始公钥的小写十六进制编码。命令输出的 pairing、group、membership 三个公开字段供客户端固定使用。

    python local.py <目录> pair-runtime --membership <本次成员关系编号> --public-key <公钥>
    python local.py <目录> serve-runtime
    python local.py <目录> revoke-runtime --pairing <配对编号>

由宿主运行 serve-runtime，将其 JSON Lines 输入输出交给已配对的客户端。客户端只需保管自己的私钥并接入这条通道；治理库和宿主管理命令由宿主账户控制。Python 集成可使用以下接口，其中 exchange 负责发送一行请求，成功时返回响应中的 result，失败时抛出异常。

    from runtime_pairing import RuntimeClient
    client = RuntimeClient(binding, private_key.sign, exchange)
    result = client.search("项目进度")

每个 RuntimeClient 串行使用。客户端在首次检索或会话距到期不足 10 秒时，按需完成新的签名挑战。挑战有效 60 秒且仅能成功兑换一次；同一配对的新会话替换旧会话。每次检索也须签名，覆盖配对、组织、本次任职、会话、递增序号及查询内容。可从客户端密钥库提供 sign 回调。此版本仅支持本次任职所在组 general 空间的检索，工作区、提案、审批及管理入口未向 runtime 开放。

宿主撤销配对后，当前会话的下一次检索和后续续期均失效。成员离开该组或任职到期也会停止访问，重新入职须按新任职编号重新配对。成员 bearer 到期或单份轮换与该配对独立；对成员执行 revoke-credential --all 会同时撤销其全部 runtime 配对。该协议提供持钥证明，设备完整性以及 DSH/Codex 产品端接线仍需另行实现。

## 组织类型和结构

创建群组时可分别指定组织类型和结构。例如，为政府机构创建项目组：

    {"token":"<成员凭据>","operation":"create_group","params":{"name":"档案数字化","organization_type":"government","structure_kind":"project"}}

组织类型支持 enterprise、family、government、other。结构支持 independent、department、team、project、joint。只有 joint 结构可接收协作邀请。成员用 memberships 查看两项分类。分类本身不授予权限。

旧客户端仍可单独传 kind。升级时 family 与 enterprise 映射为对应类型的独立组织，team 与 joint 映射为 other 并标记 needs_confirmation。有效的本组管理员可调用 confirm_organization_type(grp, organization_type) 确认一次，重复提交相同结果可安全重试。旧记录保留原 kind；新结构没有旧枚举可表示时，memberships 中的 kind 为 null。首次升级前先退出旧版宿主进程。

## 企业成员工作区（开发分支）

在单台可信宿主上，管理员可按需为企业的直接成员启用工作区。企业 Core 用独立的 project 空间保存该人在本企业的记录。按以下顺序通过本地 JSON Lines 入口使用：

1. 管理员调用 `assign_workspace(grp, membership)`。membership 是已接受的直接成员关系编号。返回的 workspace 是本次任职的访问标识。
2. 成员调用 `workspaces(grp)` 查看自己的工作区，向 `propose` 和 `search` 传入同一 grp 和 workspace。省略 workspace 仍访问群组共识空间。
3. 成员用 `set_workspace_reviewer(grp, workspace, reviewer)` 指定本企业一名具备审批角色的其他直接成员。reviewer 填对方的成员关系编号。指定者可从自己的 workspaces 列表进入，用 pending、review、decide 处理该区提案。成员可传 reviewer=null 取消指定。审批人能看送审内容，工作区全文检索仅向本人开放。
4. 成员离职、资格到期或企业归档后，下一次请求重新检查资格。重新入职时若确需读取本企业的原工作记录，管理员须用新的 membership 显式传 `restore_existing=true`。旧访问标识继续失效，成员须重新指定审批人。原任职期间待审的提案可由新指定的审批人驳回，采纳需要重新提交。

工作区目录支持 after、limit 分页。底层空间和凭据由宿主解析和保管。每次调用只访问选定空间。本地入口支持提案、审批、检索及下列显式交接。OA 代写和跨设备恢复另行接入。

### 离职前移交选定的工作记录

成员在职时可把本企业工作区中选定的正式记录交给指定接任者限时读取。下表中的操作均支持本地 JSON Lines 入口。grp 是企业编号，workspace 和 recipient 分别是原成员及接任者在本企业的直接成员关系编号。

| 执行人 | 操作 | 结果 |
|---|---|---|
| 受邀人或在职成员 | `workspace_handoff_policy(grp)` | 查看本版交接范围、参与方、时限要求和离职后的效果。受邀人可在接受成员邀请前查看。 |
| 原成员 | `offer_workspace_handoff(grp, workspace, recipient, records, ends, request_id, policy_version)` | records 是 1–100 项 memory_id 与 revision。两者来自本人工作区 search 的结果。ends 使用 UTC Unix 秒，policy_version 取自上一步。同一请求号重试返回同一交接编号，修改条目、接任者或期限需发起新清单。 |
| 本企业另一位管理员 | `confirm_workspace_handoff(grp, handoff)` | 核对清单范围后确认。可通过 workspace_handoffs 查看编号和版本；确认操作只返回交接编号。 |
| 指定接任者 | `accept_workspace_handoff(grp, handoff)` | 原成员仍在职、确认人仍持有管理权且全部选定版本仍有效时生效。 |
| 接任者 | `read_workspace_handoff(grp, handoff, memory_id)` | 读取清单中的单条现行版本，只返回编号、修订号和正文。 |
| 仍持本次任职资格的原成员、接任者或有效管理员 | `revoke_workspace_handoff(grp, handoff)` | 撤销整份清单。下次读取立即失效。 |

例如，清单可只包含 `[{"memory_id":"mem:…","revision":3}]`。第 3 版被修订、过期、归档、删除或工作区策略变化时，该条停止提供；须重新选择并确认才能交接新版。清单把已生效的权利绑定到接任者本次任职。原成员离职后仍可按清单读取，接任者离职、清单到期或群组归档则停止访问。无事先确认且接受的清单时，管理员无法通过本流程在员工离职后补办。

离职前，本人或本组管理员可调用 `workspace_departure_preview(grp, person, after="", limit=20)` 预览该成员被移除对现有工作交接清单的影响。结果逐项说明接任者能否继续读取、待接受清单能否生效，以及是否需要更换确认管理员。这个预览不执行移除，也不返回记忆编号或正文。最终权限以移除执行后的状态为准。

使用 `workspace_handoffs(grp, after="", limit=20)` 分页查看与本人或本组管理职责相关的清单。state 是最后一次显式操作后的状态，status 还反映到期及成员资格变化。单条记录能否读取以读取时的源版本和策略为准。清单保存在组织治理库，本接口不会把正文复制到接任者的个人记忆。

## 成员和联合组

创建者初始拥有本组管理及审批权。普通成员可读和提案。admin 可以邀请、移除成员和管理协作。reviewer 可以审批其他成员的提案。授予 reviewer 需要同时具备本组管理和审批权。移除成员会撤销该成员在本组的全部授权和待接受邀请，且需要保留至少一名永久管理员。

家庭管理员使用 offer_link(source,target) 发起协作，联合组管理员使用 accept_link(link) 接受。每个家庭管理员随后可在自己的家庭内选择成员，用 invite(grp,person,parent,link) 发出关联到该人原成员资格的委派。受邀者接受后获得联合组普通成员资格。memberships 返回本人当前有效的成员关系编号。期限 ends 使用 UTC Unix 秒。任一参与方管理员均可 withdraw_link(grp,link)。撤权后的下一次请求会复核整条授权链，保留其他独立授权。退出后重新加入产生新的成员关系编号。已发布的记忆归群组所有。

## 本地治理审计

群组分类、成员邀请与接受、撤权、职务变更、直接关系、协作、管理权交接和群组归档的显式操作与治理事件在同一个 SQLite 事务提交。每个群组有独立的事件序号和摘要链。事件只记录操作所需的主体、目标、时间及相关编号，职务原文、记忆正文及令牌不入账。旧库从升级后的操作开始留痕。

可信宿主可运行只读命令 `python local.py /path/to/group-store verify-audit --group <群组编号>`，也可通过 Python 的 `Graph.verify_governance_history(grp)` 核验本地现存事件的连续性并取得条数和末项摘要。该检查仅覆盖现存链内部的一致性，识别整库回滚或末尾截断还需要独立保存的检查点。当前审计记录显式治理动作；自动到期、由一次动作连带失效的访问路径及 OA 回执尚无逐项事件。

## 管理权交接与群组归档

长期直接管理员调用 `offer_handover(grp, recipient)`，其中 recipient 是接任者已生效、长期、直接的成员关系编号。接任者通过 `accept_handover(handover)` 接受后，双方的角色在同一事务内更新。发起者也可用 `cancel_handover(handover)` 取消，重新发起会替代前一份交接。创建者交接的是本组管理与审批权，普通管理员交接的是其管理角色。交接完成后，原管理关系降为普通成员；通过其他独立关系持有的权限分别计算。原职务发出的待接受邀请和待确认协作随交接失效，已经生效的成员关系继续有效。

有效管理员可调用 `archive_group(grp)` 封存整个群组。这会关闭组内读写，撤销与其他组的协作，并保留共享 Core 的数据文件。已经打开的会话在下一次请求时重新计算权限，仍可使用其他独立授权。归档目前是终态，适合确定结束的群组。只想结束两组之间的一次协作时可用 `withdraw_link`。到期群组会自动停止访问；如需由管理员手动封存，请在到期前操作。

首次升级时，可信宿主应先关闭旧版服务进程，再用新版打开原数据目录。新版会自动创建交接和归档记录表。

当前拆分粒度是断开协作关系、重新建组并显式提案。跨空间自动迁移、解散后的数据移交、跨设备认证以及 DSH/Codex 的多人接入留待后续实现。

## 组织职务与人与人的直接关系

同组成员用 `member_directory(grp, title=None, after="", limit=20)` 浏览有效成员，可按完整职务名筛选。结果包含个人编号与本组职务，每人一行。将返回的 next_after 传给下一页，直到它为空。每页重新检查访问权。取得编号后，可用 member_profile 查看该成员的组内资料。

一位成员可以在家庭 A 担任联络人、在企业 C 担任财务经理。本组管理员用 `set_titles(grp, person, titles)` 设置一人多项职务，传空列表可清空。本人用 `memberships()` 查看自己在各组的职务及权限角色。组内成员用 `member_profile(grp, person)` 查看该人在本组的职务和已确认的直接关系，省略 person 可查看自己。实际权限沿用成员授权规则。

亲子、配偶、直属汇报关系支持从任一端发起。以 A 是 B 的父亲为例，A 用自己的身份提交：

    {"token":"<A 的凭据>","operation":"offer_relation","params":{"grp":"<家庭编号>","other":"<B 的个人编号>","kind":"parent_of","my_label":"父亲","other_label":"儿子"}}

双方在各自的 member_profile 中查看待确认内容，B 用 `confirm_relation(grp, relation)` 确认后，本组成员可以查询。一条记录从 A 端显示 parent_of，从 B 端显示 child_of。配偶关系在两端都显示 spouse_of；直属主管与下属对应 manager_of 和 reports_to。两端称谓可留空。任一当事人可用 `withdraw_relation(grp, relation)` 拒绝、取消或解除关系，变更称谓需重新确认。

职务和关系随本人在该组的有效成员资格生效。某项委派失效后，如仍有独立成员资格，组内资料继续有效。失去全部成员资格后重新加入，从空资料开始。

### 未来目标：多跳关系推导

后续考虑在有权查看的已确认直接关系上推导祖辈、孙辈等间接关系，并展示依据路径。在实现前须明确跨组共享条件、称谓信息不足时的表达，以及直接关系更正或撤销后的重新计算规则。当前 member_profile 仅返回与查询对象直接相连的记录。

## Weave 只读 MCP 入口（本地开发版）

适用于 macOS/Linux 上支持 stdio MCP 的客户端。使用与本仓库 aiap-core MCP 项目相同版本的 Python MCP SDK。宿主使用已初始化的 Weave 治理目录；客户端配置仅需解释器、适配器、公钥配对描述、签名私钥及 Unix 套接字路径。套接字放在由宿主控制的私有目录；同一操作系统账号下的进程仍共享该账号的文件访问能力。

1. 客户端运行 `python weave_mcp.py keygen --key <新私钥路径>`，将输出的公钥交给宿主。命令以 0600 新建私钥文件。
2. 宿主执行上文的 pair-runtime，将输出的公开 JSON 保存到客户端的 binding.json。
3. 宿主运行 `python runtime_socket.py <治理目录> <套接字绝对路径>`，并保持运行。
4. 在客户端添加名为 aiap-weave 的 stdio MCP 服务。command 填 Python 解释器绝对路径，args 依次为 weave_mcp.py 的绝对路径、serve、--binding、binding.json 绝对路径、--key、私钥绝对路径、--socket、套接字绝对路径。
5. 调用 `weave_shared_search(query="项目进度")`。访问范围由配对决定。撤销配对后，现有 MCP 连接的下一次检索也会被拒绝。

### Codex 和 DSH 接入记录

Codex 的配置示例如下。将示例中的绝对路径替换为本机配对时使用的路径。

```toml
[mcp_servers.aiap-weave]
command = "/absolute/path/to/venv/bin/python"
args = ["/absolute/path/to/weave_mcp.py", "serve", "--binding", "/absolute/path/to/binding.json", "--key", "/absolute/path/to/signing.key", "--socket", "/absolute/path/to/runtime.sock"]
```

DSH 的 stdio MCP 服务使用同一组 command 和 args。2026-12-07 使用临时合成组织验证了 Codex app-server 的工具调用，以及 DSH Desktop 随附 MCP 客户端的工具发现和检索。Codex 在原会话中再次调用时，宿主即时拒绝了已撤销的配对。随后在相同路径使用同一份配对重启宿主和客户端组件，两端均恢复检索。撤销配对再重启后，两端均拒绝检索。宿主收到 SIGTERM 后清理自己的套接字。宿主运行期间遭 SIGKILL 后，再次启动可沿用配对；撤销状态也会保留。桌面界面与开机自启尚未验证。

套接字父目录须归当前用户所有，权限为 0700。宿主在旁边保留 .weave-lock 文件以协调重启。再次启动时，只有与宿主记录匹配且已拒绝连接的套接字才会被回收。若在首次登记套接字前中断、遇到旧版遗留路径或元数据不匹配，宿主会停止；可在确认旧进程已退出后，选择新的私有套接字路径并同步更新客户端配置。
