# AIAP 多人节点扩展 · 本地第一版

本目录代码和测试属于官方多人扩展，适用随附的 PolyForm-Noncommercial-1.0.0 或与作者另行签订的商业许可。依赖的 AIAP Core 使用其自身许可证。

在可信本地服务账户下运行。每个家庭、企业、小组有独立的 Core 目录，以其中的 general 空间作为组内共识空间。个人 Core 由个人单独运行。服务数据目录和本地操作系统账户只交给可信宿主；向实际成员提供工具接入时需要另行绑定已认证身份。本版入口是本地 Python 或 JSON Lines，不提供网络服务。

## 节点与记忆的关系

每个 Core 内部是一张分层的记忆关系网。节点是记忆，M0、M1、M2 表示层级，包含、应用、派生等关系把相关记忆连起来。一条记忆可以关联多条其他记忆。

多人扩展维护个人与群组之间的授权关系网。成员身份、管理角色和委派记录在具体关系上。同一个人可以加入两个家庭，同时管理一家企业。群组可以建立或解除协作，每次访问按对应群组和当前有效授权判断。

例如，成员把陪诊安排提交到联合照护组，另一名有审批权的成员批准后，安排进入照护组的共享 Core。提案人随后退出，安排仍归照护组，其余获授权成员可以继续检索。这里的网状结构描述节点之间的逻辑关系。第一版的运行范围为单台可信主机。

## 运行

使用安装了 aiap-core-service 1.1.0rc5 的 Python，从本目录执行：

    python -m unittest -v test_graph
    python local.py /path/to/private/new-group-store register
    python local.py /path/to/private/new-group-store serve

register 由本机操作员执行一次，返回新成员编号及其私密凭据。serve 每行接收一个 JSON 对象并返回一行 JSON。将凭据通过标准输入传入。成员接口只接受操作白名单。不向成员提供数据库文件或本机账户访问权。

    {"token":"<成员凭据>","operation":"create_group","params":{"name":"家庭 A","kind":"family"}}
    {"token":"<管理员凭据>","operation":"invite","params":{"grp":"<家庭编号>","person":"<受邀成员编号>"}}
    {"token":"<受邀者凭据>","operation":"accept","params":{"edge":"<邀请编号>"}}
    {"token":"<成员凭据>","operation":"propose","params":{"grp":"<家庭编号>","text":"家庭例会安排在周日"}}
    {"token":"<审批人凭据>","operation":"pending","params":{"grp":"<家庭编号>"}}
    {"token":"<审批人凭据>","operation":"review","params":{"grp":"<家庭编号>","delta":"<提案编号>"}}
    {"token":"<审批人凭据>","operation":"decide","params":{"grp":"<家庭编号>","delta":"<提案编号>","approve":true}}
    {"token":"<成员凭据>","operation":"search","params":{"grp":"<家庭编号>","query":"例会"}}

## 成员和联合组

创建者初始拥有本组管理及审批权。普通成员可读和提案。admin 可以邀请、移除成员和管理协作。reviewer 可以审批其他成员的提案。授予 reviewer 需要同时具备本组管理和审批权。移除成员会撤销该成员在本组的全部授权和待接受邀请，且需要保留至少一名永久管理员。

家庭管理员使用 offer_link(source,target) 发起协作，联合组管理员使用 accept_link(link) 接受。每个家庭管理员随后可在自己的家庭内选择成员，用 invite(grp,person,parent,link) 发出关联到该人原成员资格的委派。受邀者接受后获得联合组普通成员资格。memberships 返回本人当前有效的成员关系编号。期限 ends 使用 UTC Unix 秒。任一参与方管理员均可 withdraw_link(grp,link)。撤权后的下一次请求会复核整条授权链，保留其他独立授权。退出后重新加入产生新的成员关系编号。已发布的记忆归群组所有。

当前拆分粒度是断开协作关系、重新建组并显式提案。跨空间自动迁移、解散归档策略、跨设备认证以及 DSH/Codex 的多人接入留待后续实现。
