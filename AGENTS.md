# 本 fork 的工作规则

这个 fork 只当服务端用，配置由 xboard-node（`../xboard-node/internal/kernel/singbox/config.go`）生成。工作分支是 `testing-new`，`origin/testing` 保持原样。
规则的目标是一次审准、一次修全，避免"审阅 → 修复 → 又审出问题"的循环。

## 审阅
- 范围限定在**服务端路径**：xboard-node 实际生成的入站（以 `config.go` 为准）、`direct`/`block` 出站、路由与规则热更新、入站热更新（`UpdateUsers`、`InboundManager`）、`third_party/` 里的协议库副本。配置启用的入站 ECH 也算。
- 客户端功能（TUN、FakeIP、cachefile、客户端 ECH、Clash API、libbox、平台打包等）的发现只记录；用户明确要求时才修。
- 开始前写明比较基线。"未推送的代码"指相对跟踪分支的全部本地提交，加上工作区里已暂存、未暂存的改动和相关的未跟踪文件。增量审阅按指定范围进行（如 `<上次审阅的提交>..HEAD`）。
- 探针用 `go test -overlay` 或临时 worktree 跑，审阅结束后两个仓库的工作区和审阅前一致。
- 外部审阅报告逐条复现后再定级。报告里"通过""未发现"的结论只覆盖它实际跑过的测试。
- 报告给每个发现一个处置：已修；不修，并写明原因（客户端路径、上游未发布、未复现、低于门槛）；待用户决定。

## 修复
- **门槛**：默认修已复现且影响服务端路径的 P0/P1。已复现的服务端 P2 和推断出的问题，列出来交给用户决定。
- **顺序**：先写修复前会失败的测试，再修，测试转为通过。一个问题一个提交；提交之前，各问题的改动分开保存。
- **同类路径**：动手前列出被改状态的全部写入方、读取方和持有方，一次修全。容易漏掉的有三类：`third_party/` 里的副本、启动后不再刷新的持有者（如 DNS 规则持有的规则集）、异步回调。
- **行为**：未涉及的默认值和已有行为保持不变；确实要改时写进提交说明。
- **测试跟随上游**：上游行为变化导致 fork 测试失败时，先判断 fork 代码是否需要跟上；改测试后，原断言的场景仍要有测试覆盖。
- **复审**：只看修复对应的差异、直接受影响的调用路径和上轮未结项，并重跑相关回归测试。
- **停止**：同一问题（同一份状态或同一组文件）第二次返修时暂停打补丁，先诊断根因，向用户报告根因和前次验证漏掉的条件。

## 上游与 fork 补丁
- 涉及 fork 补丁时，先对照上游基线、fork 的实际差异和对应的 `PATCHES.md`。纯上游也有同一问题时，先用 `git fetch upstream --tags` 同步标签，再用 `git tag --contains <commit>` 查包含该提交的标签，并与 `git ls-remote --tags --refs upstream` 核对发布标签的名称和对象 ID。确认上游尚无发布标签包含该提交时，报给上游或等上游修复。
- 用户同意保留某个上游问题的补丁时，提交说明写明原因、依赖、删除条件，并包含 `This is an exception to the fork rule`；同时起草上游 issue，交给用户发。
- fork 的改动保持最少：新代码放在不会让 gofmt 重排上游代码的位置；`third_party/` 的改动同步更新对应的 `PATCHES.md`。
- **合并上游**：`upstream/testing` 会被强推，所以先建 `backup/` 分支，从旧合并提交的第一个父提交重新合并，再按顺序重放旧合并之后的 fork 提交。合并提交只解决冲突，fork 的新行为放独立提交。合并后用 `git log --grep 'exception to the fork rule'` 检查例外补丁的删除条件，并重新核对下面的不变量。

## 不变量
- 资源在 `Start` 里获取，构造函数只做校验。原因：xboard-node 会构建不启动的实例来校验配置，而上游的 scoped lifecycle 不会关闭未启动的实例。
- 入站热重载（`InboundManager` 的 `Remove`、运行期 `Create`、`Close`，经 `Scope.CloseChild`）是 fork 恢复的功能，上游没有。
- 运行期替换（`UpdateRules`、`UpdateUsers`）时：
  - 新数据一次性原子发布，读方取同一份快照；
  - 由它推导的状态要覆盖所有持有方；
  - 失败回滚恢复的是运行期的当前状态，已撤销的用户保持撤销。
- xboard-node 调用哪些 fork 接口，以 `../xboard-node/internal/kernel/singbox/` 里的调用点为准。

## 验证
- 测试和构建命令以 `.github/workflows/test.yml` 为准：标签取 `release/DEFAULT_BUILD_TAGS_OTHERS`，ldflags 取 `release/LDFLAGS`。本地构建用 `make build`，或显式带上标签。
- 测试失败时，先在修改前的提交或纯上游上跑同一测试，再归因。环境类失败（Docker 未启动、Netlink 权限、出站 TLS 被拦截等）记为"未验证"。
- 改动 xboard-node 调用的接口或合并上游后，用临时 modfile 把 xboard-node 的 replace 指向本地 fork，跑 `make test` 和 `make test-tagged`。正式升级时，fork 主模块和 `third_party/` 子模块的 replace 指向同一个提交。
- **上线**：按 release 标签构建，跑相关的 `test/` 测试，等同一提交的 CI 通过，再在一台节点上灰度。按 xboard-node 当前的 `.github/workflows/ci.yml`，推送到 `main`、`master`、`dev` 分支或推送匹配 `v*` 的标签，都会在镜像构建成功后发布 `latest`。快进 `dev` 前，列出会一起带上的提交。
