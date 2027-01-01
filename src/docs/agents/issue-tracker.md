# Issue tracker: GitHub

工单和规格存放在 `today-tech/infra-security` 的 GitHub Issues。在仓库内使用 `gh`；从其他目录操作时加 `-R today-tech/infra-security`。

## 工单操作

- 发布工单或规格：`gh issue create --title "标题" --body-file -`，用 heredoc 传入多行正文。
- 读取工单：`gh issue view <编号> --json number,title,body,author,createdAt,updatedAt,state,labels,comments`。
- 列出工单：`gh issue list --state open --json number,title,labels,assignees,createdAt`，按需指定 `--label`、`--state` 和 `--limit`。
- 评论：`gh issue comment <编号> --body "内容"`。
- 更换分流标签：`gh issue edit <编号> --remove-label "旧标签" --add-label "新标签"`。首次分流时只加新标签，保留其他分类标签。
- 关闭：`gh issue close <编号> --comment "原因"`。

**PRs as a request surface: no.**

遇到单独的 `#编号`，先用 `gh pr view <编号>` 判断是否为 PR；若为工单，按上面的方式读取。

## 子工单与依赖

- 创建子工单时加 `--parent <父工单编号>`；关联已有工单用 `gh issue edit <父工单编号> --add-sub-issue <子工单编号>`。
- 记录阻塞关系：`gh issue edit <被阻塞工单编号> --add-blocked-by <前置工单编号>`。所有前置工单关闭后才解除阻塞。
- 若仓库不支持子工单，在父工单任务列表中加入子工单，并在子工单正文顶部写 `Part of #<父工单编号>`。若不支持依赖关系，在正文顶部用 `Blocked by: #12, #34` 列出前置工单。

## Wayfinding operations

- `/wayfinder` 用一个带 `wayfinder:map` 标签的工单记录计划。每个决策建一个子工单，只用 `wayfinder:research`、`wayfinder:prototype`、`wayfinder:grilling` 或 `wayfinder:task` 标注类型。
- 用 `gh issue view <计划编号> --json subIssues` 读取子工单，按计划顺序用 `gh issue view <编号> --json state,assignees,blockedBy` 检查。选取第一个尚未关闭、无人认领且所有前置工单已关闭的子工单。使用正文记录关系时，按任务列表和 `Blocked by` 逐项核对。
- 首次写操作用 `gh issue edit <编号> --add-assignee @me` 认领。解决后在子工单评论中记录结论，关闭子工单，再把结论摘要和链接追加到计划的决策记录中。
