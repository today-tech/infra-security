# INFRA Security 开发指南

## 构建与验证

- 从仓库根目录用 `./gradlew`。本地可用 JDK 25 启动 Gradle；库默认用 JDK 25 编译，生产代码仍以 `--release 17` 为目标，部分模块的测试以 25 为目标。CI 用 JDK 21/25 启动 Gradle，并安装 JDK 17/25；自动探测失败时可用 `-Porg.gradle.java.installations.fromEnv=JAVA_HOME,JDK17` 指定已设好的 JDK 目录变量（此例中 `JAVA_HOME` 指向 JDK 25）。
- 如果连任务配置都报缺少 `cn.infra-tech` SNAPSHOT，先核对 `gradle.properties` 和 `buildSrc/gradle.properties` 各自的 `infraVersion`：`buildSrc` 也依赖 TODAY Infrastructure。Sonatype Snapshots 缺件时，把匹配版本发布到 Maven Local。
- 单测示例：`./gradlew :infra-security-core:test --tests '*ProviderManagerTests'`；`--tests` 只筛选执行的用例，仍会编译模块的测试源码。`settings.gradle` 把子项目扁平注册，`oauth2/oauth2-resource-server/` 的任务前缀是 `:infra-security-oauth2-resource-server:`。
- `src/integration-test/`（带连字符）由 `integrationTest` 执行，例如 `./gradlew :infra-security-itest-web:integrationTest --tests '*BasicAuthenticationTests'`；该套件通过 INFRA `MockMvc` 测试，无需启动外部 Web 服务。全量验证用 `./gradlew --no-parallel check`，包含各模块已注册的集成测试；macOS 的 CI 还会安装 `pcre2`。
- 单独验证 Java 规范用 `./gradlew checkstyleMain checkstyleTest checkstyleIntegrationTest checkstyleTestFixtures checkstyleOpensaml5Main checkstyleOpensaml5Test`。

## 代码入口与测试夹具

- 移植 Spring Security 代码时使用 TODAY INFRA 的 `infra.*` API。Web 安全配置从 `infra-security-config` 的 `@EnableWebSecurity`、`HttpSecurityConfiguration` 与 `HttpSecurity` 入手；`WebSecurityConfiguration` 组装 `infraSecurityFilterChain`，由 `infra-security-web` 的 `FilterChainProxy` 对 `ServerHttpExchange` 执行首个匹配的链。
- Web 过滤器单测用 `MockServerHttpExchange`；验证 DSL 装配时参照 `infra-security-config` 的 `InfraTestContext` / `InfraTestContextExtension`，手动搭建 `MockMvc` 时可用 `SecurityMockMvcConfigurers.infraSecurity()`。跨模块复用测试夹具用 `tests` 配置（由 `testJar` 提供），例如 `testImplementation project(path: ':infra-security-web', configuration: 'tests')`。
- 调整依赖版本约束时看 `infra-security-dependencies/build.gradle` 和根 `gradle.properties`；`infra-security-bom` 自动收集库模块，`infra-security-config` 的可选集成应沿用 `optional` 依赖，以免扩大公开依赖面。

## 前端资源与文档

- `infra-security-web` 的资源处理会自动调用 `infra-security-javascript` 下载 Node、运行 npm 并打包 WebAuthn 脚本。修改 `infra-security-javascript/lib/` 后用 `./gradlew :infra-security-javascript:check` 验证。
- 构建 Antora 站点用 `./gradlew :infra-security-docs:antora`，入口产物为 `infra-security-docs/build/site/index.html`；文档的 Java 示例来自 `infra-security-docs/src/test/java/`。


## 代码风格

- 缩进 2 空格，LF，UTF-8（`.editorconfig`）
- 禁止通配符导入（如 `import java.util.*`）
- 测试用 AssertJ + Mockito（优先 BDDMockito），**禁用** JUnit 断言 / Hamcrest / TestNG / JetBrains 注解（根 `build.gradle` 已统一注入依赖）
- 字符串大小写转换必须指定 `Locale`
- `Assert.notNull` 的参数非空提示统一写成 `<参数名> is required`，例如 `Assert.notNull(filter, "filter is required");`。移植时也将 `cannot be null`、`must not be null` 等同义表述改为 `is required`。集合含空元素等场景保留具体原因。
- NullAway 空值校验生效：`@SuppressWarnings("NullAway")` 是合法且常见的写法，留意 JSpecify 空值注解
- 版权头规则：新建且由 TODAY 独立编写的源码使用 `Copyright 2026 - 2027 the TODAY authors.`，不添加 `Modifications` 注释；修改或移植 Spring、ASM 等上游/第三方源码时，必须完整保留原始版权头，并在许可证注释结束后追加 `// Modifications Copyright 2026 - 2027 the TODAY authors.`；不要用 TODAY 版权头覆盖上游作者声明
- 公共 API 必须写 JavaDoc，每个包必须有 `package-info.java`
- `check` 运行 `src/checkstyle/checkstyle.xml` 中的规则，豁免见同目录 `checkstyle-suppressions.xml`。生产包的 `package-info.java` 加 JSpecify `@NullMarked`；`@Nullable` 紧贴类型，位于修饰符之后；AssertJ 异常断言用 `assertThatExceptionOfType`。


## 文件移动与重命名

- 移动或重命名 Git 已跟踪的文件时（包括 Java 包迁移），必须先执行 `git mv -- <旧路径> <新路径>`，再修改新路径下的文件内容和引用。不要用删除旧文件再创建新文件来代替移动。

## 提交时机

- **不要自动提交**。改完代码或文档后，先说明改动内容和验证结果，然后停下等待用户指示。
- 只有用户明确说出“提交”/“commit”/“amend”时才执行 `git commit`；不要因为“任务看起来完成了”就自行提交。
- 未经明确要求，不要执行 `git push`、创建 PR、打标签，也不要改写已有提交（`--amend`、`rebase`、`reset`）。
- 用户只要求改文件、写文档或做实验时，即使改动已经完整，也保持未提交状态。

## 提交信息（参考 https://gitmoji.dev）

- 使用 Gitmoji **短代码**开头，格式为 `:bug: 修复……`；依据提交的主要意图选择类型，而非根据是否含测试文件、是否来自上游来选。常见类型速查：
    - 行为：`:bug:` 缺陷修复；`:ambulance:` 紧急热修；`:sparkles:` 新功能；`:zap:` 性能；`:recycle:` 重构；`:boom:` 不兼容变更；`:t-rex:` 向后兼容；`:adhesive_bandage:` 小范围非关键修复。
    - 质量：`:white_check_mark:` 仅新增/修改通过的测试；`:test_tube:` 增加预期失败的测试；`:rotating_light:` 修复编译或 lint 警告；`:lock:` 安全/隐私修复；`:goal_net:` 错误捕获；`:safety_vest:` 校验；
      `:thread:` 并发。
    - 内容：`:memo:` 文档；`:art:` 代码结构/格式；`:pencil2:` 拼写；`:speech_balloon:` 文案/字面量；`:bulb:` 源码注释；`:globe_with_meridians:` 国际化；`:label:` 类型；`:loud_sound:` 添加日志；`:mute:` 删除日志。
    - 工程：`:wrench:` 配置；`:hammer:` 开发脚本；`:construction_worker:` CI 配置；`:green_heart:` 修复 CI；`:heavy_plus_sign:` 添加依赖；`:heavy_minus_sign:` 删除依赖；`:arrow_up:` 升级依赖；`:arrow_down:`
      降级依赖；`:pushpin:` 固定依赖版本；`:bricks:` 基础设施；`:technologist:` 开发体验。
    - 维护：`:fire:` 删除代码/文件；`:coffin:` 删除死代码；`:wastebasket:` 标记弃用；`:truck:` 移动/重命名；`:package:` 构建产物/包；`:page_facing_up:` 许可证；`:see_no_evil:` `.gitignore`；`:rewind:` 回滚；
      `:twisted_rightwards_arrows:` 合并。
    - 特定领域按实际变更选择：`:alien:` 外部 API 变更适配；`:building_construction:` 架构；`:necktie:` 业务逻辑；`:card_file_box:` 数据库；`:passport_control:` 授权；`:wheelchair:` 无障碍；
      `:children_crossing:` 易用性；`:iphone:` 响应式设计；`:airplane:` 离线；`:triangular_flag_on_post:` 特性开关；`:stethoscope:` 健康检查；`:chart_with_upwards_trend:` 分析/跟踪；`:mag:` SEO；`:seedling:`
      种子数据。
    - 其他场景：`:rocket:` 部署；`:bookmark:` 版本标签；`:tada:` 项目初始化；`:construction:` 进行中；`:lipstick:` UI 样式；`:bento:` 素材；`:camera_flash:` 快照；`:clown_face:` mock；`:egg:` 彩蛋；`:alembic:`
      实验；`:monocle_face:` 数据探索；`:busts_in_silhouette:` 贡献者；`:money_with_wings:` 赞助设施；`:dizzy:` 动画；`:beers:` / `:poop:` 属于非正式语义，不用于正常移植提交。
- 中文主题用一个动宾短句说清 **实际行为变化**，避免“同步上游”“迁移测试”之类过程描述。正文只在需要说明触发条件、修复机制、兼容取舍或上游溯源时补充，避免重复主题；不要写“逐项迁移上游
  BeanWrapperAutoGrowingTests 的……；infra-beans 对应测试全类通过”一类测试报告。
- 若上游原测试或文档与代码一同提交，以生产行为为主题；仅测试或仅文档的独立提交才分别用 `:white_check_mark:` 或 `:memo:`。测试映射、运行命令及结果集中写入批末归档，不塞进每个提交正文。代码、原测试及适用中文文档优先放在同一个目标提交，不人为拆分凑数。
- 提交信息可以按照上游的来，但是要保证中文

## Agent skills

### Issue tracker

在 `today-tech/infra-security` 的 GitHub Issues 中读写工单和规格，操作见 `src/docs/agents/issue-tracker.md`。

### Triage labels

分流工单时使用五个默认标签，角色映射见 `src/docs/agents/triage-labels.md`。

### Domain docs

所有模块共享一个领域上下文（single-context）。探索代码前，按 `src/docs/agents/domain.md` 查阅术语表和架构决策记录。
