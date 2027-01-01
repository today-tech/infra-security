# INFRA Security

![Logo](./logo.svg) A Java library for applications security.


![Java17](https://img.shields.io/badge/JDK-17+-success.svg)
[![Apache License 2.0](https://img.shields.io/github/license/TAKETODAY/today-infrastructure?color=blue)](./LICENSE)


## 运行示例

在仓库根目录使用 JDK 25 启动登录示例：

```shell
./gradlew :sample-hello-security:run
```

打开 <http://127.0.0.1:8080/>，使用演示账号 `user` 和密码 `password` 登录。
[示例指南](./samples/README.adoc) 还介绍了如何使用 HTTP Basic 和对比两种并发会话策略。

## 🙏 鸣谢

本项目的诞生离不开以下项目：

* [Spring Security](https://github.com/spring-projects/spring-security): Spring Security
* [Jetbrains](https://www.jetbrains.com/?from=https://github.com/TAKETODAY/today-infrastructure): 感谢 Jetbrains 提供免费开源授权

## 📄 开源协议

使用 [Apache License 2.0](https://github.com/TAKETODAY/today-infrastructure/blob/master/LICENSE) 开源协议

