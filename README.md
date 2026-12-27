# RustDeskRev Server

配套 RustDeskRev 1.0.0 的信令和中继服务，版本为 1.1.16-beta7 MP5.1。hbbs 负责设备注册与连接协调，hbbr 在直连不可用时转发会话。账号 API 可部署在其他主机。

## 安装与升级

新建实例时先阅读[独立部署](deploy/mp/README.zh-CN.md)，将中继地址填入环境配置，确认监听端口和防火墙规则。仅在中继的 UDP 端口可用时启用 QUIC。客户端需使用本实例的公钥。

已有服务请使用[迁移说明](deploy/production/README.zh-CN.md)。停服后备份数据库、密钥和调度配置，保留原持久化目录。仓库不提供运行数据库和实际环境文件。

## 从源码构建

使用 `git clone --recurse-submodules --branch rev https://github.com/WILSONowo/rustdesk-server.git`。保留 gitlink 指定的公共库提交，使用 Rust 1.95.0 编译。

```sh
cargo build --release --locked --bins
cargo test --release --locked -- --test-threads=1
```

Linux x64 发行包包含 GNU 和 musl 静态程序。部署前核对两个目录各自的 SHA256SUMS。查看[许可原文](LICENSE)和[上游说明](README.upstream.md)。
