# docklet-ext-redis

[Docklet](https://github.com/docklet-db/docklet-app) 的官方 Redis / Valkey 数据库驱动，采用纯 Rust 异步 RESP2 / RESP3 实现，零外部运行时依赖。

## 特性

- **零外部依赖**：纯 Rust 实现 RESP2 / RESP3 线协议与 `rustls`（`ring`）TLS 1.3 / 1.2，支持自签名 / 内网 CA 证书，跨 macOS / Windows / Linux 行为一致。
- **完整认证支持**：支持无密码直连、传统 `AUTH <password>` 与 Redis 6+ ACL `AUTH <username> <password>`，并兼容 SSH 跳板机隧道。
- **高效率流水线键浏览**：内置 `@KEYSPACE`、`@SCAN`、`@INSPECT` 流水线只读辅助命令，单次往返即可批量获取键类型、剩余 TTL 与数据结构内容（String / Hash / List / Set / ZSet / Stream / 二进制值）。
- **只读与写入安全保护**：默认白名单放行只读命令，对所有写入/管理命令强制二次确认（`allow_mutation`），并支持 `@DB <n>` 跨标签页库隔离防串写。

## 开发与测试

```sh
cargo test
cargo build --release --bin docklet-driver-redis
```

## License

[MIT](./LICENSE)
