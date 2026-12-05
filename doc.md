# fxxk-client

一个最小的本机 SOCKS5（TCP + UDP）代理：TCP 连接建立后，只对首个 TLS `ClientHello` 做 TLS record 分片，再把其余数据双向转发；UDP 通过标准 SOCKS5 `UDP ASSOCIATE` 进行透明双向中继。

## 特性

- 仅监听 loopback 地址，默认 `127.0.0.1:1080`；拒绝绑定公网地址。
- 支持 SOCKS5 `CONNECT`（TCP）与 `UDP ASSOCIATE`（UDP），仅支持无认证方式。
- 默认把 TCP TLS ClientHello 握手负载切成每片 100 字节的多个 TLS record。
- 只改变首个 ClientHello；后续 record 和双向数据保持原样；非 TLS TCP 连接直接透传。
- UDP 中继 socket 仅绑定到与 TCP 控制连接一致的 loopback 地址，支持 IPv4、IPv6 及域名目标（`ATYP = 0x01 / 0x04 / 0x03`），并在 TCP 控制连接关闭时自动回收资源。
- SOCKS5 TCP 与 UDP 域名请求默认共用内置加密 DNS（带缓存与连接复用）：优先 DoT，失败后回退 DoH；也支持 `--dns system` 切换系统解析。
- DoT/DoH 服务器全部使用写死的公网 IP，避免启动解析器时再依赖系统 DNS。
- 无配置文件、无远程管理；提供可选的 Linux `systemd` / `OpenRC` 服务管理子命令。

这是一个实验性传输层工具。TLS record 分片仅作用于 TCP，不保证任何服务商一定选择某条路径；UDP 报文（包括 QUIC）按原样透明中继不做负载修改，请先用少量真实目标验证证书校验和业务请求是否正常。

## 构建

```sh
cargo test
cargo build --release
```

二进制位于 `target/release/fxxk-client`。

## 使用

```sh
./target/release/fxxk-client
```

可选参数：

```text
-l, --listen ADDR          loopback 监听地址，默认 127.0.0.1:1080
-s, --fragment-size BYTES ClientHello 每个 TLS record 的最大负载，默认 100，范围 1..=16384
    --dns MODE            encrypted（DoT/DoH，带缓存）或 system，默认 encrypted
```

### systemd 服务（Linux）

```sh
sudo ./fxxk-client service install            # 安装并立即启动（开机自启）
sudo ./fxxk-client service install -s 100     # 可附带任意代理参数写入 ExecStart
./fxxk-client service status                  # 查看状态
sudo ./fxxk-client service uninstall          # 停止并卸载
```

unit 写入 `/etc/systemd/system/fxxk-client.service`，异常退出自动重启；日志在 `journalctl -u fxxk-client`。

示例：

```sh
./target/release/fxxk-client --listen 127.0.0.1:1080 --fragment-size 100
curl --proxy socks5h://127.0.0.1:1080 https://example.com/
```

默认加密 DNS 模式下，SOCKS5 域名请求不会调用系统 DNS：先通过固定 IP 连接 DoT（TCP/853），并校验 `cloudflare-dns.com` 或 `dns.google` 的证书；全部 DoT 服务器失败后，再通过固定 IP 的 DoH（HTTPS/443）回退。若加密 DNS 全部失败，该连接会被拒绝。如需改用操作系统解析器，可传 `--dns system`。直接发送 IP 地址时不需要 DNS。
