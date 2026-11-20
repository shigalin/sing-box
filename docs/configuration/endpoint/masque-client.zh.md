# MASQUE 客户端

!!! question "自 sing-box 1.15.0 起"

`masque-client` endpoint 是一个基于 HTTP 的 IP 代理（[RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484)，CONNECT-IP）客户端。

## 结构

```json
{
  "type": "masque-client",
  "tag": "masque-client",

  "server": "127.0.0.1",
  "server_port": 443,
  "username": "",
  "password": "",
  "path": "",
  "headers": {},
  "version": 0,
  "disable_version_fallback": false,
  "tls": {},
  "advertise_routes": [],
  "system": false,
  "name": "",
  "mtu": 1280,
  "on_demand": false,

  ... // HTTP2 字段 / QUIC 字段
  ... // UDP NAT 字段
  ... // 拨号字段
}
```

!!! note ""

    `headers` 中每个标头的值可以是字符串或字符串数组。`advertise_routes` 即使只有一个前缀，也必须使用数组。

## 字段

### server

==必填==

服务器地址。

### server_port

==必填==

服务器端口。

### username

Basic 认证用户名。

### password

Basic 认证密码。

### path

IP 代理资源的 URI 模板路径，可以包含 `target` 和 `ipproto` 变量。

默认使用 `/.well-known/masque/ip/{target}/{ipproto}/`。

### headers

HTTP 请求的额外标头。

### version

HTTP 版本。

可设置为 `1`、`2` 或 `3` 以选择 HTTP 版本。省略或设为 `0` 时，默认使用 `3`。

在不包含 QUIC 支持的构建中，如果 `disable_version_fallback` 为 `false`（默认值），省略 `version` 或将其设为 `0` 时会改选 `2`。显式将 `version` 设为 `3`，或使用默认版本并禁用回退，均需要 QUIC 支持。

使用 Go 1.27 或更新版本构建时，客户端需要 `-tags http2legacy` 或 `-tags badlinkname -ldflags=-checklinkname=0` 才能使用 HTTP/2 扩展 CONNECT。缺少该支持时，HTTP/2 配置必须允许版本回退。若显式配置了 TLS ALPN，列表须包含 `http/1.1` 才能回退。

### disable_version_fallback

禁用自动回退到更低的 HTTP 版本。

### tls

TLS 配置，参阅 [TLS](/zh/configuration/shared/tls/#出站)。

HTTP/3 需要 TLS。

### advertise_routes

向服务器声明的 IP 前缀列表。

服务器会把发往这些前缀的流量路由到此 endpoint，并在此作为入站流量处理。

### system

使用系统接口。

需要特权且不能与已有系统接口冲突。

如果禁用，sing-box 将使用内部网络栈。

### name

系统接口的自定义接口名称。

默认使用自动生成的 `masque` 接口名称。

### mtu

隧道 MTU。

默认使用 `1280`。

### on_demand

允许该 endpoint 在需要时断开连接。

## HTTP2 字段

显式将 `version` 设为 `2` 时，使用这些字段。使用 [QUIC 字段](#quic-字段)时，其中与 HTTP/2 共用的设置也适用于客户端回退到 HTTP/2 的情况。

参阅 [HTTP2 字段](/zh/configuration/shared/http2/)。

## QUIC 字段

省略 `version` 或将其设为 `0` 或 `3` 时，配置接受这组字段，即使构建不包含 QUIC 支持也是如此。不使用 HTTP/3 时，QUIC 专用设置不生效。

参阅 [QUIC 字段](/zh/configuration/shared/quic/)。

## UDP NAT 字段

参阅 [UDP NAT 字段](/zh/configuration/shared/udp-nat/)。

## 拨号字段

参阅 [拨号字段](/zh/configuration/shared/dial/)。
