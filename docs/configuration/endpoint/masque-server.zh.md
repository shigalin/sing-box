# MASQUE 服务器

!!! question "自 sing-box 1.15.0 起"

`masque-server` endpoint 是一个基于 HTTP 的 IP 代理（[RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484)，CONNECT-IP）服务器。

## 结构

```json
{
  "type": "masque-server",
  "tag": "masque-server",

  ... // 监听字段

  "version": [],
  "users": [
    {
      "username": "",
      "password": ""
    }
  ],
  "tls": {},
  "path": "",
  "address": [],
  "advertise_routes": [],
  "system": false,
  "name": "",
  "mtu": 1280,

  ... // HTTP2 字段 / QUIC 字段
  ... // UDP NAT 字段
}
```

!!! note ""

    `version` 接受单个数字或数字数组。`address` 接受单个前缀字符串或前缀字符串数组。`users` 和 `advertise_routes` 即使只有一项，也必须使用数组。

## 监听字段

参阅 [监听字段](/zh/configuration/shared/listen/)。`udp_timeout` 属于下方的 [UDP NAT 字段](#udp-nat-字段)。

`detour` 适用于由路由器处理的隧道内 TCP 和 UDP 连接。启用 `system` 时，直接交给系统 TUN 接口的数据包不经过 `detour`。

## 字段

### version

提供的 HTTP 版本列表。

可用值：`1`、`2`、`3`。

省略 `version` 或将其设为 `[]` 时，服务端启用 HTTP/1.1，以及当前支持的 HTTP/2 和 HTTP/3。

HTTP/3 需要 TLS。在不包含 QUIC 支持的构建中，显式包含 `3` 会报错。

MASQUE 的 HTTP/2 传输需要扩展 CONNECT。使用 Go 1.27 或更新版本时，可通过 `-tags http2legacy` 或 `-tags badlinkname -ldflags=-checklinkname=0` 构建，也可以在启动原生 HTTP/2 服务端前设置 `GODEBUG=http2xconnect=1`。缺少扩展 CONNECT 支持时，仅配置 HTTP/2 会报错。同时配置其他 HTTP 版本时会跳过 HTTP/2。

### users

HTTP 用户，通过 `Authorization` 标头验证。

如果为空则不需要验证。

### tls

TLS 配置，参阅 [TLS](/zh/configuration/shared/tls/#入站)。

IP 代理必须运行在 TLS 或 QUIC 之上。仅当服务器位于终止 TLS 的 HTTP 中间层之后时才可以不启用。

### path

IP 代理资源的 URI 模板路径，可以包含 `target` 和 `ipproto` 变量。

默认使用 `/.well-known/masque/ip/{target}/{ipproto}/`。

### address

==必填==

隧道网络的 IP 前缀列表，每个 IP 版本最多一个。

前缀中的地址由服务器自己使用，前缀内的其他地址分配给客户端。

### advertise_routes

除隧道网络外，向客户端声明的 IP 前缀列表。

客户端发往其他目的地址的流量会被拒绝。

默认声明全部地址。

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

## HTTP2 字段

当 `version` 包含 `2` 但不包含 `3` 时，使用这些字段。使用 [QUIC 字段](#quic-字段)且启用了 HTTP/2 时，其中与 HTTP/2 共用的设置也适用于 HTTP/2。

参阅 [HTTP2 字段](/zh/configuration/shared/http2/)。

## QUIC 字段

省略 `version`、将其设为 `[]` 或指定的版本包含 `3` 时，配置接受这组字段，即使构建不包含 QUIC 支持也是如此。不提供 HTTP/3 时，QUIC 专用设置不生效。

参阅 [QUIC 字段](/zh/configuration/shared/quic/)。

## UDP NAT 字段

参阅 [UDP NAT 字段](/zh/configuration/shared/udp-nat/)。
