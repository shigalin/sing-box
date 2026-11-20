# MASQUE Server

!!! question "Since sing-box 1.15.0"

`masque-server` endpoint is an IP proxying over HTTP ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484), CONNECT-IP) server.

## Structure

```json
{
  "type": "masque-server",
  "tag": "masque-server",

  ... // Listen Fields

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

  ... // HTTP2 Fields / QUIC Fields
  ... // UDP NAT Fields
}
```

!!! note ""

    `version` accepts a number or an array of numbers. `address` accepts a prefix string or an array of prefix strings. Use arrays for `users` and `advertise_routes`, even when they contain only one item.

## Listen Fields

See [Listen Fields](/configuration/shared/listen/) for details. `udp_timeout` is part of the [UDP NAT Fields](#udp-nat-fields) below.

`detour` applies to tunneled TCP and UDP connections handled by the router. When `system` is enabled, packets delivered directly to the system TUN interface do not go through the detour.

## Fields

### version

List of HTTP versions to serve.

Available values: `1`, `2`, `3`.

If `version` is omitted or set to `[]`, the server enables HTTP/1.1 and any supported HTTP/2 and HTTP/3 transports.

HTTP/3 requires TLS. Explicitly including `3` on a build without QUIC support is an error.

MASQUE over HTTP/2 requires extended CONNECT support. With Go 1.27 or later, enable it with `-tags http2legacy`, `-tags badlinkname -ldflags=-checklinkname=0`, or by setting `GODEBUG=http2xconnect=1` before starting the native HTTP/2 server. If extended CONNECT is unavailable, a server configured to serve only HTTP/2 fails configuration validation. A server with other HTTP versions enabled skips HTTP/2.

### users

HTTP users, verified by the `Authorization` header.

No authentication required if empty.

### tls

TLS configuration, see [TLS](/configuration/shared/tls/#inbound).

IP proxying must be operated over TLS or QUIC. Leave it disabled only when the server is placed behind an HTTP intermediary that terminates TLS.

### path

URI template path of the IP proxying resource, may contain the `target` and `ipproto` variables.

`/.well-known/masque/ip/{target}/{ipproto}/` is used by default.

### address

==Required==

List of IP prefixes of the tunnel network, at most one for each IP version.

The address of the prefix is used by the server itself, other addresses in the prefix are assigned to clients.

### advertise_routes

List of IP prefixes to advertise to clients, in addition to the tunnel network.

Traffic from clients to other destinations is rejected.

All addresses are advertised by default.

### system

Use system interface.

Requires privilege and cannot conflict with existing system interfaces.

If disabled, sing-box uses the internal network stack.

### name

Custom interface name for system interface.

An automatically generated `masque` interface name is used by default.

### mtu

Tunnel MTU.

`1280` will be used by default.

## HTTP2 Fields

Use these fields when `version` includes `2` but not `3`. When the [QUIC field set](#quic-fields) is used, its shared HTTP/2 settings also apply if HTTP/2 is enabled.

See [HTTP2 Fields](/configuration/shared/http2/) for details.

## QUIC Fields

The configuration accepts these fields if `version` is omitted, set to `[]`, or includes `3`, even on builds without QUIC support. QUIC-only settings have no effect when HTTP/3 is not served.

See [QUIC Fields](/configuration/shared/quic/) for details.

## UDP NAT Fields

See [UDP NAT Fields](/configuration/shared/udp-nat/) for details.
