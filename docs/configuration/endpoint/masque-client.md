# MASQUE Client

!!! question "Since sing-box 1.15.0"

`masque-client` endpoint is an IP proxying over HTTP ([RFC 9484](https://datatracker.ietf.org/doc/html/rfc9484), CONNECT-IP) client.

## Structure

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

  ... // HTTP2 Fields / QUIC Fields
  ... // UDP NAT Fields
  ... // Dial Fields
}
```

!!! note ""

    Each value in `headers` can be a string or an array of strings. Use an array for `advertise_routes`, even for a single prefix.

## Fields

### server

==Required==

The server address.

### server_port

==Required==

The server port.

### username

Basic authorization username.

### password

Basic authorization password.

### path

URI template path of the IP proxying resource, may contain the `target` and `ipproto` variables.

`/.well-known/masque/ip/{target}/{ipproto}/` is used by default.

### headers

Extra headers of HTTP request.

### version

HTTP version.

Set to `1`, `2`, or `3` to select an HTTP version. If omitted or set to `0`, the default is `3`.

On builds without QUIC support, an omitted or zero `version` selects `2` instead if `disable_version_fallback` is `false` (the default). Explicitly setting `version` to `3`, or using the default version with fallback disabled, requires QUIC support.

When building with Go 1.27 or later, the client requires `-tags http2legacy` or `-tags badlinkname -ldflags=-checklinkname=0` to use HTTP/2 extended CONNECT. Without that support, HTTP/2 configurations require version fallback to be enabled. If TLS ALPN is explicitly configured, it must include `http/1.1` for fallback to work.

### disable_version_fallback

Disable automatic fallback to lower HTTP version.

### tls

TLS configuration, see [TLS](/configuration/shared/tls/#outbound).

Required for HTTP/3.

### advertise_routes

List of IP prefixes to advertise to the server.

The server will route traffic for these prefixes into this endpoint, where it is handled as inbound traffic.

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

### on_demand

Allow the endpoint to be disconnected when necessary.

## HTTP2 Fields

Use these fields when `version` is explicitly set to `2`. When the [QUIC field set](#quic-fields) is used, its shared HTTP/2 settings also apply if the client falls back to HTTP/2.

See [HTTP2 Fields](/configuration/shared/http2/) for details.

## QUIC Fields

The configuration accepts these fields if `version` is omitted or set to `0` or `3`, even on builds without QUIC support. QUIC-only settings have no effect when HTTP/3 is not used.

See [QUIC Fields](/configuration/shared/quic/) for details.

## UDP NAT Fields

See [UDP NAT Fields](/configuration/shared/udp-nat/) for details.

## Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
