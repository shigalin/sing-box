Source: github.com/sagernet/sing-vmess v0.2.9-0.20261124075649-4acc92a6f6c6.

service.go synchronizes authentication publication and legacy key refresh. Handshakes snapshot immutable maps before network I/O. The refresh loop supports legacy users added after Start. Remove this copy and both root/test replacements when upstream provides equivalent synchronization.

vless/service.go guards the user and flow maps with a lock; handshakes snapshot both together. Same removal condition.

All other files match upstream 4acc92a, which fixes concurrent writes in the mux server, buffer leaks in write paths, legacy request data read after release, short-buffer mux wrapper reads, and XUDP unexpected frame errors. service.go carries those fixes together with the synchronization above.
