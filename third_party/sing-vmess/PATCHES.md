Source: github.com/sagernet/sing-vmess v0.2.9-0.20261221041236-5114bdb3fcd9.

service.go synchronizes authentication publication and legacy key refresh. Handshakes snapshot immutable maps before network I/O. The refresh loop supports legacy users added after Start. Remove this copy and both root/test replacements when upstream provides equivalent synchronization.

vless/service.go guards the user and flow maps with a lock; handshakes snapshot both together. Same removal condition.

Production files outside the authentication patches follow upstream 5114bdb, including closing the mux connection when its stream ends, bidirectional Vision splice, the packetaddr headroom contract and earlier fixes for concurrent mux writes, write-path buffer leaks, released legacy request data, short mux reads, and unexpected XUDP frames. service.go carries those fixes together with the synchronization above.
