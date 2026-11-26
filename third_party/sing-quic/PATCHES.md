Source: github.com/sagernet/sing-quic v0.7.2-0.20261126024618-27f15a98d9c9.

hysteria/service.go, hysteria2/service.go and tuic/service.go guard the user maps with a lock. UpdateUsers replaces them under the lock and authentication snapshots them (tuic: user and password map together). Remove this copy and both root/test replacements when upstream provides equivalent synchronization.

All other files match upstream 27f15a9, including quic-go v0.66.0-sing-box-mod.1, raw socket handoff for obfuscated servers, and Salamander XOR optimizations. Regression tests cover the XPlus and Salamander codecs/wrappers.
