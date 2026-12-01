Source: github.com/sagernet/sing-quic v0.7.2-0.20261130062013-fc401f541d5e.

hysteria/service.go, hysteria2/service.go and tuic/service.go guard the user maps with a lock. UpdateUsers replaces them under the lock and authentication snapshots them (tuic: user and password map together). Remove this copy and both root/test replacements when upstream provides equivalent synchronization.

Production files outside the three authentication patches follow upstream fc401f5, including shared client/server packet codecs and raw QUIC I/O. XPlus and Salamander regression tests check the original wire formats, caller buffer preservation, short packet rejection, write error propagation, and real-UDP transport behavior (closed-socket writes and short datagrams) through those codecs.
