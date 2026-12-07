Source: github.com/sagernet/sing-quic v0.7.2-0.20261207120018-5d931954bd65.

hysteria/service.go, hysteria2/service.go and tuic/service.go guard the user maps with a lock. UpdateUsers replaces them under the lock and authentication snapshots them (tuic: user and password map together). Remove this copy and both root/test replacements when upstream provides equivalent synchronization.

Production files outside the three authentication patches follow upstream 5d93195, including shared client/server packet codecs, raw QUIC I/O, and stream close error classification. XPlus and Salamander regression tests check the original wire formats, caller buffer preservation, short packet rejection, write error propagation, and real-UDP transport behavior (closed-socket writes and short datagrams) through those codecs.
