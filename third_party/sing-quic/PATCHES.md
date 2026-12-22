Source: github.com/sagernet/sing-quic v0.7.2-0.20261221041236-e658fbbcc04c.

hysteria/service.go, hysteria2/service.go and tuic/service.go guard the user maps with a lock. UpdateUsers replaces them under the lock and authentication snapshots them (tuic: user and password map together). Remove this copy and both root/test replacements when upstream provides equivalent synchronization.

Production files outside the three authentication patches follow upstream e658fbb, including stream close notification, the BBR ACK aggregation and ProbeRTT fixes, shared client/server packet codecs, raw QUIC I/O, and stream close error classification. XPlus and Salamander regression tests check the original wire formats, caller buffer preservation, short packet rejection, write error propagation, and real-UDP transport behavior (closed-socket writes and short datagrams) through those codecs.
