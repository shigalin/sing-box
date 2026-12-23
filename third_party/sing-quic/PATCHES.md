Source: github.com/sagernet/sing-quic v0.7.2-0.20261223024356-8f876198ea59.

hysteria/service.go, hysteria2/service.go and tuic/service.go guard the user maps with a lock. UpdateUsers replaces them under the lock and authentication snapshots them (tuic: user and password map together). Remove this copy and both root/test replacements when upstream provides equivalent synchronization.

Production files outside the three authentication patches follow upstream 8f87619, including zero-filled Hysteria2 TCP response padding, stream close notification, the BBR ACK aggregation and ProbeRTT fixes, shared client/server packet codecs, raw QUIC I/O, and stream close error classification. XPlus and Salamander regression tests check the original wire formats, caller buffer preservation, short packet rejection, write error propagation, and real-UDP transport behavior (closed-socket writes and short datagrams) through those codecs.
