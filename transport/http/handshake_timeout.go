package http

import C "github.com/sagernet/sing-box/constant"

// handshakeTimeout bounds an outbound CONNECT handshake once the connection
// or session to the server is ready. Upstream dropped these bounds, and the
// route gives outbound dials no deadline, so a server that accepts the
// connection and never answers held it until the server closed it.
// This is an exception to the fork rule; see the commit message.
var handshakeTimeout = C.TCPTimeout
