package main

import "sync"

// replyBuffer has room for the largest UDP packet.
type replyBuffer [65535]byte

// replyBuffers holds buffers for readReply. A socket that waits has none,
// so there are about as many as there are packets being handled.
var replyBuffers = sync.Pool{New: func() any { return new(replyBuffer) }}
