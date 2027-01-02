This is [smux](https://github.com/xtaci/smux) v1.5.50 without its tests, with a few changes, marked with "VayDNS".

`shaper.go`: another rule decides which frame is next. In smux, each stream has one turn after the other. Then each step of a new connection (open, SOCKS, login, TLS, request) waits for a frame of every upload: beside 8 uploads with 7 KB/s together and frames of 4 KB, that took 28 seconds. Here:

1. Control frames and the first 6 KB of each stream go first, in the order in which they came. Of the client's full frames (2 KB), which only uploads have, it is 4 KB.
2. All other data shares the path equally, by bytes: a frame is due after as many times its own size as such frames are waiting now.
3. So a small frame, such as a key press, does not wait for a large one of each upload.
4. A frame of this data that has waited three times as long goes before everything. So uploads keep about 30 % of the path beside any number of new connections (22 % beside 1,000).
5. Within a stream, the order stays, except for window updates.

The price: beside many small connections at a time, such as those of a port scanner, uploads get less than with turns: 85 instead of 98 % of the path at 5 connections, 50 instead of 91 % at 30, 30 instead of 76 % at 100. Beside 30 HTTP requests at a time, it is 37 instead of 86 %. The server uses the same rule for downloads. The fix for https://github.com/xtaci/smux/issues/131, which v1.5.64 has, is not needed with it.

Also in `shaper.go`: a `Write` that has reached its deadline leaves its place to the next one of its stream, unless another frame of the stream already waits behind it, so that a program with short deadlines sends something too. v1.5.64 does not have this. And `sendLoop` lets new frames into the queue when it is not full any more, not only when it is empty.

`session.go`, `sendLoop`: if the connection below has `WaitForRoom`, it is called before the choice of each frame. KCP takes a whole window of packets, and with few queries per second, they wait for seconds in front of the wire, where no order helps. So the client and the server let frames wait here instead, see `internal/line`.

`stream.go`: the changes are for streams whose session ends. Without them, `Read` could return `io.EOF` although the peer had not sent everything, and an error although it had, in the second case without the rest of the data. Newer versions have the first of these.

`stream.go`, `writeV2` and `writeDeadline`: only one `Write` at a time sends on a stream, and a deadline ends all of them, also if it is set later. Without this, a `Write` could fail with "peer consumed more than sent", wait forever or miss its deadline when several goroutines write to the same stream. Also, a `Write` sends nothing if its deadline has passed before. v1.5.63 has all of this. What it does not have: a `Write` returns an error if `Close` comes while it sends, because the rest of its data is lost.

`session.go`, `writeFrameInternal`: when a `Write` ends early, because of its deadline or the end of the session, its data is either not sent any more or copied already. It reports what is sent, also when the peer has closed the stream, and only that counts for the window of the peer. Otherwise, the program could change data that is sent later, and after a few deadlines the stream could stand still. v1.5.64 has the same for deadlines. But when `Close` has given up after 30 seconds, v1.5.64 never sends the end of the stream. We still send it, unless more than 2,000 streams were waiting all the time. `WriteBuffers` is gone, as in v1.5.64.

`session.go`, `IsKeepalive`: new, for the client, which sends only a few keepalives while the server has been silent for long. `PeerBuffer` tells the client how much the server buffers for a stream, because that shows its version.

`session.go`, `Unread`: new, for the server, which limits the memory of sessions that get no packets.

`stream.go`, window updates: in smux, also in v1.5.65, the reader waits until they have left. Here it does not. Beside a download, the program behind the server got the rest of a new request only after the update had found room. They go into the queue even if the deadline of `Read` has passed or the queue is full. Otherwise, a download with short read deadlines can stand still for good. So can one whose reader gets an error of its own in `WriteTo` and goes on with the rest. That is why there is an update also then. A stream has at most one in the queue, with the newest number, and none after `Close`, so a peer that takes nothing cannot make them pile up.

`session.go`, `OpenStream`: the stream is registered before the peer hears of it. Otherwise, an answer that comes at once could be dropped, such as a greeting, or the end of the stream. Versions since v1.5.60 have the same order.

Newer versions do not suit VayDNS as they are. Since v1.5.54, `Write` does not end when the peer closes the stream. So each cancelled download would stay open in the server until the session ends.

Go back to the original package when a release does not let new connections wait for a turn of each upload, lets the next `Write` take the place of one that has reached its deadline, sends window updates whatever the deadline of `Read` and without a wait for the reader, asks the connection below for room before it chooses a frame (`WaitForRoom`), `Write` ends when the peer closes the stream, and the changes in `stream.go` are not needed any more. `shaper_test.go`, `TestWriteAfterPeerClosed`, `TestAnswerBeforeStreamIsOpen`, `write_test.go`, `deadline_test.go`, `update_test.go` and, in the client, `TestReadAfterSession` check that.
