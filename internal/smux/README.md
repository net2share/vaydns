This is [smux](https://github.com/xtaci/smux) v1.5.50 without its tests, with a few changes, marked with "VayDNS".

`shaper.go`: without the change in `Pop`, a stream that has a window update and data to send at the same time can wait as long as other streams are busy (https://github.com/xtaci/smux/issues/131). Then new connections through the tunnel get no answer beside a few downloads. v1.5.64 has the fix. The other change in `Pop`: a `Write` that has reached its deadline does not use up the turn of the next one. Otherwise, a program whose deadline is shorter than the wait for its turn sends nothing at all beside some uploads. v1.5.64 does not have this.

`stream.go`: the changes are for streams whose session ends. Without them, `Read` could return `io.EOF` although the peer had not sent everything, and an error although it had, in the second case without the rest of the data. Newer versions have the first of these.

`stream.go`, `writeV2` and `writeDeadline`: only one `Write` at a time sends on a stream, and a deadline ends all of them, also if it is set later. Without this, a `Write` could fail with "peer consumed more than sent", wait forever or miss its deadline when several goroutines write to the same stream. Also, a `Write` sends nothing if its deadline has passed before. v1.5.63 has all of this. What it does not have: a `Write` returns an error if `Close` comes while it sends, because the rest of its data is lost.

`session.go`, `writeFrameInternal`: when a `Write` ends early, because of its deadline or the end of the session, its data is either not sent any more or copied already. It reports what is sent, also when the peer has closed the stream, and only that counts for the window of the peer. Otherwise, the program could change data that is sent later, and after a few deadlines the stream could stand still. v1.5.64 has the same for deadlines. But when `Close` has given up after 30 seconds, v1.5.64 never sends the end of the stream. We still send it, unless the queue was full all the time. That takes about 2,000 writes that have reached their deadline while the path stands still. `WriteBuffers` is gone, as in v1.5.64.

`session.go`, window updates: they go into the queue even if the deadline of `Read` has passed or the queue is full. Otherwise, a download with short read deadlines can stand still for good.

`session.go`, `OpenStream`: the stream is registered before the peer hears of it. Otherwise, an answer that comes at once could be dropped, such as a greeting, or the end of the stream. Versions since v1.5.60 have the same order.

Newer versions do not suit VayDNS as they are. Since v1.5.54, `Write` does not end when the peer closes the stream. So each cancelled download would stay open in the server until the session ends.

Go back to the original package when a release has the second change of the shaper, sends window updates whatever the deadline of `Read`, `Write` ends when the peer closes the stream, and the changes in `stream.go` are not needed any more. `TestSmallRequestBesideDownloads`, `TestWriteAfterPeerClosed`, `TestAnswerBeforeStreamIsOpen`, `write_test.go`, `deadline_test.go` and, in the client, `TestReadAfterSession` check that.
