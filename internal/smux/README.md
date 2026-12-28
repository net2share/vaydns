This is [smux](https://github.com/xtaci/smux) v1.5.50 without its tests, with a few changes, marked with "VayDNS".

`shaper.go`: without the change in `Pop`, a stream that has a window update and data to send at the same time can wait as long as other streams are busy (https://github.com/xtaci/smux/issues/131). Then new connections through the tunnel get no answer beside a few downloads. The fix is merged there (https://github.com/xtaci/smux/pull/130), but not in v1.5.63.

`stream.go`: the changes are for streams whose session ends. Without them, `Read` could return `io.EOF` although the peer had not sent everything, and an error although it had, in the second case without the rest of the data. Newer versions have the first of these.

`stream.go`, `writeV2` and `writeDeadline`: only one `Write` at a time sends on a stream, and a deadline ends all of them, also if it is set later. Without this, a `Write` could fail with "peer consumed more than sent", wait forever or miss its deadline when several goroutines write to the same stream. Also, a `Write` sends nothing if its deadline has passed before. v1.5.63 has all of this. What it does not have: a `Write` returns an error if `Close` comes while it sends, because the rest of its data is lost.

`session.go`, `OpenStream`: the stream is registered before the peer hears of it. Otherwise, an answer that comes at once could be dropped, such as a greeting, or the end of the stream. Versions since v1.5.60 have the same order.

Newer versions do not suit VayDNS as they are. Since v1.5.54, `Write` does not end when the peer closes the stream. So each cancelled download would stay open in the server until the session ends.

Go back to the original package when a release has the fix for the shaper, `Write` ends when the peer closes the stream, and the changes in `stream.go` are not needed any more. `TestSmallRequestBesideDownloads`, `TestWriteAfterPeerClosed`, `TestAnswerBeforeStreamIsOpen`, `write_test.go` and, in the client, `TestReadAfterSession` check that.
