This is [smux](https://github.com/xtaci/smux) v1.5.50 without its tests, with one change in `shaper.go` (`shaperQueue.Pop`).

Without it, a stream that has a window update and data to send at the same time can wait as long as other streams are busy (https://github.com/xtaci/smux/issues/131). Then new connections through the tunnel get no answer beside a few downloads.

Newer versions do not suit VayDNS as they are. Since v1.5.54, `Write` does not end when the peer closes the stream. So each cancelled download would stay open in the server until the session ends.

Go back to the original package when it has a fix for the first problem and the second one is solved. `TestSmallRequestBesideDownloads` and `TestWriteAfterPeerClosed` check them.
