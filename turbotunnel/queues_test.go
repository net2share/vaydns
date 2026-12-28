package turbotunnel

import (
	"testing"
	"testing/synctest"
	"time"
)

// A peer that has not been seen for the timeout goes with its queues. Otherwise, the server
// would keep those of all clients that it has ever had.
func TestQueuePacketConnTimeout(t *testing.T) {
	c := NewQueuePacketConn(DummyAddr{}, 20*time.Millisecond, 1, "")
	defer c.Close()
	select {
	case <-c.OutgoingQueue(ClientID("idle")): // it is closed
	case <-time.After(20 * time.Second):
		t.Error("an idle peer stays")
	}
}

// With QueueOverflowBlock, no packet is lost: a full queue makes the sender wait, until Close.
func TestQueueOverflowBlock(t *testing.T) {
	const peer = ClientID("peer")
	for name, queue := range map[string]struct {
		put func(c *QueuePacketConn, p []byte)
		get func(c *QueuePacketConn) string
	}{
		"outgoing": {
			func(c *QueuePacketConn, p []byte) { c.WriteTo(p, peer) },
			func(c *QueuePacketConn) string { return string(<-c.OutgoingQueue(peer)) },
		},
		"incoming": {
			func(c *QueuePacketConn, p []byte) { c.QueueIncoming(p, peer) },
			func(c *QueuePacketConn) string {
				p := make([]byte, 10)
				n, _, _ := c.ReadFrom(p)
				return string(p[:n])
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				c := NewQueuePacketConn(DummyAddr{}, 0, 1, QueueOverflowBlock)
				go func() {
					for _, p := range []string{"a", "b", "c", "d", "e"} {
						queue.put(c, []byte(p))
					}
				}()
				synctest.Wait()
				if got := queue.get(c) + queue.get(c) + queue.get(c); got != "abc" {
					t.Errorf("got the packets %q", got)
				}
				synctest.Wait() // one waits again; if it still does after Close, synctest reports a deadlock
				c.Close()
			})
		})
	}
}

// A client can go for good while a sender waits for room in its queue. Then the queue is
// closed, which must not crash the server. If the client is back, it gets the packet.
func TestQueueOverflowBlockTimeout(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const peer = ClientID("peer")
		c := NewQueuePacketConn(DummyAddr{}, 0, 1, QueueOverflowBlock)
		defer c.Close()
		c.WriteTo([]byte("old"), peer)
		go c.WriteTo([]byte("new"), peer)
		synctest.Wait()
		c.remotes.lock.Lock()
		c.remotes.inner.removeOldest()
		c.remotes.lock.Unlock()
		synctest.Wait()
		select {
		case p := <-c.OutgoingQueue(peer):
			if string(p) != "new" {
				t.Errorf("got %q", p)
			}
		default:
			t.Error("the packet is lost")
		}
	})
}
