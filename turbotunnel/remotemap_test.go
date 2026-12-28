package turbotunnel

import (
	"encoding/binary"
	"testing"
	"time"
)

// Past the limit the peer last seen longest ago goes, not one that polls.
func TestRemoteMapLimit(t *testing.T) {
	c := NewQueuePacketConn(DummyAddr{}, time.Minute, 4, "")
	defer c.Close()
	active := ClientID("active")
	if _, err := c.WriteTo([]byte("data"), active); err != nil {
		t.Fatal(err)
	}
	idle := c.OutgoingQueue(ClientID("idle"))
	for i := range uint32(3 * maxRemotes) {
		c.OutgoingQueue(ClientID(binary.BigEndian.AppendUint32(nil, i)))
		if i%100 == 0 {
			c.OutgoingQueue(active)
		}
		if i%1000 == 0 {
			time.Sleep(20 * time.Millisecond) // The clock of Windows is coarse.
		}
	}
	if n := len(c.remotes.inner.byAge); n != maxRemotes {
		t.Errorf("%d peers, want %d", n, maxRemotes)
	}
	select {
	case p := <-c.OutgoingQueue(active):
		if string(p) != "data" {
			t.Errorf("the active peer got %q", p)
		}
	default:
		t.Error("the active peer lost its queue")
	}
	select {
	case _, open := <-idle:
		if open {
			t.Error("data for the idle peer")
		}
	default:
		t.Error("the idle peer was kept")
	}
	// It gets a new queue when it is back.
	if _, err := c.WriteTo([]byte("back"), ClientID("idle")); err != nil {
		t.Fatal(err)
	}
	if p := <-c.OutgoingQueue(ClientID("idle")); string(p) != "back" {
		t.Errorf("the idle peer got %q", p)
	}
}
