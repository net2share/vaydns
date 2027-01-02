// MIT License
//
// Copyright (c) 2016-2017 xtaci
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in all
// copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

package smux

import (
	"slices"
	"sync"
)

const (
	// frameCost is what a frame takes on the path besides its data: headers, and at least two
	// packets.
	frameCost = 64
	// firstBytes is how much of a stream goes first. That is enough for the handshakes and the first
	// request of most connections. Of full frames, which an upload has, it is only one large one, or as
	// many small ones as firstFull has room for. Otherwise, new connections would have to wait while some
	// uploads begin.
	firstBytes = 6 * 1024
	firstFull  = 4 * 1024
)

// shaperQueue decides which frame is next. (VayDNS)
//
//   - Control frames and the first data of each stream go first, in the order in which they came.
//   - The other data shares the path equally, by bytes: a frame is due when as many times its size
//     has been sent as such frames are waiting now, and the first one that is due is next. So a small
//     frame does not wait for a large one of each upload.
//   - A frame of this data that has waited three times as long goes before all others. So together,
//     it gets about 30 % of the path beside any number of new connections (22 % beside 1,000,
//     because the queue has no room for more), and they get the rest.
//
// Within a stream, the order stays, except for window updates.
type shaperQueue struct {
	waiting []*writeRequest
	sent    int64 // bytes, which is the time here
	mu      sync.Mutex
}

func NewShaperQueue() *shaperQueue { return new(shaperQueue) }

// Push adds a writeRequest to the shaperQueue.
func (sq *shaperQueue) Push(req *writeRequest) {
	sq.mu.Lock()
	defer sq.mu.Unlock()
	req.since = sq.sent
	req.first = req.class == CLSCTRL || req.frame.cmd == cmdFIN
	place := len(sq.waiting)
	for i, r := range sq.waiting {
		if r.frame.sid != req.frame.sid {
			continue
		}
		if r.frame.cmd == cmdUPD && req.frame.cmd == cmdUPD { // the newest one says everything, so a stream has only one here
			sq.waiting[i] = req
			return
		}
		if r.frame.cmd == cmdUPD || req.frame.cmd == cmdUPD {
			continue
		}
		if r.cancelled() { // if a Write has reached its deadline, the next one takes its place
			place, req.since = i, r.since
		} else { // the end of a stream stays behind its data, and counts like it
			place = len(sq.waiting) // not before this frame, if a cancelled one is in front of it
			req.since, req.size, req.first = r.since, r.size, r.first
		}
	}
	if place == len(sq.waiting) {
		sq.waiting = append(sq.waiting, req)
	}
	sq.waiting[place] = req
}

// dropUpdate removes the window update of a stream, and returns how many requests are left.
func (sq *shaperQueue) dropUpdate(sid uint32) int {
	sq.mu.Lock()
	defer sq.mu.Unlock()
	sq.waiting = slices.DeleteFunc(sq.waiting, func(r *writeRequest) bool { return r.frame.sid == sid && r.frame.cmd == cmdUPD })
	return len(sq.waiting)
}

// Pop returns the next writeRequest.
func (sq *shaperQueue) Pop() (req *writeRequest, ok bool) {
	sq.mu.Lock()
	defer sq.mu.Unlock()
	for len(sq.waiting) > 0 {
		others := int64(0) // that do not go first
		for _, r := range sq.waiting {
			if !r.first {
				others++
			}
		}
		first, next, late := -1, -1, -1
		due := func(i int) int64 { return sq.waiting[i].since + others*sq.waiting[i].size }
		for i, r := range sq.waiting {
			if r.first {
				if first < 0 {
					first = i
				}
				continue
			}
			if next < 0 || due(i) < due(next) {
				next = i
			}
			if r.since+3*others*r.size <= sq.sent && (late < 0 || due(i) < due(late)) {
				late = i
			}
		}
		if late >= 0 {
			next = late
		} else if first >= 0 {
			next = first
		}
		req := sq.waiting[next]
		sq.waiting = slices.Delete(sq.waiting, next, next+1) // the others stay in their order
		if !req.cancelled() {
			sq.sent += req.size
			return req, true
		}
	}
	return nil, false
}

// Len returns the total number of writeRequests in the shaperQueue.
func (sq *shaperQueue) Len() int {
	sq.mu.Lock()
	defer sq.mu.Unlock()
	return len(sq.waiting)
}
