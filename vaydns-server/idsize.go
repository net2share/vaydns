package main

import (
	"fmt"
	"strconv"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/internal/kcpcheck"
	"github.com/net2share/vaydns/turbotunnel"
)

const (
	// oldIDSize is the default size of ClientIDs in clients before v0.3.0.
	oldIDSize = 2
	// pollNonceLen is how many random bytes follow the ClientID in a poll.
	pollNonceLen = 4
)

// idSizeOf returns how many bytes of the payload of a query are the ClientID, on a
// server that accepts turbotunnel.DefaultClientIDSize and oldIDSize. It depends on the
// payload only, so a repeated query always gets the same result.
//
// A query with the default size always fits it, and hardly any other query does. What fits
// neither, such as a name that a resolver has cut, counts as one with the default size.
func idSizeOf(payload []byte) int {
	if !fitsIDSize(payload, turbotunnel.DefaultClientIDSize) && fitsIDSize(payload, oldIDSize) {
		return oldIDSize
	}
	return turbotunnel.DefaultClientIDSize
}

// fitsIDSize returns whether payload is what clients with ClientIDs of size bytes send:
// after the ID, there is the nonce of a poll, or a KCP packet.
func fitsIDSize(payload []byte, size int) bool {
	return len(payload) == size+pollNonceLen || hasPacketAt(payload, size)
}

// hasPacketAt returns whether the rest of payload after n bytes is the length of a KCP
// packet and the packet. An empty packet can come before it, see fillers in the client.
func hasPacketAt(payload []byte, n int) bool {
	if len(payload) > n && payload[n] == 0 {
		n++
	}
	return len(payload) > n && int(payload[n]) == len(payload)-n-1 && kcpcheck.Exact(payload[n+1:])
}

var (
	idSizeWarning limitedWarning
	// Clients that try both default sizes are nothing unusual, so this must not hold back
	// idSizeWarning.
	otherDefaultInfo = limitedWarning{interval: time.Minute}
)

// isDefaultIDSize returns whether clients use this size if it is not set.
func isDefaultIDSize(size int) bool {
	return size == turbotunnel.DefaultClientIDSize || size == oldIDSize
}

// checkIDSize logs a message if payload is from a client whose ClientIDs have another size
// than idSize, the one that the server has read it with, so that it cannot connect like this.
func checkIDSize(payload []byte, idSize int, wireConfig turbotunnel.WireConfig) {
	if fitsIDSize(payload, idSize) {
		return
	}
	for n := range payload {
		if !hasPacketAt(payload, n) {
			continue
		}
		if n == 8+1+3 && payload[8] == 224+3 || n == 8+1+2 && payload[8] == 224+2 { // see nextPacketDnstt
			idSizeWarning.log(log.Warnf, "a dnstt client cannot connect: use the original dnstt-server for it, or -dnstt-compat (deprecated)")
		} else if isDefaultIDSize(n) && isDefaultIDSize(idSize) {
			otherDefaultInfo.log(log.Infof, "a client uses client IDs of %d bytes, but the server accepts only %s (see -clientid-size); clients since v0.3.0 find the right size by themselves, older ones cannot connect", n, idSizes(wireConfig))
		} else {
			idSizeWarning.log(log.Warnf, "a client with client IDs of %d bytes cannot connect: the server accepts %s bytes (see -clientid-size)", n, idSizes(wireConfig))
		}
		return
	}
}

// idSizes returns the sizes of ClientIDs that the server accepts, for the log.
func idSizes(wireConfig turbotunnel.WireConfig) string {
	if wireConfig.ClientIDSize == 0 {
		return fmt.Sprintf("%d or %d", turbotunnel.DefaultClientIDSize, oldIDSize)
	}
	return strconv.Itoa(wireConfig.ClientIDSize)
}
