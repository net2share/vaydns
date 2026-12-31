package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	log "github.com/sirupsen/logrus"

	"github.com/net2share/vaydns/dns"
	"github.com/net2share/vaydns/turbotunnel"
)

const (
	// How often the server looks at the file of -domain-file.
	domainFileInterval = time.Second

	// The largest file for -domain-file. It is enough for hundreds of domains. Each query is
	// compared with all of them, and a larger file is most likely another one.
	maxDomainFile = 16 << 10
)

// tunnelDomain is one of the domains that the server answers for. As long as it is on the list,
// it stays the same one, so that a query and its repetition get the same answer.
type tunnelDomain struct {
	name   dns.Name
	spaces map[uint16]*answerSpace // for each type of servedForms with enough room; the same one for a sizeGroup
}

// answerSpace is where the data of an answer has to fit: below a domain, and into the types of a
// sizeGroup.
type answerSpace struct {
	domain dns.Name
	sizes  *payloadSizes
}

// newTunnelDomain returns a domain, or an error if it has too little room for the only type, or for
// TXT. The sizes that are in shared are used again: they are the same for all domains, or for those of
// the same length.
func newTunnelDomain(name dns.Name, shared map[[2]int]*payloadSizes) (*tunnelDomain, error) {
	groups := make(map[uint16][]uint16)
	forms := servedForms()
	for _, form := range forms {
		if maxPayload(form, maxUDPPayload, maxNameLen, name)-2 >= minMTU {
			groups[sizeGroup(form)] = append(groups[sizeGroup(form)], form)
		} else if form == forms[0] {
			return nil, tooSmallError(form, name)
		}
	}
	d := &tunnelDomain{name: name, spaces: make(map[uint16]*answerSpace)}
	for group, forms := range groups {
		key := [2]int{int(group), 0}
		if nameBased(group) {
			key[1] = nameLen(name)
		}
		if shared[key] == nil {
			shared[key] = newPayloadSizes(forms, name)
		}
		space := &answerSpace{name, shared[key]}
		for _, form := range forms {
			d.spaces[form] = space
		}
	}
	return d, nil
}

// String returns the name as it was given. Unlike that of dns.Name, it has no other way to write a
// "_". Programs read it in the log.
func (d *tunnelDomain) String() string { return string(bytes.Join(d.name, []byte("."))) }

// domainList does not change. It has at least one domain, and none is below another.
type domainList struct {
	domains []*tunnelDomain
	least   map[uint16]*answerSpace // for each sizeGroup, the one with the least room: that of the longest domain
}

// newDomainList returns a list of names, which may have repetitions. The domains that are in old,
// which may be nil, stay the same ones.
func newDomainList(names []dns.Name, old *domainList) (*domainList, error) {
	if len(names) == 0 {
		return nil, errors.New("there is no domain")
	}
	list := &domainList{least: make(map[uint16]*answerSpace)}
	shared := make(map[[2]int]*payloadSizes)
	for _, name := range names {
		if list.has(name) {
			continue
		}
		for _, d := range list.domains {
			lower, upper := name, d.name
			if len(lower) < len(upper) {
				lower, upper = upper, lower
			}
			if _, ok := lower.TrimSuffix(upper); ok {
				// The last label of the data of a client can also be the first one of the lower
				// domain. KCP would send that segment again and again, and it would never arrive.
				return nil, fmt.Errorf("%s is below %s, and the queries for both cannot always be told apart: use only one of them, or domains beside each other", lower, upper)
			}
		}
		d := old.get(name)
		if d == nil {
			var err error
			if d, err = newTunnelDomain(name, shared); err != nil {
				return nil, err
			}
		}
		list.domains = append(list.domains, d)
		for form, space := range d.spaces {
			group := sizeGroup(form)
			if least := list.least[group]; least == nil || space.sizes.mtu(maxNameLen) < least.sizes.mtu(maxNameLen) {
				list.least[group] = space
			}
		}
	}
	return list, nil
}

// get returns the domain with this name, or nil.
func (l *domainList) get(name dns.Name) *tunnelDomain {
	if l != nil {
		for _, d := range l.domains {
			if prefix, ok := name.TrimSuffix(d.name); ok && len(prefix) == 0 {
				return d
			}
		}
	}
	return nil
}

func (l *domainList) has(name dns.Name) bool { return l.get(name) != nil }

// find returns the domain that name is in, and the labels before it. If there is none, ok is
// false, and d is any domain.
func (l *domainList) find(name dns.Name) (d *tunnelDomain, prefix dns.Name, ok bool) {
	for _, d := range l.domains {
		if prefix, ok := name.TrimSuffix(d.name); ok {
			return d, prefix, true
		}
	}
	return l.domains[0], nil, false
}

// isAbove returns whether one of the domains is below name. So name exists, and it can be the one with
// the NS record: one is enough for a.t.example.com and b.t.example.com. Strict BIND asks for it, see
// shortNames. A top-level domain does not have that record.
func (l *domainList) isAbove(name dns.Name) bool {
	return len(name) > 1 && slices.ContainsFunc(l.domains, func(d *tunnelDomain) bool {
		_, ok := d.name.TrimSuffix(name)
		return ok
	})
}

// without returns the domains of l that are not in other.
func (l *domainList) without(other *domainList) []*tunnelDomain {
	return slices.DeleteFunc(slices.Clone(l.domains), func(d *tunnelDomain) bool { return other.has(d.name) })
}

// domains is the list that the server uses at the moment.
type domains struct {
	current atomic.Pointer[domainList]

	file     string        // where the names are from, or empty
	interval time.Duration // between two looks at it
	seen     string        // its content, or what was wrong with it, at the last look
	refused  bool          // whether that content is not in use
}

func newDomains(names []dns.Name) (*domains, error) {
	list, err := newDomainList(names, nil)
	if err != nil {
		return nil, err
	}
	d := &domains{interval: domainFileInterval}
	d.current.Store(list)
	return d, nil
}

// mtu returns the size of the largest packet that fits, beside a filler, into the responses of each of
// these types to names of so many octets, below each of the domains. It is 0 without types.
func (d *domains) mtu(types []uint16, nameLen int) (mtu int) {
	list := d.current.Load()
	for _, t := range types {
		if least := list.least[sizeGroup(t)]; least != nil {
			if n := least.sizes.mtu(nameLen) - roomForFiller(t); mtu == 0 || n < mtu {
				mtu = n
			}
		}
	}
	return mtu
}

// logSizes logs the size of packets for each type.
func (l *domainList) logSizes() {
	if recordType != allTypes {
		form := formOf(recordType)
		least := l.least[sizeGroup(form)]
		least.sizes.log([]uint16{form}, least.domain)
		return
	}
	var large, missing []uint16
	var others []string // with the same size
	last := 0
	for _, t := range typeNames {
		least := l.least[sizeGroup(t.rrType)]
		if least == nil || !nameBased(t.rrType) && l.domains[0].spaces[t.rrType] == nil {
			missing = append(missing, t.rrType)
			continue
		}
		if sizeGroup(t.rrType) == dns.RRTypeTXT {
			large = append(large, t.rrType)
			continue
		}
		if mtu := least.sizes.mtu(maxNameLen); mtu != last {
			others, last = append(others, fmt.Sprintf("%d with %s", mtu, t.name)), mtu
		} else {
			others[len(others)-1] += ", " + t.name
		}
	}
	l.least[dns.RRTypeTXT].sizes.log(large, nil)
	if len(others) > 0 {
		log.Infof("effective MTU with other record types: %s", strings.Join(others, "; "))
	}
	for _, t := range missing {
		if !nameBased(t) {
			log.Infof("clients cannot use the record type %s, which needs a -mtu of at least %d", typeName(t), leastMTU(t))
		}
	}
	for _, d := range l.domains {
		if d.spaces[dns.RRTypeCNAME] == nil {
			log.Warnf("%s: the domain is too long for the record types with the data in a name, such as cname: they need one of at most %d characters", d, longestDomain(dns.RRTypeCNAME))
		}
	}
}

// watch looks at the file until done is closed.
func (d *domains) watch(wireConfig turbotunnel.WireConfig, done <-chan struct{}) {
	ticker := time.NewTicker(d.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			d.look(wireConfig)
		case <-done:
			return
		}
	}
}

// look reads the file. If its content has changed, the domains in it are the new ones, or the old
// ones stay if anything is wrong with it. Times and other properties of the file do not matter:
// they can stay the same when the content changes.
func (d *domains) look(wireConfig turbotunnel.WireConfig) {
	content, err := readDomainFile(d.file)
	now := string(content)
	if err != nil {
		now = err.Error()
	}
	if now == d.seen {
		return
	}
	d.seen = now
	old := d.current.Load()
	var list *domainList
	if err == nil {
		var names []dns.Name
		if names, err = parseDomainFile(content); err == nil {
			list, err = newDomainList(names, old)
		}
		if err != nil {
			err = fmt.Errorf("%s: %w", d.file, err)
		}
	}
	// Programs read all of these texts, except for the reason, and "serving domain" at the start.
	if err != nil {
		log.Warnf("the domains stay as they are: %v", err)
		d.refused = true
		return
	}
	if d.refused {
		d.refused = false
		defer log.Info("the domain file is right again")
	}
	added, removed := list.without(old), old.without(list)
	if len(added) == 0 && len(removed) == 0 {
		return
	}
	d.current.Store(list)
	for _, d := range added {
		log.Infof("domain added: %s", d)
		d.warnIfLong(wireConfig)
	}
	for _, d := range removed {
		log.Infof("domain removed: %s", d)
	}
	if !maps.EqualFunc(list.least, old.least, func(a, b *answerSpace) bool { return a.sizes.mtu(maxNameLen) == b.sizes.mtu(maxNameLen) }) {
		list.logSizes()
	}
}

// readDomainFile returns the content of a file for -domain-file.
func readDomainFile(name string) ([]byte, error) {
	info, err := os.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "read", Path: name, Err: errors.New("is not a regular file")} // reading it could take forever
	}
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	content, err := io.ReadAll(io.LimitReader(f, maxDomainFile+1))
	if err == nil && len(content) > maxDomainFile {
		err = fmt.Errorf("%s is larger than %d bytes", name, maxDomainFile)
	}
	return content, err
}

// parseDomainFile returns the names in a file: one in each line, without what follows a #. The
// errors do not show the content, which can be a secret if it is the wrong file.
func parseDomainFile(content []byte) (names []dns.Name, err error) {
	content = bytes.TrimPrefix(content, []byte("\ufeff")) // some editors on Windows write it
	n := 0
	for line := range bytes.Lines(content) {
		n++
		line, _, _ = bytes.Cut(line, []byte("#"))
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		name, err := parseDomain(string(line))
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		names = append(names, name)
	}
	return names, nil
}

// parseDomain returns the name of a domain. It does not accept what resolvers never ask for, such as
// two domains with a comma between them.
func parseDomain(s string) (dns.Name, error) {
	name, err := dns.ParseName(s)
	if err == nil && (len(name) == 0 || strings.ContainsFunc(s, isNoNameRune)) {
		err = errors.New("a domain has only the letters a to z, digits, hyphens and underscores between its dots; write one with other letters in its xn-- form")
	}
	return name, err
}

func isNoNameRune(c rune) bool {
	return !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || c == '-' || c == '_' || c == '.')
}

// warnIfLong logs a warning if clients with the default settings cannot use the domain.
func (d *tunnelDomain) warnIfLong(wireConfig turbotunnel.WireConfig) {
	if problem := longDomain(d.name, wireConfig); problem != "" {
		log.Warnf("%s: %s", d, problem)
	}
}
