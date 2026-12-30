// Package recordtype knows the DNS record types for private use.
package recordtype

// The types for private use. Their records have data in any form, and resolvers know nothing about it.
// https://www.rfc-editor.org/rfc/rfc6895#section-3.1
const (
	FirstPrivate = 65280
	LastPrivate  = 65534
)

// IsPrivate returns whether a type is for private use.
func IsPrivate(rrType uint16) bool { return FirstPrivate <= rrType && rrType <= LastPrivate }
