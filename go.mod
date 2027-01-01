module github.com/net2share/vaydns

go 1.27.0

toolchain go1.27.5

require (
	github.com/flynn/noise v1.1.0
	github.com/jellydator/ttlcache/v3 v3.4.1
	github.com/refraction-networking/utls v1.8.2
	github.com/sirupsen/logrus v1.10.2
	github.com/xtaci/kcp-go/v5 v5.6.73 // not every version works, see client/kcp_test.go
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
)

require (
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/klauspost/compress v1.21.0 // indirect
	github.com/klauspost/cpuid/v2 v2.3.0 // indirect
	github.com/klauspost/reedsolomon v1.13.0 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/tjfoc/gmsm v1.4.1 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/time v0.16.0 // indirect
)

godebug urlstrictcolons=0
