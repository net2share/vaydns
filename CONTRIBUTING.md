# Contributing

## Tests

```sh
go test ./...
```

The end-to-end tests run the full tunnel stack in Docker containers. They need Docker. Run them in the root of the repository.

```sh
# Run all tests
bash e2e/run-test.sh

# Or individually
bash e2e/tunnel/run.sh           # basic tunnel (TXT, default)
bash e2e/tunnel/run.sh cname     # tunnel with CNAME records
bash e2e/socks-download/run.sh   # 10MB file download via SOCKS5
bash e2e/recovery/run.sh         # server crash recovery
bash e2e/transport-recovery/run.sh  # resolver restart
bash e2e/several-resolvers/run.sh   # two resolvers, each killed during a download
bash e2e/compatibility/run.sh    # last release and dnstt, through BIND, Unbound and Knot Resolver
```
