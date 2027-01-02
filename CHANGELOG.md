# Changelog

## [0.4.3](https://github.com/net2share/vaydns/compare/v0.4.2...v0.4.3) (2027-01-02)


### Features

* **client:** several domains at the same time ([#328](https://github.com/net2share/vaydns/issues/328)) ([bbda4d0](https://github.com/net2share/vaydns/commit/bbda4d0011da8c955b2f29d048db907c022e45aa))


### Bug Fixes

* **client:** always pause between TCP and DoT connections without an answer ([#332](https://github.com/net2share/vaydns/issues/332)) ([b414e9a](https://github.com/net2share/vaydns/commit/b414e9a52bad54984bcf770041967eb5cfb51e20))
* **client:** fewer queries while nothing answers ([#335](https://github.com/net2share/vaydns/issues/335)) ([530bc76](https://github.com/net2share/vaydns/commit/530bc76c966db1d1d2b0df40fea7ebbed17fbe2c))
* do not hold back answers beside an upload ([#334](https://github.com/net2share/vaydns/issues/334)) ([525501c](https://github.com/net2share/vaydns/commit/525501cc7d248bbfab9cb8a0313451adac5707da))

## [0.4.2](https://github.com/net2share/vaydns/compare/v0.4.1...v0.4.2) (2027-01-02)


### Features

* deprecate -kcp-window-size, the default is best ([#320](https://github.com/net2share/vaydns/issues/320)) ([b157f5d](https://github.com/net2share/vaydns/commit/b157f5d70f64702fea983001133960f086958331))
* deprecate the queue settings and what else goes away in v0.5 ([#324](https://github.com/net2share/vaydns/issues/324)) ([b097dca](https://github.com/net2share/vaydns/commit/b097dcaa18c974e1d7eaa0d3d73068f62fd35a01))


### Bug Fixes

* **client:** a random TLS fingerprint always has a modern cipher suite ([#314](https://github.com/net2share/vaydns/issues/314)) ([a801ca8](https://github.com/net2share/vaydns/commit/a801ca8cd8b9a563e2d9eacb30da5866875c5217))
* **server:** a download goes on within seconds when its client is back after an outage ([#325](https://github.com/net2share/vaydns/issues/325)) ([ac68f95](https://github.com/net2share/vaydns/commit/ac68f9510bb59e7f01c176b55a40ad0c89d1003d))
* **server:** far fewer downloads on slow paths end after an outage ([#321](https://github.com/net2share/vaydns/issues/321)) ([e2e58c5](https://github.com/net2share/vaydns/commit/e2e58c5231ca01d85b1b20bcc0ed20a581662d1f))
* **server:** uploads on very slow paths get through ([#323](https://github.com/net2share/vaydns/issues/323)) ([6432dc8](https://github.com/net2share/vaydns/commit/6432dc80a045fa80e7388ce7aee7c76148414970))
* **smux:** keep the order of a stream after a cancelled write ([#313](https://github.com/net2share/vaydns/issues/313)) ([d7b1337](https://github.com/net2share/vaydns/commit/d7b133707cf542666239653d48dd734bede2ed12))

## [0.4.1](https://github.com/net2share/vaydns/compare/v0.4.0...v0.4.1) (2027-01-01)


### Features

* an exit code of its own for wrong settings ([#265](https://github.com/net2share/vaydns/issues/265)) ([1d677fa](https://github.com/net2share/vaydns/commit/1d677fa8cbf910d7afe5979838aaf12636bac0ad))
* **client:** a limit of queries for each resolver ([#302](https://github.com/net2share/vaydns/issues/302)) ([28c05ea](https://github.com/net2share/vaydns/commit/28c05eacc5f632b8226f505f9c7df7047cc3a7a0))
* **client:** say how each of several resolvers is doing ([#294](https://github.com/net2share/vaydns/issues/294)) ([17016fa](https://github.com/net2share/vaydns/commit/17016fa188048735f98c8a3abf139d205baeaa83))
* **client:** use several resolvers together ([#279](https://github.com/net2share/vaydns/issues/279)) ([db94786](https://github.com/net2share/vaydns/commit/db94786159a26a2d9238621153544be71b4aa4fb))
* connections survive two minutes without a resolver ([#307](https://github.com/net2share/vaydns/issues/307)) ([5969a25](https://github.com/net2share/vaydns/commit/5969a25313813de018ae226cbed98f37b3a38256))
* **server:** check the settings without a start ([#270](https://github.com/net2share/vaydns/issues/270)) ([4d27c12](https://github.com/net2share/vaydns/commit/4d27c1227590f564961dd1e476325bb67bf77df4))
* **server:** tell systemd when the server is ready ([#267](https://github.com/net2share/vaydns/issues/267)) ([d78883f](https://github.com/net2share/vaydns/commit/d78883f665c5755b8b46eb990c6ba1a545751150))


### Bug Fixes

* **client:** a full uplink rarely looks like a filter now ([#291](https://github.com/net2share/vaydns/issues/291)) ([d132167](https://github.com/net2share/vaydns/commit/d1321677ec1938d94404c4ce651fbc2299324f8f))
* **client:** a slower second resolver no longer slows down uploads over UDP ([#298](https://github.com/net2share/vaydns/issues/298)) ([2a8fbab](https://github.com/net2share/vaydns/commit/2a8fbabfe2a35f3f3670e5927e7e532dba6476b1))
* **client:** a TCP or DoT resolver that was slow for a moment is used again soon ([#297](https://github.com/net2share/vaydns/issues/297)) ([2ff91a6](https://github.com/net2share/vaydns/commit/2ff91a6ff1d81da46b8fec99ce3a6eb52d4ff20e))
* **client:** close the first DoH connection also when its request is cancelled ([#274](https://github.com/net2share/vaydns/issues/274)) ([4f88ecc](https://github.com/net2share/vaydns/commit/4f88ecc29acd31cee1b0e2c945b6cd88776e3eee))
* **client:** errors of a lost session always match net.ErrClosed ([#305](https://github.com/net2share/vaydns/issues/305)) ([6cfd4e2](https://github.com/net2share/vaydns/commit/6cfd4e2661d557f14d1db57bebe1ebc9d6d937c9))
* **client:** resolvers that lose queries in bursts rest for seconds, not for minutes ([#283](https://github.com/net2share/vaydns/issues/283)) ([836544c](https://github.com/net2share/vaydns/commit/836544c58c8d6cd13f7bbcb1a635e9c94199739b))
* **client:** transfers survive short outages more often ([#263](https://github.com/net2share/vaydns/issues/263)) ([8e5a407](https://github.com/net2share/vaydns/commit/8e5a407358ad159714697b56c34ceb499c22fd96))
* **server:** a download beside an upload is no longer slow ([#293](https://github.com/net2share/vaydns/issues/293)) ([32a38b7](https://github.com/net2share/vaydns/commit/32a38b7efe90f5daaa8ea4afcd7411b4ecf9d469))
* **server:** a packet that a filter drops no longer takes other data with it ([#292](https://github.com/net2share/vaydns/issues/292)) ([b457f13](https://github.com/net2share/vaydns/commit/b457f136eb92adcbb1b6f2589c95624d6f1acb1a))
* **server:** a session goes on when its resolver for large responses fails ([#288](https://github.com/net2share/vaydns/issues/288)) ([032e3b5](https://github.com/net2share/vaydns/commit/032e3b555e438a74d78d43b2851b2103c1484149))
* **server:** end all sessions with the server ([#273](https://github.com/net2share/vaydns/issues/273)) ([d3916dd](https://github.com/net2share/vaydns/commit/d3916dd29bb2421c0f231a5583ed451137a91c1d))
* **server:** fast downloads through large resolvers that need TCP ([#289](https://github.com/net2share/vaydns/issues/289)) ([4a4d7da](https://github.com/net2share/vaydns/commit/4a4d7dabcc62342674ded801e4fa04c6ab85ad31))
* **server:** repeated data gets through a filter for bytes with the types a and aaaa as well ([#296](https://github.com/net2share/vaydns/issues/296)) ([4392660](https://github.com/net2share/vaydns/commit/439266063d861f2bc796e2d50e542fa405f31d6f))
* **server:** tell the resolvers of a client apart ([#259](https://github.com/net2share/vaydns/issues/259)) ([bf13c0b](https://github.com/net2share/vaydns/commit/bf13c0b9d6a179757ee9ded3ce6157a667033943))
* transfers with a very large window ([#268](https://github.com/net2share/vaydns/issues/268)) ([97a263c](https://github.com/net2share/vaydns/commit/97a263c74836e82a60f51d11e448820115097b1f))


### Performance Improvements

* **client:** new connections beside uploads open much faster ([#277](https://github.com/net2share/vaydns/issues/277)) ([a0ef8df](https://github.com/net2share/vaydns/commit/a0ef8dfd53cf13b6a475d05488af508edf23f2aa))
* **client:** shorter client IDs where a query has almost no room for data ([#299](https://github.com/net2share/vaydns/issues/299)) ([8f07ed3](https://github.com/net2share/vaydns/commit/8f07ed3f68e36ebf5227d3bdb405b5b6fb739a22))
* **client:** websites open much faster beside downloads and uploads ([#287](https://github.com/net2share/vaydns/issues/287)) ([b12b6e9](https://github.com/net2share/vaydns/commit/b12b6e91fcdf9aaf26f05fa4498526a44585f467))
* **server:** a third less work for each query ([#261](https://github.com/net2share/vaydns/issues/261)) ([761532a](https://github.com/net2share/vaydns/commit/761532aadf28b724ea0be586bd64c12609025eee))
* **server:** send data once instead of again and again ([#285](https://github.com/net2share/vaydns/issues/285)) ([04ff831](https://github.com/net2share/vaydns/commit/04ff8318f2d2c3a81c256cc966002ff1ed3f61d0))
* **server:** shorter line of waiting queries ([#262](https://github.com/net2share/vaydns/issues/262)) ([92eadbb](https://github.com/net2share/vaydns/commit/92eadbbffee74ce29fc6fffa8dd9fead0a169590))
* **server:** small requests no longer wait behind a whole download ([#295](https://github.com/net2share/vaydns/issues/295)) ([d377f40](https://github.com/net2share/vaydns/commit/d377f40afa27d01e5b610ab60d2ddb7726fc695d))

## [0.4.0](https://github.com/net2share/vaydns/compare/v0.3.0...v0.4.0) (2026-12-30)


### Features

* **client:** limit the memory of paused downloads ([#242](https://github.com/net2share/vaydns/issues/242)) ([8716ef7](https://github.com/net2share/vaydns/commit/8716ef75d496c9f7a40759a82dbd59216f273a95))
* **client:** send up to five queries from each UDP port ([#229](https://github.com/net2share/vaydns/issues/229)) ([a22f37a](https://github.com/net2share/vaydns/commit/a22f37a0c17ad97b8f0034c422b725e7e4efdf66))
* container image for ARM ([#232](https://github.com/net2share/vaydns/issues/232)) ([9f9f6b2](https://github.com/net2share/vaydns/commit/9f9f6b2e7b4715122216b920f949221ab765b756))
* mark -clientid-size as deprecated ([#225](https://github.com/net2share/vaydns/issues/225)) ([d3a91ec](https://github.com/net2share/vaydns/commit/d3a91ecf98830385d04c5d01158ed1c9f837b88a))
* mark what goes away in v0.5 as deprecated ([#223](https://github.com/net2share/vaydns/issues/223)) ([b28a070](https://github.com/net2share/vaydns/commit/b28a0702e7024fd577dbe08d6d53881783597899))
* **server:** a Unix socket as the upstream ([#240](https://github.com/net2share/vaydns/issues/240)) ([0d31a2b](https://github.com/net2share/vaydns/commit/0d31a2b902278546a59490e479026f5c2f92fb97))
* **server:** several domains, and changes without a restart ([#236](https://github.com/net2share/vaydns/issues/236)) ([ab74473](https://github.com/net2share/vaydns/commit/ab74473ca17873b1903993b6497c4d217cc3dfa3))
* signed build records for the release files ([#235](https://github.com/net2share/vaydns/issues/235)) ([805d870](https://github.com/net2share/vaydns/commit/805d8702e9558a01be218afc5245bea638ca80d1))
* the server answers every record type ([#244](https://github.com/net2share/vaydns/issues/244)) ([517ff4d](https://github.com/net2share/vaydns/commit/517ff4d4eb10a4c41be081c52876dd6f68d048bd))
* three more record types, private, https and ptr ([#238](https://github.com/net2share/vaydns/issues/238)) ([b4e81a0](https://github.com/net2share/vaydns/commit/b4e81a0966bc97f10c69b6af25e9ae6f1a9deed3))
* warn when -clientid-size is used ([#226](https://github.com/net2share/vaydns/issues/226)) ([4a7a8df](https://github.com/net2share/vaydns/commit/4a7a8df1cb5dd385abe92c540edb77caed0dff31))


### Bug Fixes

* **client:** keep the rate limit of -rps, also after an outage ([#249](https://github.com/net2share/vaydns/issues/249)) ([bf40cc8](https://github.com/net2share/vaydns/commit/bf40cc830c16435b6235248343135ed6d15101ea))
* **client:** limit the size of answers and of log lines ([#221](https://github.com/net2share/vaydns/issues/221)) ([2ffc835](https://github.com/net2share/vaydns/commit/2ffc83557de8a8dabb5088081ae3cd6568152934))
* **client:** wait longer for a new connection beside uploads ([#241](https://github.com/net2share/vaydns/issues/241)) ([71161c0](https://github.com/net2share/vaydns/commit/71161c0ecdd65b476aa60aba60efe1d2cef6d97c))
* do not send data that has changed after Write has ended ([#231](https://github.com/net2share/vaydns/issues/231)) ([169d6c6](https://github.com/net2share/vaydns/commit/169d6c6326e08b56bff77d3f7e9bc371e4527e8b))
* make the client's log quieter, and accept -keepalive 0 on the server ([#239](https://github.com/net2share/vaydns/issues/239)) ([f4d2261](https://github.com/net2share/vaydns/commit/f4d2261b0beb62e6b29ab2531e2b6062a0d5f4b1))
* **server:** a packet that is lost several times no longer stops a download for seconds ([#248](https://github.com/net2share/vaydns/issues/248)) ([c1b76af](https://github.com/net2share/vaydns/commit/c1b76afc830409e9689d1af4d4b8eeb3a3dddfca))
* **server:** keep a record type that has delivered data ([#251](https://github.com/net2share/vaydns/issues/251)) ([bd9db2d](https://github.com/net2share/vaydns/commit/bd9db2d5ea0ed50913172ed02c5a87fd2450b889))
* **server:** limit the streams of a session, and point out a readable key file ([#224](https://github.com/net2share/vaydns/issues/224)) ([b87c57a](https://github.com/net2share/vaydns/commit/b87c57ae1f13595162873074db8007cdc1ca5d61))
* **server:** no long line of queries when the server is overloaded ([#256](https://github.com/net2share/vaydns/issues/256)) ([745cd51](https://github.com/net2share/vaydns/commit/745cd51a29aeff958cdf06a1e0d5a6c0a8004f41))


### Performance Improvements

* **client:** faster downloads, and small requests no longer wait behind them ([#250](https://github.com/net2share/vaydns/issues/250)) ([243283b](https://github.com/net2share/vaydns/commit/243283b9fba48f91298de5ae150fcf963ee8a8d0))
* **client:** new connections no longer wait behind uploads ([#245](https://github.com/net2share/vaydns/issues/245)) ([d3862cb](https://github.com/net2share/vaydns/commit/d3862cbffc8b7e5220dd9245780ba8848507f343))
* **server:** less work for each query on a busy server ([#257](https://github.com/net2share/vaydns/issues/257)) ([cce8cc9](https://github.com/net2share/vaydns/commit/cce8cc9da237b31261c199a5dfb2dc5b053fc2f5))
* **server:** lose fewer queries when many arrive at once ([#237](https://github.com/net2share/vaydns/issues/237)) ([ca6e79e](https://github.com/net2share/vaydns/commit/ca6e79ef108e0bf95c321142503127488c64474e))

## [0.3.0](https://github.com/net2share/vaydns/compare/v0.2.9...v0.3.0) (2026-12-29)


### ⚠ BREAKING CHANGES

* **client:** A program that uses the library with DoT or DoH and sets no TLS fingerprint now looks like a browser, as `vaydns-client` always has, and not like a Go program. DoH then no longer uses `http.DefaultTransport`, so neither the proxy from `HTTPS_PROXY` nor a `DialContext` or CAs that you set there. `Resolver.Fingerprints = "none"` or an own `RoundTripper` brings them back; `"none"` also brings back Go's own TLS.
* Client IDs have 4 bytes by default now, instead of 2, so that two users of a server hardly ever get the same one. Old and new versions still work together without a setting. On a server with many users, set `-clientid-size 4` when all clients are updated. Programs that use the library should leave `ClientIDSize` and `MaxQnameLen` at 0.
* The container no longer runs as root. Give existing key files to the new user once (`docker run --rm --user 0 -v vaydns-keys:/keys ghcr.io/net2share/vaydns chown -R 65532:65532 /keys`), or run it with `--user 0`. Write new keys to `/keys` or another directory that the user can write to. Images built `FROM` this one need `USER 0` before `apk add`. `--security-opt no-new-privileges` can block port 53, see the README.
* **server:** do not overwrite key files ([#124](https://github.com/net2share/vaydns/issues/124))
* **deps:** update the Go libraries, building needs Go 1.27 or later ([#118](https://github.com/net2share/vaydns/issues/118))
* Tunnels with `-record-type a` or `aaaa` need this version on both sides. Other record types are not affected.

### Features

* **client:** ask resolvers over TCP ([#154](https://github.com/net2share/vaydns/issues/154)) ([60c29ef](https://github.com/net2share/vaydns/commit/60c29efbfecb1ed98c0d6b0a935d35cfbfd969c8))
* **client:** check the settings in the library and look like a browser by default ([#150](https://github.com/net2share/vaydns/issues/150)) ([bec20cd](https://github.com/net2share/vaydns/commit/bec20cd2f607cfd4a30135ea8b0de46494d2484d))
* **client:** Connect, Dial and Serve ([#165](https://github.com/net2share/vaydns/issues/165)) ([53e4ed7](https://github.com/net2share/vaydns/commit/53e4ed7473d68de13916983f50f2e16d9e3d619a))
* **client:** find out which client ID size the server uses ([#168](https://github.com/net2share/vaydns/issues/168)) ([8c633ad](https://github.com/net2share/vaydns/commit/8c633ad3295d3469bcf3b468c27d33e55374f650))
* **client:** let programs open or protect the connections to the resolver ([#151](https://github.com/net2share/vaydns/issues/151)) ([34504ed](https://github.com/net2share/vaydns/commit/34504ed4c6c0664ec749d83e04457d968ca2e432))
* **client:** Reset for a changed network ([#177](https://github.com/net2share/vaydns/issues/177)) ([9104b58](https://github.com/net2share/vaydns/commit/9104b58b209c6ba24890f50d7b469cc34a1513b7))
* **client:** send several queries from one UDP socket ([#135](https://github.com/net2share/vaydns/issues/135)) ([fc40ec1](https://github.com/net2share/vaydns/commit/fc40ec1396faa5bc0eeb8b677db9567b5cb0b27f))
* **client:** try another TLS fingerprint after a failed handshake ([#121](https://github.com/net2share/vaydns/issues/121)) ([d9ffc5d](https://github.com/net2share/vaydns/commit/d9ffc5d17f7cce8fb4d3bf7e18fcffa7633b8049))
* **client:** use the TLS fingerprints of newer browsers ([#125](https://github.com/net2share/vaydns/issues/125)) ([564e609](https://github.com/net2share/vaydns/commit/564e609e8f03752c5c0cc0538fff21b8fdccc1ae))
* release files for MIPS routers and Windows on ARM ([#156](https://github.com/net2share/vaydns/issues/156)) ([b5baeee](https://github.com/net2share/vaydns/commit/b5baeeef1491572f6951640fbd28b7ffd75d6c75))
* **server:** accept client IDs of 2 and 4 bytes ([#159](https://github.com/net2share/vaydns/issues/159)) ([8154ea4](https://github.com/net2share/vaydns/commit/8154ea4003638691ebde887d807152e32eb17574))
* **server:** answer DNS over TCP ([#132](https://github.com/net2share/vaydns/issues/132)) ([e1d5fe4](https://github.com/net2share/vaydns/commit/e1d5fe417f122c47cefad7b78cd13ffd5785acd7))
* use 4-byte client IDs by default ([#144](https://github.com/net2share/vaydns/issues/144)) ([f815495](https://github.com/net2share/vaydns/commit/f8154955c5eb5b607e1e18b8ff637a6d3ceb6ee9))


### Bug Fixes

* **build:** build with Go 1.27, macOS binaries need macOS 13 or later ([#93](https://github.com/net2share/vaydns/issues/93)) ([c57e847](https://github.com/net2share/vaydns/commit/c57e847eeb27a3c1666410003f7a108c978c88c9))
* check the length of KCP segments ([#146](https://github.com/net2share/vaydns/issues/146)) ([ed34409](https://github.com/net2share/vaydns/commit/ed344090483a8b6d81f66150681b84bc8bf0065a))
* **client:** accept answers from another address with -udp-shared-socket ([#88](https://github.com/net2share/vaydns/issues/88)) ([da564a7](https://github.com/net2share/vaydns/commit/da564a78e05bca498a2d238c207c1c1cc249273b))
* **client:** begin a new session when a packet never gets through ([#200](https://github.com/net2share/vaydns/issues/200)) ([1781f23](https://github.com/net2share/vaydns/commit/1781f235ca177be47cd53b5d83444e6827a7ccce))
* **client:** close old connections and keep to pauses when connecting again ([#149](https://github.com/net2share/vaydns/issues/149)) ([c83e98e](https://github.com/net2share/vaydns/commit/c83e98e7ad4e3349fbe991924b2eab458cabc000))
* **client:** connect to Knot Resolver over DoT ([#163](https://github.com/net2share/vaydns/issues/163)) ([0142d1a](https://github.com/net2share/vaydns/commit/0142d1afbaf2233a386b83b9da995ec81a1ca768))
* **client:** cope with a clock that stands still, as on Windows ([#164](https://github.com/net2share/vaydns/issues/164)) ([99ec926](https://github.com/net2share/vaydns/commit/99ec926ce0e810e2345aac98575dc1250525cfb4))
* **client:** do not follow a DoH redirect from https to http ([#129](https://github.com/net2share/vaydns/issues/129)) ([33723c4](https://github.com/net2share/vaydns/commit/33723c4124ae0122675acc556f084891ae86d97c))
* **client:** do not lose an answer that comes at once ([#173](https://github.com/net2share/vaydns/issues/173)) ([2397aaf](https://github.com/net2share/vaydns/commit/2397aaf157d2a286c51bd5e166d63909903a02d8))
* **client:** do not rest when a connection has just begun ([#187](https://github.com/net2share/vaydns/issues/187)) ([5df0d01](https://github.com/net2share/vaydns/commit/5df0d01b28a553185948df6e68b1bf4594222b9c))
* **client:** don't block forever with -rps below 1 ([#90](https://github.com/net2share/vaydns/issues/90)) ([6aa6b77](https://github.com/net2share/vaydns/commit/6aa6b774a7cd0a905d862d343d4bdda5e4be8c3f))
* **client:** give streams addresses and standard errors ([#147](https://github.com/net2share/vaydns/issues/147)) ([24c46bc](https://github.com/net2share/vaydns/commit/24c46bcdcea8a7432781d6b1bf7d931db806b2ab))
* **client:** go on when connecting over TCP or DoT hangs, or a full connection stops ([#206](https://github.com/net2share/vaydns/issues/206)) ([92e1a50](https://github.com/net2share/vaydns/commit/92e1a50280d5c67721681dcb6bcede0d9ebe1463))
* **client:** keep connections working while others are paused ([#103](https://github.com/net2share/vaydns/issues/103)) ([69cebc2](https://github.com/net2share/vaydns/commit/69cebc23addabccc5bad4cc71db7b06d5045f73d))
* **client:** keep DoH fast with forged answers and after Reset ([#216](https://github.com/net2share/vaydns/issues/216)) ([c183232](https://github.com/net2share/vaydns/commit/c18323294fd2581510c318ecdd7233ad985cc553))
* **client:** keep open connections in short outages ([#196](https://github.com/net2share/vaydns/issues/196)) ([268be27](https://github.com/net2share/vaydns/commit/268be27cd67ffb101490544ef0305343ccbd5625))
* **client:** keep running with too many open files ([#97](https://github.com/net2share/vaydns/issues/97)) ([48fc88a](https://github.com/net2share/vaydns/commit/48fc88ab1dc09aa7a8e7e7856b134ed1c42cd4c1))
* **client:** keep slow sessions and leave dead ones sooner ([#141](https://github.com/net2share/vaydns/issues/141)) ([ec55d64](https://github.com/net2share/vaydns/commit/ec55d64accbb611d17ace1b56d57b65b54188fac))
* **client:** keep the TLS fingerprint when there is a system proxy ([#120](https://github.com/net2share/vaydns/issues/120)) ([16ac096](https://github.com/net2share/vaydns/commit/16ac096e2a81241917cac692426cc3b894e8cce1))
* **client:** keep waiting for the real answer after a forged one ([#127](https://github.com/net2share/vaydns/issues/127)) ([22517d8](https://github.com/net2share/vaydns/commit/22517d8c432ea5ea486022a14adf61965fd12685))
* **client:** let Close stop ListenAndServe ([#137](https://github.com/net2share/vaydns/issues/137)) ([5782d66](https://github.com/net2share/vaydns/commit/5782d66b79b6fe55945cd40043f553da39e8b352))
* **client:** let several goroutines write to one stream ([#170](https://github.com/net2share/vaydns/issues/170)) ([0718732](https://github.com/net2share/vaydns/commit/0718732f34756ecb06b26ab40d8a3fdc83e5cf6c))
* **client:** limit the time for the TLS handshake with DoT and DoH resolvers ([#91](https://github.com/net2share/vaydns/issues/91)) ([3696de0](https://github.com/net2share/vaydns/commit/3696de0e2ceb9fbb27b420cbc76255bac343e45f))
* **client:** log a session as ready only after the handshake ([#131](https://github.com/net2share/vaydns/issues/131)) ([9350939](https://github.com/net2share/vaydns/commit/935093907eba0cdc7aa80a4d40328e3317bda98f))
* **client:** make DoH faster ([#116](https://github.com/net2share/vaydns/issues/116)) ([f73ff21](https://github.com/net2share/vaydns/commit/f73ff21b0bd6fb0343af209831929e00611799c4))
* **client:** make the `random` TLS fingerprint work with more handshakes ([#105](https://github.com/net2share/vaydns/issues/105)) ([e4f615c](https://github.com/net2share/vaydns/commit/e4f615c7f5a5c4972ab055d243b5ab3658a2276c))
* **client:** notice a waiting program after another one has given up ([#160](https://github.com/net2share/vaydns/issues/160)) ([c135a50](https://github.com/net2share/vaydns/commit/c135a502d23fcf1d065de74c8757258a63651c80))
* **client:** notice closed DoT connections and keep reconnecting ([#92](https://github.com/net2share/vaydns/issues/92)) ([dd73a18](https://github.com/net2share/vaydns/commit/dd73a18115f8de1f08460ea3ca6be17ea25a5408))
* **client:** read answers of more than 4096 bytes ([#212](https://github.com/net2share/vaydns/issues/212)) ([ad81df2](https://github.com/net2share/vaydns/commit/ad81df2995817f22de02366c891d82348901dd72))
* **client:** reconnect sooner when a program is waiting ([#142](https://github.com/net2share/vaydns/issues/142)) ([a1d5a2f](https://github.com/net2share/vaydns/commit/a1d5a2ff7ee2be1fa7d86b4c136ed10af8958228))
* **client:** recover after a network loss ([#123](https://github.com/net2share/vaydns/issues/123)) ([3462e2f](https://github.com/net2share/vaydns/commit/3462e2ff64eee5abd4a1b7b02d733c3a5e803a2a))
* **client:** replace dead DoH connections sooner ([#175](https://github.com/net2share/vaydns/issues/175)) ([41b14d1](https://github.com/net2share/vaydns/commit/41b14d104d02440a4b91f9305eca9baedb1c26b6))
* **client:** report settings that can never work at start ([#94](https://github.com/net2share/vaydns/issues/94)) ([c8729b7](https://github.com/net2share/vaydns/commit/c8729b7b0baf49ca36b50a37e82e4d3eaabd2c44))
* **client:** return errors from setup steps called out of order ([#96](https://github.com/net2share/vaydns/issues/96)) ([3acda44](https://github.com/net2share/vaydns/commit/3acda4426e6a96dffd492e265422165fa1e9aac9))
* **client:** say what to do with resolvers that take only short names ([#181](https://github.com/net2share/vaydns/issues/181)) ([00b888d](https://github.com/net2share/vaydns/commit/00b888d83fd8486b998fb3a0d43777299b4e96b9))
* **client:** use DNS answers that arrive late ([#110](https://github.com/net2share/vaydns/issues/110)) ([00782e2](https://github.com/net2share/vaydns/commit/00782e2731d3f259aa22305b6c3381207e0d3056))
* **client:** wait longer when a DoH resolver keeps refusing requests ([#152](https://github.com/net2share/vaydns/issues/152)) ([b1fa736](https://github.com/net2share/vaydns/commit/b1fa736da735db55b5d1c905a22749d76287d340))
* connect again soon when the server has lost the session ([#157](https://github.com/net2share/vaydns/issues/157)) ([fdaaa61](https://github.com/net2share/vaydns/commit/fdaaa61906e42804d5a03d23234cc103fff45843))
* **deps:** update brotli to 1.3.0 ([#100](https://github.com/net2share/vaydns/issues/100)) ([8e48916](https://github.com/net2share/vaydns/commit/8e489167479392f4ed782a2d783741ac6cfe3377))
* go on when the handling of a packet fails ([#176](https://github.com/net2share/vaydns/issues/176)) ([98b9158](https://github.com/net2share/vaydns/commit/98b9158690ada65eaee45075e4c4db342e3542bc))
* handle key files more carefully ([#104](https://github.com/net2share/vaydns/issues/104)) ([7007567](https://github.com/net2share/vaydns/commit/7007567f49b50df2efdb511aea7b2ac9ef0e3f3f))
* handle long UDP datagrams on Windows ([#113](https://github.com/net2share/vaydns/issues/113)) ([03ea19b](https://github.com/net2share/vaydns/commit/03ea19bd69ccff9110f120f9047a58cdc0b3b43f))
* keep small requests fast beside downloads ([#117](https://github.com/net2share/vaydns/issues/117)) ([54fff38](https://github.com/net2share/vaydns/commit/54fff381aedfd898d0b53cc24cf951f8d877efff))
* log each connection only at debug level ([#119](https://github.com/net2share/vaydns/issues/119)) ([bc0a044](https://github.com/net2share/vaydns/commit/bc0a044054ffc9fe0590c84556a9c4ecbeb02964))
* log repeated warnings less often ([#140](https://github.com/net2share/vaydns/issues/140)) ([0b92f7a](https://github.com/net2share/vaydns/commit/0b92f7aecad326d0d2b143e5022721d47459fcf5))
* **noise:** release the reader goroutine on close ([#111](https://github.com/net2share/vaydns/issues/111)) ([cd40f08](https://github.com/net2share/vaydns/commit/cd40f088827e2e17312aa12712ea0aabc6d240cc))
* number A and AAAA records so that they work through resolvers ([#115](https://github.com/net2share/vaydns/issues/115)) ([baa1af6](https://github.com/net2share/vaydns/commit/baa1af6b5e2dee66a3d361bf7c2eeea0da2227bd))
* run the container as a normal user, and exit with 0 when stopped ([#126](https://github.com/net2share/vaydns/issues/126)) ([084749a](https://github.com/net2share/vaydns/commit/084749a7f797a67b69ac5c455dd0edc460598c27))
* say what helps when settings do not fit together ([#204](https://github.com/net2share/vaydns/issues/204)) ([88b4835](https://github.com/net2share/vaydns/commit/88b4835683eae7741ff74e2d7eb15727120d1c22))
* **server:** answer queries with an unknown EDNS version correctly ([#172](https://github.com/net2share/vaydns/issues/172)) ([7980140](https://github.com/net2share/vaydns/commit/79801400b59302f934750baaa126d69eb0c1adfc))
* **server:** close sessions and upstream connections that are left behind ([#114](https://github.com/net2share/vaydns/issues/114)) ([73f20a6](https://github.com/net2share/vaydns/commit/73f20a6a0b37b8ead25f2c4610cc12dc329677cb))
* **server:** do not answer queries that come too late ([#192](https://github.com/net2share/vaydns/issues/192)) ([da593af](https://github.com/net2share/vaydns/commit/da593afd4c11242691f46da1f658c57857a162db))
* **server:** do not cut an upload when the client closes first ([#199](https://github.com/net2share/vaydns/issues/199)) ([cb86773](https://github.com/net2share/vaydns/commit/cb8677324a076f9888299b08f57a956443871b4a))
* **server:** do not open sessions for leftover packets ([#139](https://github.com/net2share/vaydns/issues/139)) ([457620e](https://github.com/net2share/vaydns/commit/457620e115fb3a33943be169c6e3730afd5637c9))
* **server:** do not overwrite key files ([#124](https://github.com/net2share/vaydns/issues/124)) ([5ac9dec](https://github.com/net2share/vaydns/commit/5ac9dec47957e03a01ffe0944f3447c40c53f98e))
* **server:** give repeated queries the same answer ([#109](https://github.com/net2share/vaydns/issues/109)) ([47af472](https://github.com/net2share/vaydns/commit/47af4724017953cc48e1f69a4a74fa4a1e794fca))
* **server:** keep connections working while uploads are stalled ([#148](https://github.com/net2share/vaydns/issues/148)) ([0f1225c](https://github.com/net2share/vaydns/commit/0f1225cbf293fb0b881cef0d5aad1cf0045c3815))
* **server:** keep sessions whose data arrives slowly ([#108](https://github.com/net2share/vaydns/issues/108)) ([3060b3b](https://github.com/net2share/vaydns/commit/3060b3b78e0b0301f06ef085ef8c7e1ed1131517))
* **server:** let name-based record types work with small responses ([#106](https://github.com/net2share/vaydns/issues/106)) ([31a9bd6](https://github.com/net2share/vaydns/commit/31a9bd678563f3b7b6b4299e7e6ab71d6ee7d6cf))
* **server:** limit the number of -fallback users at the same time ([#122](https://github.com/net2share/vaydns/issues/122)) ([d9dfc05](https://github.com/net2share/vaydns/commit/d9dfc054abea7f2690d2112b8c80bf1e0524f319))
* **server:** limit the parsing work per packet ([#112](https://github.com/net2share/vaydns/issues/112)) ([0d0ae30](https://github.com/net2share/vaydns/commit/0d0ae30151dfd6950650c2bb808825713e711f71))
* **server:** limit the total size of waiting TCP responses ([#214](https://github.com/net2share/vaydns/issues/214)) ([3bb0013](https://github.com/net2share/vaydns/commit/3bb0013775dbf4b4735713d7104b8b2b6ac5ba59))
* **server:** pause after temporary read errors ([#99](https://github.com/net2share/vaydns/issues/99)) ([24546c5](https://github.com/net2share/vaydns/commit/24546c5376614b4f0b0191af2d73fb60448451a0))
* **server:** refuse a -fallback address that is the server itself ([#130](https://github.com/net2share/vaydns/issues/130)) ([a8807ba](https://github.com/net2share/vaydns/commit/a8807ba737994dedc2603343797e65bd33ecaa2d))
* **server:** report settings that cannot work ([#107](https://github.com/net2share/vaydns/issues/107)) ([5aa2af0](https://github.com/net2share/vaydns/commit/5aa2af09e8f5cae21c1f83e6ca59cfeeadb47505))
* **server:** say what to do when the TCP port is in use ([#213](https://github.com/net2share/vaydns/issues/213)) ([3eb8dc3](https://github.com/net2share/vaydns/commit/3eb8dc3fd7649694ce9405ac221046e504b8533e))
* **server:** warn if the domain is too long for clients ([#188](https://github.com/net2share/vaydns/issues/188)) ([8a42b99](https://github.com/net2share/vaydns/commit/8a42b99ab21250c54a8d20a76d3e48155122285f))
* **server:** work with BIND if it minimises names strictly ([#136](https://github.com/net2share/vaydns/issues/136)) ([42cc2f6](https://github.com/net2share/vaydns/commit/42cc2f63bd115d2fa2e812b4a9caf35c7ff5fb7d))
* **server:** work with strict BIND from the start ([#190](https://github.com/net2share/vaydns/issues/190)) ([35e8bd0](https://github.com/net2share/vaydns/commit/35e8bd070b20ba8078a58daa0c7e00589f488517))
* **server:** write repeated answers differently, so that filters cannot block them for good ([#203](https://github.com/net2share/vaydns/issues/203)) ([806d4bd](https://github.com/net2share/vaydns/commit/806d4bde9b7861d602c3190265d00d8ad3f638dd))
* show cut transfers as errors ([#167](https://github.com/net2share/vaydns/issues/167)) ([3725574](https://github.com/net2share/vaydns/commit/3725574a9503b6c35c6527c2f78e012cfc3d8667))
* show the version of programs from go install ([#208](https://github.com/net2share/vaydns/issues/208)) ([abad6e8](https://github.com/net2share/vaydns/commit/abad6e839d8ecef02d03c7cd2eb0e718cd0d9996))
* use the official kcp-go instead of a fork ([#133](https://github.com/net2share/vaydns/issues/133)) ([9ce1a80](https://github.com/net2share/vaydns/commit/9ce1a80c0b9a1ce314397643175011bfda915dbb))
* write repeated queries differently, so that filters cannot block them for good ([#201](https://github.com/net2share/vaydns/issues/201)) ([eadc70a](https://github.com/net2share/vaydns/commit/eadc70ab8fbaee677c0581ba7dd8cdfcb46fbff9))


### Performance Improvements

* **client:** do not wait longer than necessary for waiting programs ([#166](https://github.com/net2share/vaydns/issues/166)) ([5af1e47](https://github.com/net2share/vaydns/commit/5af1e4797db84de4d43c8dc183e15f64fcc686cc))
* **client:** keep more connections to resolvers that end them by chance ([#207](https://github.com/net2share/vaydns/issues/207)) ([cba50fe](https://github.com/net2share/vaydns/commit/cba50fe075f3cdced44ef12f2ddf5a7ed7198735))
* **client:** keep small requests fast during uploads ([#95](https://github.com/net2share/vaydns/issues/95)) ([8969ed0](https://github.com/net2share/vaydns/commit/8969ed0e2e09bf99d218b2f80586e11025bd8bcc))
* **client:** let idle tunnels rest ([#155](https://github.com/net2share/vaydns/issues/155)) ([206a953](https://github.com/net2share/vaydns/commit/206a953263f8fa65d58b7a5a6387658b2dad603d))
* **client:** use more connections to TCP and DoT resolvers that limit each one ([#193](https://github.com/net2share/vaydns/issues/193)) ([77d6c51](https://github.com/net2share/vaydns/commit/77d6c51f459d54892ad12657f57dae106c6863ca))
* **dns:** build and parse messages faster ([#98](https://github.com/net2share/vaydns/issues/98)) ([e918770](https://github.com/net2share/vaydns/commit/e9187702b6320915f459bbb60b66f926342f4b04))
* need fewer queries for keepalives ([#209](https://github.com/net2share/vaydns/issues/209)) ([41d5047](https://github.com/net2share/vaydns/commit/41d5047869d13a1338cd7976f984fe0aa31a41bd))
* **server:** keep queries of different clients apart ([#134](https://github.com/net2share/vaydns/issues/134)) ([a6d9ab8](https://github.com/net2share/vaydns/commit/a6d9ab85002780a3c8f8f7104d5f4a121f5d4e35))
* **server:** use the whole response with `-mtu 512` or less ([#162](https://github.com/net2share/vaydns/issues/162)) ([93781ce](https://github.com/net2share/vaydns/commit/93781ce03e0127953fdb155b6c28a6a947f046d1))


### Build System

* **deps:** update the Go libraries, building needs Go 1.27 or later ([#118](https://github.com/net2share/vaydns/issues/118)) ([12bb345](https://github.com/net2share/vaydns/commit/12bb34592452eaf00649fb88f088bb7b289cbb35))

## [0.2.9](https://github.com/net2share/vaydns/compare/v0.2.8...v0.2.9) (2026-12-25)


### Bug Fixes

* **server:** keep sessions with the same ClientID apart ([#85](https://github.com/net2share/vaydns/issues/85)) ([ffbcde2](https://github.com/net2share/vaydns/commit/ffbcde2ff4bdec1a39f5c40be728bb4194e61412))

## [0.2.8](https://github.com/net2share/vaydns/compare/v0.2.7...v0.2.8) (2026-04-10)


### Features

* add -v flag for printing version ([#71](https://github.com/net2share/vaydns/issues/71)) ([3533148](https://github.com/net2share/vaydns/commit/35331484bce1b628372dc37accae4e96b507841f))
* add NULL and CAA record type support and fix server EDNS mtu advertisement ([#70](https://github.com/net2share/vaydns/issues/70)) ([8354db2](https://github.com/net2share/vaydns/commit/8354db2a080ce9543594bc4e71592f33e6489d82))

## [0.2.7](https://github.com/net2share/vaydns/compare/v0.2.6...v0.2.7) (2026-04-01)


### Features

* tune session defaults and hide session-check-interval flag ([24bdc6c](https://github.com/net2share/vaydns/commit/24bdc6cc37bdd9a3c91900cf61e477207517cb1f))


### Bug Fixes

* **client:** make max streams unlimited by default ([#63](https://github.com/net2share/vaydns/issues/63)) ([4cc8228](https://github.com/net2share/vaydns/commit/4cc8228190d415cc75a32f59d83f7b77ae2af68b))
* **server:** clarify server accept session/stream warning logs ([#57](https://github.com/net2share/vaydns/issues/57)) ([654b2f1](https://github.com/net2share/vaydns/commit/654b2f1f3dbde6001e19c9f8391436c28e55eca9))

## [0.2.6](https://github.com/net2share/vaydns/compare/v0.2.5...v0.2.6) (2026-03-29)


### Features

* add -queue-overflow flag with drop (default) and block modes ([#55](https://github.com/net2share/vaydns/issues/55)) ([28b139d](https://github.com/net2share/vaydns/commit/28b139d71751db84480bbc911a3f60952a2a0c70))
* make transport queue and KCP window sizes configurable ([#54](https://github.com/net2share/vaydns/issues/54)) ([068f348](https://github.com/net2share/vaydns/commit/068f348527cd7d373beaa5fbdc9d3b98774378cb))


### Bug Fixes

* **client:** propagate fatal send errors to trigger reconnect ([#52](https://github.com/net2share/vaydns/issues/52)) ([79f8b78](https://github.com/net2share/vaydns/commit/79f8b786d170a3b167e67b33dd40e5ffa2f254c0))
* **logging:** default to info and rate-limit forged DNS logs with milestone summaries ([#50](https://github.com/net2share/vaydns/issues/50)) ([a0af00e](https://github.com/net2share/vaydns/commit/a0af00e035e591bd3608fa561311cb55b2725362))
* **server:** add deadline to server-side Noise handshake ([#56](https://github.com/net2share/vaydns/issues/56)) ([607aefe](https://github.com/net2share/vaydns/commit/607aefecf805efb399637de66fd8c26f1a998108))

## [0.2.5](https://github.com/net2share/vaydns/compare/v0.2.4...v0.2.5) (2026-03-29)


### Bug Fixes

* **ci:** filter download-artifact to vaydns-* pattern ([01b38c0](https://github.com/net2share/vaydns/commit/01b38c03ded836a986e50bdc8dddae945d8d178d))
* clean worker shutdown on transport close ([#47](https://github.com/net2share/vaydns/issues/47)) ([13c9317](https://github.com/net2share/vaydns/commit/13c93171643a8c786e9cb7e629f06ce03809906e))
* rebuild transport stack on reconnect ([#44](https://github.com/net2share/vaydns/issues/44)) ([9594ab7](https://github.com/net2share/vaydns/commit/9594ab7d72666cf15e8f81713790c0e455ec432d))


### Performance Improvements

* increase default packet queue size from 128 to 512 ([92bee04](https://github.com/net2share/vaydns/commit/92bee04f3961fa58f3b4991caeb6af0948c88093))

## [0.2.4](https://github.com/net2share/vaydns/compare/v0.2.3...v0.2.4) (2026-03-26)


### Features

* support multiple DNS record types for tunnel data ([#37](https://github.com/net2share/vaydns/issues/37)) ([efdc838](https://github.com/net2share/vaydns/commit/efdc8387a1243c5a7f821ffe6ca6899afda2236a))


### Bug Fixes

* improve connection recovery in censored networks ([#38](https://github.com/net2share/vaydns/issues/38)) ([5a2c442](https://github.com/net2share/vaydns/commit/5a2c442549f9ec542aac2544e1bfb4dd3c013ace))
* lower KCP MTU minimum from 50 to 25 ([3cbb488](https://github.com/net2share/vaydns/commit/3cbb488d02f25920f2176b74279971273363f487))

## [0.2.3](https://github.com/net2share/vaydns/compare/v0.2.2...v0.2.3) (2026-03-26)


### Bug Fixes

* revert per-query UDP deadline reset after forged responses ([2936897](https://github.com/net2share/vaydns/commit/2936897b32df9fa5900ebc1e6109affa052777d5))

## [0.2.2](https://github.com/net2share/vaydns/compare/v0.2.1...v0.2.2) (2026-03-26)


### Bug Fixes

* clarify -udp-shared-socket and -udp-accept-errors behavior ([b0299b6](https://github.com/net2share/vaydns/commit/b0299b620ba379324fdddc4126bb70d19e15924a))

## [0.2.1](https://github.com/net2share/vaydns/compare/v0.2.0...v0.2.1) (2026-03-26)


### Features

* tune default timeouts for censored networks ([579b45c](https://github.com/net2share/vaydns/commit/579b45c27b584ad8e04d820be927288a1dcce148))


### Bug Fixes

* improve MTU too small error message with actionable hints ([051ad56](https://github.com/net2share/vaydns/commit/051ad56f7fc7e1837664a797aba4b00787275cc9))
* reset UDP deadline after forged responses and unify forged logging ([cb63edb](https://github.com/net2share/vaydns/commit/cb63edb24d26ffc53665a93071b03d36d8ae2825))

## [0.2.0](https://github.com/net2share/vaydns/compare/v0.1.2...v0.2.0) (2026-03-22)


### ⚠ BREAKING CHANGES

* Go module path changed. Update imports from www.bamsoftware.com/git/dnstt.git/* to github.com/net2share/vaydns/*

### Features

* extract client library package and rename Go module ([4b28bea](https://github.com/net2share/vaydns/commit/4b28beacf52768ceeda09cbcb42a9422f6cc2075))

## [0.1.2](https://github.com/net2share/vaydns/compare/v0.1.1...v0.1.2) (2026-03-22)


### Features

* add -dnstt-compat flag for wire protocol compatibility ([#16](https://github.com/net2share/vaydns/issues/16)) ([e371e0c](https://github.com/net2share/vaydns/commit/e371e0c163fc72b216a29f76720df1f59ed9eeb7))


### Bug Fixes

* override server timeout defaults in -dnstt-compat mode ([cce9866](https://github.com/net2share/vaydns/commit/cce98664ab2221b8dae315e237dbba5daa73532f))

## [0.1.1](https://github.com/net2share/vaydns/compare/v0.1.0...v0.1.1) (2026-03-20)


### Features

* make timeout and reconnect settings configurable ([#15](https://github.com/net2share/vaydns/issues/15)) ([9648346](https://github.com/net2share/vaydns/commit/96483461a7e6d386fe9fae1bf35818d0a366af2e))
* wire up dialerControl and improve flag descriptions ([e96f92e](https://github.com/net2share/vaydns/commit/e96f92e731cc188670d5b95655bc7673f987a4b5))

## 0.1.0 (2026-03-17)


### ⚠ BREAKING CHANGES

* rewrite wire protocol to reduce per-query overhead

### Features

* add -max-qname-len and -max-num-labels flags for QNAME constraints ([c8c89ff](https://github.com/net2share/vaydns/commit/c8c89ffec94d5135a80ef65f096fcbf2651e434f))
* add -rps flag with token bucket rate limiter ([4bbf1f4](https://github.com/net2share/vaydns/commit/4bbf1f4c9744e86252156eba069af308010495a7))
* add configurable keepalive/timeout and connection recovery ([f7dc1af](https://github.com/net2share/vaydns/commit/f7dc1af167fde62955669a63906e130af18210a8))
* add per-query UDP transport with worker pool and RCODE filtering ([3d09a6d](https://github.com/net2share/vaydns/commit/3d09a6d243320ae2c0fcf1324850437a6630124b))
* convert positional args to named flags (-domain, -listen, -upstream) ([594c97d](https://github.com/net2share/vaydns/commit/594c97d0b3faa6256b46fb95522eb289e0ac7019))
* migrate from stdlib log to logrus for structured logging ([59c11ff](https://github.com/net2share/vaydns/commit/59c11ff6f20ca09439bbe93b1a8d827e160dfc2a))
* rewrite wire protocol to reduce per-query overhead ([1e94362](https://github.com/net2share/vaydns/commit/1e9436289616c5bdbc1177ffca3d34dafae7cb48))
