# Changelog

## [0.2.10](https://github.com/net2share/vaydns/compare/v0.2.9...v0.2.10) (2026-12-26)


### Bug Fixes

* **build:** build with Go 1.27, macOS binaries need macOS 13 or later ([#93](https://github.com/net2share/vaydns/issues/93)) ([c57e847](https://github.com/net2share/vaydns/commit/c57e847eeb27a3c1666410003f7a108c978c88c9))
* **client:** accept answers from another address with -udp-shared-socket ([#88](https://github.com/net2share/vaydns/issues/88)) ([da564a7](https://github.com/net2share/vaydns/commit/da564a78e05bca498a2d238c207c1c1cc249273b))
* **client:** don't block forever with -rps below 1 ([#90](https://github.com/net2share/vaydns/issues/90)) ([6aa6b77](https://github.com/net2share/vaydns/commit/6aa6b774a7cd0a905d862d343d4bdda5e4be8c3f))
* **client:** keep connections working while others are paused ([#103](https://github.com/net2share/vaydns/issues/103)) ([69cebc2](https://github.com/net2share/vaydns/commit/69cebc23addabccc5bad4cc71db7b06d5045f73d))
* **client:** keep running with too many open files ([#97](https://github.com/net2share/vaydns/issues/97)) ([48fc88a](https://github.com/net2share/vaydns/commit/48fc88ab1dc09aa7a8e7e7856b134ed1c42cd4c1))
* **client:** limit the time for the TLS handshake with DoT and DoH resolvers ([#91](https://github.com/net2share/vaydns/issues/91)) ([3696de0](https://github.com/net2share/vaydns/commit/3696de0e2ceb9fbb27b420cbc76255bac343e45f))
* **client:** make the `random` TLS fingerprint work with more handshakes ([#105](https://github.com/net2share/vaydns/issues/105)) ([e4f615c](https://github.com/net2share/vaydns/commit/e4f615c7f5a5c4972ab055d243b5ab3658a2276c))
* **client:** notice closed DoT connections and keep reconnecting ([#92](https://github.com/net2share/vaydns/issues/92)) ([dd73a18](https://github.com/net2share/vaydns/commit/dd73a18115f8de1f08460ea3ca6be17ea25a5408))
* **client:** report settings that can never work at start ([#94](https://github.com/net2share/vaydns/issues/94)) ([c8729b7](https://github.com/net2share/vaydns/commit/c8729b7b0baf49ca36b50a37e82e4d3eaabd2c44))
* **client:** return errors from setup steps called out of order ([#96](https://github.com/net2share/vaydns/issues/96)) ([3acda44](https://github.com/net2share/vaydns/commit/3acda4426e6a96dffd492e265422165fa1e9aac9))
* **deps:** update brotli to 1.3.0 ([#100](https://github.com/net2share/vaydns/issues/100)) ([8e48916](https://github.com/net2share/vaydns/commit/8e489167479392f4ed782a2d783741ac6cfe3377))
* handle key files more carefully ([#104](https://github.com/net2share/vaydns/issues/104)) ([7007567](https://github.com/net2share/vaydns/commit/7007567f49b50df2efdb511aea7b2ac9ef0e3f3f))
* **server:** give repeated queries the same answer ([#109](https://github.com/net2share/vaydns/issues/109)) ([47af472](https://github.com/net2share/vaydns/commit/47af4724017953cc48e1f69a4a74fa4a1e794fca))
* **server:** keep sessions whose data arrives slowly ([#108](https://github.com/net2share/vaydns/issues/108)) ([3060b3b](https://github.com/net2share/vaydns/commit/3060b3b78e0b0301f06ef085ef8c7e1ed1131517))
* **server:** let name-based record types work with small responses ([#106](https://github.com/net2share/vaydns/issues/106)) ([31a9bd6](https://github.com/net2share/vaydns/commit/31a9bd678563f3b7b6b4299e7e6ab71d6ee7d6cf))
* **server:** pause after temporary read errors ([#99](https://github.com/net2share/vaydns/issues/99)) ([24546c5](https://github.com/net2share/vaydns/commit/24546c5376614b4f0b0191af2d73fb60448451a0))
* **server:** report settings that cannot work ([#107](https://github.com/net2share/vaydns/issues/107)) ([5aa2af0](https://github.com/net2share/vaydns/commit/5aa2af09e8f5cae21c1f83e6ca59cfeeadb47505))


### Performance Improvements

* **client:** keep small requests fast during uploads ([#95](https://github.com/net2share/vaydns/issues/95)) ([8969ed0](https://github.com/net2share/vaydns/commit/8969ed0e2e09bf99d218b2f80586e11025bd8bcc))
* **dns:** build and parse messages faster ([#98](https://github.com/net2share/vaydns/issues/98)) ([e918770](https://github.com/net2share/vaydns/commit/e9187702b6320915f459bbb60b66f926342f4b04))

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
