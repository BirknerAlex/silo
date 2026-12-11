# Changelog

## [0.19.1](https://github.com/BirknerAlex/silo/compare/v0.19.0...v0.19.1) (2026-12-11)


### Bug fixes

* **flatpak:** publish and serve the AppStream catalogue refs ([c2298f4](https://github.com/BirknerAlex/silo/commit/c2298f426c7fd0c17800c0dca2a0a38b9d5bb50b))

## [0.19.0](https://github.com/BirknerAlex/silo/compare/v0.18.0...v0.19.0) (2026-11-27)


### Features

* let admins grant and revoke the admin role on existing users ([779a833](https://github.com/BirknerAlex/silo/commit/779a8332532584bdb128747e7a77346ddffc156b))

## [0.18.0](https://github.com/BirknerAlex/silo/compare/v0.17.0...v0.18.0) (2026-11-18)


### Features

* **ui:** use the silo logo for the console favicon and header ([b0f03f2](https://github.com/BirknerAlex/silo/commit/b0f03f242db96c5a78002032ac91c8ddd0cc676f))


### Documentation

* use the SVG logo in the README and drop the PNG ([76024c4](https://github.com/BirknerAlex/silo/commit/76024c4b75505b5450f5c1489c147c1119511ac4))

## [0.17.0](https://github.com/BirknerAlex/silo/compare/v0.16.0...v0.17.0) (2026-11-03)


### Features

* honour X-Forwarded-For from trusted proxies in the audit log ([aa19830](https://github.com/BirknerAlex/silo/commit/aa19830d76782f4f3523a497c9547f7c528d733b))


### Bug fixes

* **ui:** preselect the row's format when opening a channel ([e0e85c6](https://github.com/BirknerAlex/silo/commit/e0e85c685a6546e541e6d5a9bc6c37326637e739))

## [0.16.0](https://github.com/BirknerAlex/silo/compare/v0.15.0...v0.16.0) (2026-11-03)


### Features

* **server:** web admin console at /admin ([bf7c33c](https://github.com/BirknerAlex/silo/commit/bf7c33cdc1e98f9be03db53a1711e8ed5260ce03))


### Bug fixes

* **core:** verify OIDC ID tokens with a crypto backend enabled ([2da2f9f](https://github.com/BirknerAlex/silo/commit/2da2f9f370693c500e53777855da83b4e5999dac))
* **server:** address review of the admin console ([9aa79aa](https://github.com/BirknerAlex/silo/commit/9aa79aaa2956ef75e478bcf86bfecb5dde9756e4))
* **server:** close the SetRepoMode reservation gap and bound request reads ([9a67fb9](https://github.com/BirknerAlex/silo/commit/9a67fb991d75324826cee4648f9590b37b778106))
* **server:** reuse GetStats audit aggregates between dashboard polls ([729a88c](https://github.com/BirknerAlex/silo/commit/729a88c714b1a55c371eec2f478c883043ba09f6))
* **server:** tighten the OIDC relay and console sign-in handling ([18ddafc](https://github.com/BirknerAlex/silo/commit/18ddafc556bec2883b79963d16265c169334e3cf))
* **ui:** address second batch of console review findings ([3267330](https://github.com/BirknerAlex/silo/commit/3267330daa45685865425f0f4e253f2d99faa477))
* **ui:** keep relative timestamps current on pages that stay open ([2bbac7b](https://github.com/BirknerAlex/silo/commit/2bbac7b0e2c6e411254d6230e32f0a5c67b88625))
* **ui:** retry a stored session after a transient restore failure ([02a8884](https://github.com/BirknerAlex/silo/commit/02a88843b99c2c5aa664c6d52335690367b57430))

## [0.15.0](https://github.com/BirknerAlex/silo/compare/v0.14.0...v0.15.0) (2026-10-04)


### Features

* **flatpak:** collect the objects no ref reaches with a maintenance job ([7280c5b](https://github.com/BirknerAlex/silo/commit/7280c5bd3d4dde3501e6682635d43010890f37ad))
* **flatpak:** serve an OSTree remote from bundles and pushed repositories ([15525f3](https://github.com/BirknerAlex/silo/commit/15525f33660619d183f515b58f67c7bd05e36bc4))


### Bug fixes

* **flatpak:** address review feedback on bundle validation and URLs ([a7a5eb4](https://github.com/BirknerAlex/silo/commit/a7a5eb431ab681347a88a35571660bac4f928d58))

## [0.14.0](https://github.com/BirknerAlex/silo/compare/v0.13.4...v0.14.0) (2026-09-09)


### Features

* **audit:** let a deployment stop auditing what a pull-through captures ([df9d16b](https://github.com/BirknerAlex/silo/commit/df9d16baa3f35ba56919b9b41d612bd1705697c2))
* **upstreams:** route by priority and package-name globs, not by alphabet ([7090b26](https://github.com/BirknerAlex/silo/commit/7090b2606af6a4bd2d269875179f6f661f300228))


### Bug fixes

* **http:** report a database outage during authentication as 503, not 401 ([5efe726](https://github.com/BirknerAlex/silo/commit/5efe726cdb7e94e5b53280bf98e6435832473128))
* **npm:** drop an upstream's cached index after a lazy per-name sync ([7874fdd](https://github.com/BirknerAlex/silo/commit/7874fdd088efcda2f9428aedddecf6b1044658d9))
* **npm:** resolve a tarball-first miss in one pass over its lookups ([c70674b](https://github.com/BirknerAlex/silo/commit/c70674ba5785f3a68ecd24ddf200a81cdd5d99d3))
* **publish:** render an index on the transaction's own connection, not a second pooled one ([7288647](https://github.com/BirknerAlex/silo/commit/7288647132b002bb6565cba1e62ded0c155ef480))
* **pull-through:** only load one package name's upstream rows when regenerating an npm index ([6cff5ab](https://github.com/BirknerAlex/silo/commit/6cff5ab2e63955b69636930e4cac5e5293cd63a1))
* **pull-through:** resolve an npm tarball miss by package name, not by filename alone ([909ee39](https://github.com/BirknerAlex/silo/commit/909ee39b232e09eb82147b8486065e972edcf133))


### Performance

* **upstreams:** upsert synced upstream packages in batched statements ([d8ff9d9](https://github.com/BirknerAlex/silo/commit/d8ff9d97a62160b77e950ba1edfd9236db2cd907))

## [0.13.4](https://github.com/BirknerAlex/silo/compare/v0.13.3...v0.13.4) (2026-09-08)


### Bug fixes

* **ci:** share one image tag between the two e2e silo services ([92dfa5f](https://github.com/BirknerAlex/silo/commit/92dfa5f42bc7f68a083b26a2dcb9d730eb909b9d))
* **pull-through:** avoid a redundant index regeneration in npm's tarball-first lazy sync ([470e995](https://github.com/BirknerAlex/silo/commit/470e9954f1d64b832b1781faba90374c7bd409ba))

## [0.13.3](https://github.com/BirknerAlex/silo/compare/v0.13.2...v0.13.3) (2026-09-08)


### Bug fixes

* **pull-through:** lazily sync npm's index from the tarball route too, not just the packument route ([4cdd0df](https://github.com/BirknerAlex/silo/commit/4cdd0df5c78bd021d4b1776221ad17dc07af39f1))

## [0.13.2](https://github.com/BirknerAlex/silo/compare/v0.13.1...v0.13.2) (2026-09-07)


### Bug fixes

* **pull-through:** surface a transient npm upstream failure as a retryable 502, not a permanent 404 ([98d5138](https://github.com/BirknerAlex/silo/commit/98d51386166464c2658b881fe9eef7662595dcf6))

## [0.13.1](https://github.com/BirknerAlex/silo/compare/v0.13.0...v0.13.1) (2026-09-07)


### Bug fixes

* **pull-through:** try every configured upstream, not just the first by name ([5229a76](https://github.com/BirknerAlex/silo/commit/5229a76058917437f8c7bfdf0b05d2ea7caabdbf))

## [0.13.0](https://github.com/BirknerAlex/silo/compare/v0.12.1...v0.13.0) (2026-09-07)


### Features

* **chart:** support upstream_secret in config.yaml ([c3d9de5](https://github.com/BirknerAlex/silo/commit/c3d9de57ab3d4207f298976a86d85110717b3ada))

## [0.12.1](https://github.com/BirknerAlex/silo/compare/v0.12.0...v0.12.1) (2026-09-07)


### Bug fixes

* **pacman:** dedupe repo database to one entry per package name ([a6b8cc9](https://github.com/BirknerAlex/silo/commit/a6b8cc96eb2c20ff0359a00f5520fb0261f87997))

## [0.12.0](https://github.com/BirknerAlex/silo/compare/v0.11.0...v0.12.0) (2026-09-06)


### Features

* **actions:** add reusable publish action for silo CLI ([580ab40](https://github.com/BirknerAlex/silo/commit/580ab405118d91a6deaa562c8c955ef38bec4583))


### Bug fixes

* **server:** adapt to axum 0.8's path syntax and extractor changes ([0d9236b](https://github.com/BirknerAlex/silo/commit/0d9236b94c05ed5c53dfd5ea447a47b7ef9119c5))
* update rand 0.10 call sites ([921bf7f](https://github.com/BirknerAlex/silo/commit/921bf7fa7a5c2895575283d0f203dedd7c54f5ea))

## [0.11.0](https://github.com/BirknerAlex/silo/compare/v0.10.0...v0.11.0) (2026-09-02)


### Features

* **repo:** add pull-through cache upstreams for all five formats ([7dad39a](https://github.com/BirknerAlex/silo/commit/7dad39a7b095a222777671b7075129318a2035e1))

## [0.10.0](https://github.com/BirknerAlex/silo/compare/v0.9.0...v0.10.0) (2026-09-01)


### Features

* **release:** publish deb/rpm/apk/pacman packages of the CLI via nfpm ([84ded33](https://github.com/BirknerAlex/silo/commit/84ded33cb305522c558ed558452f6dd7a85a3119))

## [0.9.0](https://github.com/BirknerAlex/silo/compare/v0.8.0...v0.9.0) (2026-09-01)


### Features

* **repo:** add `repo create`/`repo delete` commands ([3900ef3](https://github.com/BirknerAlex/silo/commit/3900ef3f6c7a5ca5bee38b1736baca8a843853b1))

## [0.8.0](https://github.com/BirknerAlex/silo/compare/v0.7.1...v0.8.0) (2026-08-31)


### Features

* **deb:** add apt/.deb package format support ([#41](https://github.com/BirknerAlex/silo/issues/41)) ([09a587c](https://github.com/BirknerAlex/silo/commit/09a587c694ff44dacaac36d25f41f3b52a02cd40))


### Bug fixes

* **metrics:** count package downloads in silo_http_requests_total ([cbc3e6b](https://github.com/BirknerAlex/silo/commit/cbc3e6ba200c6e509e0e576b7781c36dc9893b77))

## [0.7.1](https://github.com/BirknerAlex/silo/compare/v0.7.0...v0.7.1) (2026-08-31)


### Bug fixes

* **deps:** bump jsonwebtoken to 11 to address type confusion advisory ([5829023](https://github.com/BirknerAlex/silo/commit/582902304cc88f0e1947e88a1bad81d76031a2aa))
* **helm:** expose config.prune / config.jobs via structured values ([aed691c](https://github.com/BirknerAlex/silo/commit/aed691c1ecfa7de35bbafcf738c98fc1e8f1d27c)), closes [#30](https://github.com/BirknerAlex/silo/issues/30)
* **security:** close privilege-escalation and disclosure paths found in an audit ([051f3e3](https://github.com/BirknerAlex/silo/commit/051f3e31e7001086fe9758007b2c61536a08852c))

## [0.7.0](https://github.com/BirknerAlex/silo/compare/v0.6.0...v0.7.0) (2026-08-30)


### Features

* **prune:** add retention-based package pruning ([3705ee1](https://github.com/BirknerAlex/silo/commit/3705ee156633393fb144a7ad31e8511d2703f65b))


### Bug fixes

* **prune:** enforce repo scope on prune admin RPCs, fix stale scheduler clock ([e59dd2a](https://github.com/BirknerAlex/silo/commit/e59dd2adcce8f478e535e055b822e0ee616e837e))

## [0.6.0](https://github.com/BirknerAlex/silo/compare/v0.5.3...v0.6.0) (2026-08-30)


### Features

* **npm:** support npm publish/yarn publish over HTTP ([fda474f](https://github.com/BirknerAlex/silo/commit/fda474f4d4d81b32500d80a3cc8621e51ef22d58))
* **pacman:** add Arch Linux pacman repo support ([3e95dfa](https://github.com/BirknerAlex/silo/commit/3e95dfa9e7dc8d8b95b7f4d09c5127ab58654911))
* **repos:** replace global anonymous-read with per-repo public/private mode ([f4e33b4](https://github.com/BirknerAlex/silo/commit/f4e33b46c32efb4a21b37488ccebe8651b82dead))

## [0.5.3](https://github.com/BirknerAlex/silo/compare/v0.5.2...v0.5.3) (2026-08-28)


### Bug fixes

* **cli:** support real TLS for https:// server addresses ([36a7275](https://github.com/BirknerAlex/silo/commit/36a72751ba1e12713a13cbba5772c44d30419ad0))

## [0.5.2](https://github.com/BirknerAlex/silo/compare/v0.5.1...v0.5.2) (2026-08-28)


### Bug fixes

* **ci:** scope release artifact download to silo-* binaries ([4cbc4a3](https://github.com/BirknerAlex/silo/commit/4cbc4a30dc67fe273e7f995fd2278743e5663adb))

## [0.5.1](https://github.com/BirknerAlex/silo/compare/v0.5.0...v0.5.1) (2026-08-28)


### Bug fixes

* **docker:** ensure copied binaries are executable ([e745eeb](https://github.com/BirknerAlex/silo/commit/e745eebac19a00e20ff5f115871c65cbe067abaf))

## [0.5.0](https://github.com/BirknerAlex/silo/compare/v0.4.2...v0.5.0) (2026-08-28)


### Features

* **server:** serve gRPC and HTTP on one port ([0ef6663](https://github.com/BirknerAlex/silo/commit/0ef6663bee151ecf79515397c525e6612b8233a6))


### Bug fixes

* **ci:** build release image binaries natively instead of under QEMU ([980296e](https://github.com/BirknerAlex/silo/commit/980296eb4b94e8a21b19645f100ae064ce4461c7))

## [0.4.2](https://github.com/BirknerAlex/silo/compare/v0.4.1...v0.4.2) (2026-08-28)


### Bug fixes

* **chart:** default image.repository to the real Docker Hub org ([bfcce74](https://github.com/BirknerAlex/silo/commit/bfcce74c48ca677c12564f6ca9ad379a05357f21))

## [0.4.1](https://github.com/BirknerAlex/silo/compare/v0.4.0...v0.4.1) (2026-08-28)


### Bug fixes

* **ci:** tag the released image with its version, not just latest ([614c6a5](https://github.com/BirknerAlex/silo/commit/614c6a5629f106b7fdba2a89830e24debcde44ec))

## [0.4.0](https://github.com/BirknerAlex/silo/compare/v0.3.0...v0.4.0) (2026-08-27)


### Features

* **ci:** build a Windows CLI binary and fix the release dispatch ([41ecb7c](https://github.com/BirknerAlex/silo/commit/41ecb7c777df6c6e2357fce65252e541328fc13d))


### Bug fixes

* **ci:** use a real Unix epoch for SOURCE_DATE_EPOCH ([ee2357c](https://github.com/BirknerAlex/silo/commit/ee2357cf8047dc95fd86e46dc9be77719ce35469))


### Documentation

* **ci:** correct the release-please strategy comment ([0c0ac73](https://github.com/BirknerAlex/silo/commit/0c0ac7383af1309dfdfb8f5fcda73469922c35f5))

## [0.3.0](https://github.com/BirknerAlex/silo/compare/v0.2.0...v0.3.0) (2026-08-27)


### Features

* Silo — a self-hosted RPM, APK and npm registry ([c6b4c8f](https://github.com/BirknerAlex/silo/commit/c6b4c8f0623c06541b4c570534258687127c0ba3))
