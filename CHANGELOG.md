# Changelog

## [1.12.0](https://github.com/Einlanzerous/signet/compare/v1.11.0...v1.12.0) (2026-11-29)


### Features

* **delete:** signet delete erases a secret nothing still delivers (SGNT-39) ([#61](https://github.com/Einlanzerous/signet/issues/61)) ([e50958e](https://github.com/Einlanzerous/signet/commit/e50958eeebe412cacc7fd401c188565b2727d00d))
* **target:** rm-key drops a key from a file or rendered target (SGNT-39) ([#60](https://github.com/Einlanzerous/signet/issues/60)) ([abe46cd](https://github.com/Einlanzerous/signet/commit/abe46cd9a8a82c2a1501b938dffa6dae14d498d3))

## [1.11.0](https://github.com/Einlanzerous/signet/compare/v1.10.0...v1.11.0) (2026-11-27)


### Features

* **cli:** set or clear a secret's expiry without its value (SGNT-53) ([#59](https://github.com/Einlanzerous/signet/issues/59)) ([74197f4](https://github.com/Einlanzerous/signet/commit/74197f434498f6e293b60591d4048e94dff23123))


### Maintenance

* **docs:** cut CLAUDE.md to the rules an agent cannot see from the code (SERV-317) ([#57](https://github.com/Einlanzerous/signet/issues/57)) ([009ca3c](https://github.com/Einlanzerous/signet/commit/009ca3cb90f5f00258c752a0383437e580ab2b15))

## [1.10.0](https://github.com/Einlanzerous/signet/compare/v1.9.3...v1.10.0) (2026-10-16)


### Features

* **derive:** named transforms — base64, hex, and a deterministically salted scrypt (SGNT-22) ([#53](https://github.com/Einlanzerous/signet/issues/53)) ([1b4c74f](https://github.com/Einlanzerous/signet/commit/1b4c74f793573f8cc44bf4472f42d49a66a85869))


### Bug Fixes

* **cli:** show a file target that manages no keys in status (SGNT-50) ([#54](https://github.com/Einlanzerous/signet/issues/54)) ([474ce6b](https://github.com/Einlanzerous/signet/commit/474ce6bbe10568f9d8d2face3f0d9fab7401dd67))
* **cli:** show a rendered target that manages no keys in status (SGNT-46) ([#51](https://github.com/Einlanzerous/signet/issues/51)) ([7c441a7](https://github.com/Einlanzerous/signet/commit/7c441a7571e96f13cd3b5cfbb829026a9f87a88e))

## [1.9.3](https://github.com/Einlanzerous/signet/compare/v1.9.2...v1.9.3) (2026-08-30)


### Bug Fixes

* **cli:** say why a render is empty or incomplete, in every view (SGNT-45) ([#47](https://github.com/Einlanzerous/signet/issues/47)) ([8e92f39](https://github.com/Einlanzerous/signet/commit/8e92f391a104b8a1bf9eb2fdf7c6088a7ea55f7f))
* **state:** order GHState's fingerprint tests, and answer honestly with no fingerprint (SGNT-43) ([#46](https://github.com/Einlanzerous/signet/issues/46)) ([d17378d](https://github.com/Einlanzerous/signet/commit/d17378d5a3c65bcbb25a756f4d2fb4c1824fa6ed))
* **sync:** report a push that landed but was not recorded (SGNT-44) ([#48](https://github.com/Einlanzerous/signet/issues/48)) ([f28216c](https://github.com/Einlanzerous/signet/commit/f28216c949ba780e637180f7b54a31adadcdf961))

## [1.9.2](https://github.com/Einlanzerous/signet/compare/v1.9.1...v1.9.2) (2026-08-29)


### Bug Fixes

* **ci:** gate the release on the suite that is supposed to guard it (SGNT-27) ([#42](https://github.com/Einlanzerous/signet/issues/42)) ([8da740b](https://github.com/Einlanzerous/signet/commit/8da740bd5396809e3a4e07ce2cf6b6ae48bc7095))
* **cli:** say why a refused push left a target stale (SGNT-35) ([#44](https://github.com/Einlanzerous/signet/issues/44)) ([cdfd1a2](https://github.com/Einlanzerous/signet/commit/cdfd1a2faae4ce2fffe1c3e0995f2768f73409bb))

## [1.9.1](https://github.com/Einlanzerous/signet/compare/v1.9.0...v1.9.1) (2026-08-23)


### Bug Fixes

* **health:** report a bare version and a sha on /healthz (SGNT-38) ([#39](https://github.com/Einlanzerous/signet/issues/39)) ([df2b21d](https://github.com/Einlanzerous/signet/commit/df2b21dcca9f7b006a905a183d7b0bbccca40a8d))

## [1.9.0](https://github.com/Einlanzerous/signet/compare/v1.8.1...v1.9.0) (2026-08-16)


### Features

* **exec:** run a command with secrets injected, never revealed (SGNT-32) ([#35](https://github.com/Einlanzerous/signet/issues/35)) ([63b8a91](https://github.com/Einlanzerous/signet/commit/63b8a91ce761abdbce74af7682e3b260ee92c9f9))


### Bug Fixes

* **render:** check whether a rendered target is stale before saying so (SGNT-31) ([#34](https://github.com/Einlanzerous/signet/issues/34)) ([d03ef5d](https://github.com/Einlanzerous/signet/commit/d03ef5dfcf1e2834827f81f8528f1e5b4d3fed3f))

## [1.8.1](https://github.com/Einlanzerous/signet/compare/v1.8.0...v1.8.1) (2026-08-14)


### Bug Fixes

* **sync:** preflight the write, not just the read (SGNT-29) ([#32](https://github.com/Einlanzerous/signet/issues/32)) ([13be6dd](https://github.com/Einlanzerous/signet/commit/13be6dd3ab6fb24a4269c0c649cd92904779d1b8))

## [1.8.0](https://github.com/Einlanzerous/signet/compare/v1.7.1...v1.8.0) (2026-08-13)


### Features

* **sync:** add GitHub environment secrets and whole-file rendered targets (SGNT-20) ([#30](https://github.com/Einlanzerous/signet/issues/30)) ([b15eea5](https://github.com/Einlanzerous/signet/commit/b15eea577b74a0c557ff3a066fb411fb87589b1f))

## [1.7.1](https://github.com/Einlanzerous/signet/compare/v1.7.0...v1.7.1) (2026-08-12)


### Bug Fixes

* **api:** de-flake the lost-listener test, and add PR review in CI (SGNT-26, SGNT-21) ([#27](https://github.com/Einlanzerous/signet/issues/27)) ([f7e2c5a](https://github.com/Einlanzerous/signet/commit/f7e2c5afe7c83f654bbd8ae4535631d765dbb11c))
* **ci:** skip release PRs in the reviewer, which cannot review them anyway (SGNT-21) ([#29](https://github.com/Einlanzerous/signet/issues/29)) ([e35c31d](https://github.com/Einlanzerous/signet/commit/e35c31de89c9335ba0c7badeab121af03f9bbccf))

## [1.7.0](https://github.com/Einlanzerous/signet/compare/v1.6.0...v1.7.0) (2026-08-11)


### Features

* **cli:** add generate and rotate verbs (SGNT-25) ([#25](https://github.com/Einlanzerous/signet/issues/25)) ([16a9a59](https://github.com/Einlanzerous/signet/commit/16a9a59c384931d9889bfbb94b6bbb250b945a0a))

## [1.6.0](https://github.com/Einlanzerous/signet/compare/v1.5.1...v1.6.0) (2026-08-10)


### Features

* **derive:** compose a secret's value from other secrets (SGNT-18) ([#23](https://github.com/Einlanzerous/signet/issues/23)) ([70afeae](https://github.com/Einlanzerous/signet/commit/70afeae685a87dc6b7a7839ca3487122e3e3a4ff))

## [1.5.1](https://github.com/Einlanzerous/signet/compare/v1.5.0...v1.5.1) (2026-08-09)


### Bug Fixes

* **serve:** say which signal stopped the daemon, and that it stopped (SGNT-19) ([#21](https://github.com/Einlanzerous/signet/issues/21)) ([3fc341f](https://github.com/Einlanzerous/signet/commit/3fc341fc268d01e28d3a7e4723f5f7be6cae7d09))

## [1.5.0](https://github.com/Einlanzerous/signet/compare/v1.4.1...v1.5.0) (2026-08-04)


### Features

* **sync:** preflight the PAT's repo grant (SGNT-10) ([#18](https://github.com/Einlanzerous/signet/issues/18)) ([6e33f81](https://github.com/Einlanzerous/signet/commit/6e33f8128ea4f87a27f1ebad5163b3fa9b8a7402))


### Bug Fixes

* **sync:** name every credential lookup path when none resolves (SGNT-9) ([#20](https://github.com/Einlanzerous/signet/issues/20)) ([508e1b9](https://github.com/Einlanzerous/signet/commit/508e1b9d504b878e997514fc422d7a4b6eb9cbd8))

## [1.4.1](https://github.com/Einlanzerous/signet/compare/v1.4.0...v1.4.1) (2026-08-02)


### Bug Fixes

* **api:** serve every address in SIGNET_ADDR (SGNT-17) ([#16](https://github.com/Einlanzerous/signet/issues/16)) ([a5818d9](https://github.com/Einlanzerous/signet/commit/a5818d93f2c48820a58574810dcfa10a83a75b8f))

## [1.4.0](https://github.com/Einlanzerous/signet/compare/v1.3.0...v1.4.0) (2026-08-02)


### Features

* **sync:** fall back to the vault's SIGNET_PAT (SGNT-16) ([#15](https://github.com/Einlanzerous/signet/issues/15)) ([0d2eae1](https://github.com/Einlanzerous/signet/commit/0d2eae124b84b5c43de80bc06d37850fc34e12ee))


### Bug Fixes

* **render:** merge into env files instead of rewriting them (SGNT-15) ([#13](https://github.com/Einlanzerous/signet/issues/13)) ([e8c212d](https://github.com/Einlanzerous/signet/commit/e8c212db737b93a83850b62f94472918a810ce44))

## [1.3.0](https://github.com/Einlanzerous/signet/compare/v1.2.0...v1.3.0) (2026-08-01)


### Features

* **release:** dispatch to construct-server on release (SGNT-12) ([8cf201d](https://github.com/Einlanzerous/signet/commit/8cf201da1ce62aea4d8e45d302be794c081a67d9))
* **target:** add target list and target rm (SGNT-11) ([4d1d42b](https://github.com/Einlanzerous/signet/commit/4d1d42b6c6b8f3ccd60a467c2ff26bd2a93f19c0))


### Bug Fixes

* **store:** make mutation and audit append atomic (SGNT-14) ([#12](https://github.com/Einlanzerous/signet/issues/12)) ([e66319e](https://github.com/Einlanzerous/signet/commit/e66319e90998fd1f5bcc55bdeeaa9703f79e92ec))

## [1.2.0](https://github.com/Einlanzerous/signet/compare/v1.1.0...v1.2.0) (2026-07-31)


### Features

* **audit:** structured ledger — typed event kinds, actor roles, status (SGNT-13) ([ac1e6a5](https://github.com/Einlanzerous/signet/commit/ac1e6a56a638fab104e1b1b3a3a598935a2b69cb))


### Bug Fixes

* **audit:** close chain-fork race, role forgery, and status encoding gaps ([39b2ec0](https://github.com/Einlanzerous/signet/commit/39b2ec08b2219a16ed7f4bbff5d81c188213f11f))

## [1.1.0](https://github.com/Einlanzerous/signet/compare/v1.0.0...v1.1.0) (2026-07-24)


### Features

* **config:** accept SIGNET_PAT as fallback for SIGNET_GITHUB_TOKEN (SGNT-5) ([3080a13](https://github.com/Einlanzerous/signet/commit/3080a136765f60ccecf04262b38024892603c17d))

## 1.0.0 (2026-07-23)


### Features

* **api:** add add-target and set-expiry command endpoints (SGNT-3) ([c72c0d2](https://github.com/Einlanzerous/signet/commit/c72c0d26641014a744bc4d72891d784f37476f16))
* initial Signet scaffold — vault, env registry, GitHub Actions sync (IDEA-13) ([a07f216](https://github.com/Einlanzerous/signet/commit/a07f2167f59dfe25bb4bc69ae6cebe0a51a52850))


### Bug Fixes

* **envfile:** parse multi-line quoted and PEM values on import ([bad3dcc](https://github.com/Einlanzerous/signet/commit/bad3dccb7060a85dbc9156540ec8ec2916e60039))
