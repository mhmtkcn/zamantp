# Changelog

All notable changes to Zamantp are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed
- A packet with a forged cookie date could delete the key NTS cookies are sealed with, so every NTS client had to start over. Unchecked cookies no longer create or delete keys
- A request that arrived before the first clock check crashed the server. The sockets now open after the clock check and NTS setup, and a request without a clock state gets an unsynchronised reply
- One client could hold every NTS key establishment slot with idle connections. Each IPv4 address or IPv6 /56 now gets 16 at a time, and the TLS handshake must finish within 3 seconds
- Packets with a forged source address could use up that address's rate limit and cut it off. A random quarter of requests over the limit is now answered, and authenticated NTS requests have a budget of their own
- An upstream could win the selection with impossible timestamps that made its delay look like zero. Such replies are refused, and so are stratum 15 and a root distance over 1.5 seconds

### Changed
- With three or more upstreams of the same kind (smearing or stepping), those further than `-max-offset` from the median are ignored

## [0.4.1] - 2026-12-12

### Fixed
- Root delay and root dispersion are clamped before they are converted to NTP short format, so an extreme value (a very bad upstream or a long-stale clock) is reported as the maximum instead of wrapping around to a small, wrong number (#5)

### Changed
- Examples and tests use non-Cloudflare addresses
- README: the standards Zamantp implements, with links to each RFC
- CI runs the tests with the race detector, and a release only builds after gofmt, vet and the tests pass

## [0.4.0] - 2026-12-05

### Added
- Network Time Security (RFC 8915): key establishment on TCP 4460 and authenticated NTP with AEAD_AES_SIV_CMAC_256, checked with chrony (#4)
- The key exchange is TLS 1.3 preferring hybrid X25519MLKEM768, so recorded sessions stay safe from future quantum computers; `-pq-only` refuses clients without it
- Stateless cookies under daily keys; `-nts-cookie-seed` lets every server in an anycast fleet accept each other's cookies
- `SIGHUP` reloads the NTS certificate; `SIGUSR1` reports key establishments (post-quantum or not), authenticated replies and NAKs
- Go tests (RFC 5297 and RFC 4493 vectors, tampering, forged cookies, fleet cookies, fuzzing) and `tests/nts.sh`, a chrony interop test

### Changed
- Needs Go 1.25

## [0.3.0] - 2026-12-05

### Fixed
- Around a leap second, leap-smearing upstreams (Google, AWS) and stepping ones (pool.ntp.org) disagree by up to a second, which could stop every node serving at once. They are now never mixed: the clock is judged by the group that agrees with it, and the disagreement is logged (#3)

### Added
- `-upstream-smear` marks other smearing upstreams; a note at startup when the upstream list mixes both kinds

## [0.2.0] - 2026-12-05

### Added
- Addresses added to the host after startup are served within seconds, and removed ones released, when listening on a wildcard address; `-rescan` sets how often to look (#1)
- SLSA build provenance for every release file, checkable with `gh attestation verify` (#2)

## [0.1.0] - 2026-12-05

First release.

### Added
- NTP server (RFC 5905, versions 1 to 4) that serves the host clock
- Reports leap 3 / stratum 0 whenever the kernel says the clock is not synchronised
- Optional `-upstream` checks: stratum, reference ID, root delay and dispersion taken from reference servers; stops vouching for the clock beyond `-max-offset`
- Kernel receive timestamps (SO_TIMESTAMPNS)
- No amplification: 48-byte replies only; modes 6 and 7 (including monlist) never answered; only client requests answered
- Per-client rate limiting with a fixed-size table and occasional RATE kiss-of-death
- `-version` flag, hardened systemd unit, man page, and .deb and .rpm packages

[0.4.0]: https://github.com/mhmtkcn/zamantp/releases/tag/v0.4.0
[0.3.0]: https://github.com/mhmtkcn/zamantp/releases/tag/v0.3.0
[0.2.0]: https://github.com/mhmtkcn/zamantp/releases/tag/v0.2.0
[0.1.0]: https://github.com/mhmtkcn/zamantp/releases/tag/v0.1.0
