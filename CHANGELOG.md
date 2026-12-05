# Changelog

All notable changes to Zamantp are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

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

[0.1.0]: https://github.com/mhmtkcn/zamantp/releases/tag/v0.1.0
