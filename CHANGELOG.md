# Changelog

All notable changes to Zamantp are listed here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning](https://semver.org/).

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

[0.3.0]: https://github.com/mhmtkcn/zamantp/releases/tag/v0.3.0
[0.2.0]: https://github.com/mhmtkcn/zamantp/releases/tag/v0.2.0
[0.1.0]: https://github.com/mhmtkcn/zamantp/releases/tag/v0.1.0
