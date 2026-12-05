# Zamantp

A small NTP server for Linux. One static binary (about 2.5 MB), one source
file, no dependencies outside the Go standard library. It serves the host's
clock to NTP clients (RFC 5905, versions 1 to 4) and uses about 3 MB of
memory.

*Zaman* is Turkish for time. Zamantp is the time-keeping sibling of
[Ferman DNS](https://github.com/mhmtkcn/ferman-dns) and
[Peyk DNS](https://github.com/mhmtkcn/peyk-dns).

## How it works

Zamantp does not set the clock. Something else on the host does that:
chrony, ntpd, systemd-timesyncd, or a GPS/PPS source. Zamantp hands that
clock out to clients, and it is honest about whether the clock deserves to
be trusted:

- It asks the kernel every second whether the clock is synchronised. If it
  is not, replies say so (leap 3, stratum 0) and clients discard them.
- With `-upstream`, it also measures the system clock against reference NTP
  servers. It takes its stratum, reference ID, root delay and root
  dispersion from them, and stops vouching for the clock if it drifts more
  than `-max-offset` away or the upstreams stop answering.
- Receive times come from the kernel's packet timestamps, not from when the
  program got around to reading the packet.

## Security

- **No amplification.** A reply is always 48 bytes, never larger than the
  request. The control and private modes (6 and 7, including `monlist`)
  that made NTP a DDoS weapon are not implemented and are never answered.
- **No reflection loops.** Only client requests are answered. Packets that
  look like server replies or peer traffic are dropped.
- **Per-client rate limit.** Each address (each /64 for IPv6) gets a burst
  of 16 requests and then one per second. Beyond that it gets silence, with
  an occasional `RATE` kiss-of-death so well-behaved clients back off. The
  limiter is a fixed-size table, so a flood of forged addresses cannot
  make it grow.
- **Upstream replies are checked.** A reply must echo the exact timestamp
  that was sent and come from the server that was asked.
- **Unprivileged.** The systemd unit runs it as a throwaway user whose only
  extra right is binding port 123.

## What it does not do

- Set or steer the system clock
- NTS (Network Time Security) or symmetric-key authentication, so clients
  cannot cryptographically verify the replies
- Peer (symmetric), broadcast or interleaved modes
- Leap-second smearing
- Hardware (NIC) timestamping

If you need those, use chrony or ntpd-rs.

## Build

    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o zamantp .

Needs Go 1.22 or newer. Cross-compile for ARM servers with `GOARCH=arm64`.

## Install

### From a package

Download the package for your system from the
[latest release](https://github.com/mhmtkcn/zamantp/releases/latest), then:

    sudo apt install ./zamantp_0.1.0_amd64.deb        # Debian, Ubuntu
    sudo dnf install ./zamantp-0.1.0-1.x86_64.rpm     # Fedora, RHEL, Rocky, Alma

ARM64 packages (`arm64` / `aarch64`) are there too. Each release also has
plain `.tar.gz` archives and a `SHA256SUMS` file.

With Homebrew on Linux:

    brew install mhmtkcn/tap/zamantp

The package installs the binary to `/usr/bin`, a systemd unit and the man
page (`man zamantp`). It does not start the service. Check the `-upstream`
servers in the unit, make sure nothing else is serving on port 123, then
`sudo systemctl enable --now zamantp`.

### From source

    install -m 755 zamantp /usr/local/bin/
    cp zamantp.service /etc/systemd/system/     # edit the -upstream servers
    systemctl enable --now zamantp
    ntpdate -q 127.0.0.1                         # or: chronyd -Q 'server 127.0.0.1 iburst'

Port 123 must be free. If chrony or ntpd on the same host is also acting as
a server, turn that off there (chrony: remove `allow` lines, or set
`port 0`) and let it only discipline the clock.

## Leap seconds and smearing

Google and AWS *smear* leap seconds: their clocks run slightly slow or fast
for 24 hours instead of jumping. Everyone else, `pool.ntp.org` included,
steps at midnight. During a smear the two kinds disagree by up to a second.
Zamantp knows which upstreams smear, never mixes the two kinds, and judges
the system clock by whichever group agrees with it, so a node keeps serving
through the leap whichever way its own clock handles it. The disagreement
is logged. Mark other smearing servers with `-upstream-smear`.

## Verify a download

Every file in a release comes with SLSA build provenance, signed by the
GitHub Actions run that built it:

    gh attestation verify zamantp_0.3.0_amd64.deb --owner mhmtkcn

With the default `-listen :123`, Zamantp binds one socket per local
address, so replies leave from the address that was asked, and looks again
every 5 seconds: an anycast address added to `lo` later is served within
seconds, and one that is removed is let go. Explicit addresses are bound
once.

## Flags

    -listen ADDR      address to listen on, repeatable (default ":123", every local address)
    -rescan DUR       how often to look for new or removed local addresses (default 5s)
    -upstream HOST    NTP server to check the clock against, repeatable;
                      sets stratum and reference ID automatically
    -upstream-smear HOST   an upstream that smears leap seconds, if it is
                      not a known one (Google and AWS are recognised)
    -max-offset DUR   stop serving if the clock is further than this from upstream (default 100ms)
    -poll DUR         how often to check upstream (default 64s)
    -stratum N        stratum to announce when no -upstream is given (default 3)
    -refid ID         reference ID when no -upstream is given: an IPv4 address,
                      or up to 4 letters for a stratum 1 source (GPS, PPS)
    -rate N           requests per second allowed per client; 0 disables (default 1)
    -burst N          burst allowed before the limit applies (default 16)
    -trust-clock      serve even if the kernel does not report the clock as
                      synchronised (containers, VMs synced by the hypervisor)
    -version          print the version and exit

Without `-upstream`, set `-stratum` to your time daemon's stratum plus one.
A host with a GPS or PPS reference would run `-stratum 1 -refid GPS`.

`kill -USR1` prints served, rate-limited and ignored packet counts, and the
last measured offset from upstream.

## Test

    python3 tests/smoke.py ./zamantp

Covers the protocol, the requests that must be ignored, rate limiting, a
second server chained to the first, and 20,000 random packets.

## License

BSD 3-Clause. See LICENSE.
