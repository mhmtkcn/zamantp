# Zamantp

A small NTP server for Linux. One static binary (about 2.5 MB), one source
file, no dependencies outside the Go standard library. It serves the host's
clock to NTP clients (RFC 5905, versions 1 to 4) and uses about 3 MB of
memory.

*Zaman* is Turkish for time. Zamantp is the time-keeping sibling of
[Ferman DNS](https://github.com/mhmtkcn/ferman-dns) and
[Peyk DNS](https://github.com/mhmtkcn/peyk-dns).

> **Before production use.** Use this software at your own risk. We
> recommend testing each release in a staging environment that mirrors
> production. In particular, check clock accuracy, client compatibility and
> behavior when upstream time sources fail.

## Post-quantum status

**Post-quantum ready.** Network Time Security (RFC 8915) keys come from a TLS 1.3 handshake using the hybrid X25519 + ML-KEM-768 key exchange; replies are authenticated with AES-SIV; `-pq-only` refuses clients without ML-KEM.

Not post-quantum yet: Clients that use plain NTP instead of NTS get unauthenticated time. Certificate signatures are classical (ECDSA/RSA) until public CAs issue post-quantum ones. Release signatures and build provenance are not post-quantum yet (they use ECDSA through Sigstore); ML-DSA signing is planned.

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

- **No amplification.** A reply is never larger than the request: 48
  bytes for plain NTP, and NTS replies carry at most as many fresh cookies
  as the client made room for. The control and private modes (6 and 7, including `monlist`)
  that made NTP a DDoS weapon are not implemented and are never answered.
- **No reflection loops.** Only client requests are answered. Packets that
  look like server replies or peer traffic are dropped.
- **Per-client rate limit.** Each address (each /64 for IPv6) gets a burst
  of 16 requests and then one per second. Beyond that a random quarter of
  its requests is answered, so a flood with a forged source address cannot
  cut that address off. The rest get silence, with an occasional `RATE`
  kiss-of-death so well-behaved clients back off. Authenticated NTS
  requests have a budget of their own. The limiter is a fixed-size table, so a flood of forged addresses cannot
  make it grow.
- **Upstream replies are checked.** A reply must echo the exact timestamp
  that was sent and come from the server that was asked. Replies with
  impossible timestamps, stratum 15, or a root distance over 1.5 seconds
  are refused. With three or more upstreams, those far from the median are
  ignored, so use at least three if you can.
- **NTS connections are capped.** One IPv4 address or IPv6 /56 can hold 16
  key establishment connections at a time, and a TLS handshake has 3
  seconds to finish.
- **Unprivileged.** The systemd unit runs it as a throwaway user whose only
  extra right is binding port 123.

## What it does not do

- Set or steer the system clock
- Symmetric-key (MAC) authentication; use NTS instead
- Peer (symmetric), broadcast or interleaved modes
- Leap-second smearing
- Hardware (NIC) timestamping

If you need those, use chrony or ntpd-rs.

## Standards and interoperability

Zamantp implements the server side of NTP and optional Network Time
Security (NTS). The following RFCs describe the behavior it implements or
relies on; this is a feature map, not a claim of exhaustive conformance.

| Area | IETF references | Zamantp scope |
|---|---|---|
| NTP protocol and time formats | [RFC 5905](https://www.rfc-editor.org/info/rfc5905) | Client/server messages, timestamps, era rollover and clock-quality fields |
| NTP operations | [RFC 8633](https://www.rfc-editor.org/info/rfc8633) | Operational guidance; the host's time discipline remains external |
| Network Time Security | [RFC 8915](https://www.rfc-editor.org/info/rfc8915) | NTS key establishment and authenticated NTP responses |
| TLS for NTS | [RFC 8446](https://www.rfc-editor.org/info/rfc8446) | TLS 1.3 for NTS key establishment |
| Authentication primitives | [RFC 5297](https://www.rfc-editor.org/info/rfc5297), [RFC 4493](https://www.rfc-editor.org/info/rfc4493) | AES-SIV and CMAC; covered by published test vectors |

Zamantp does not discipline the host clock or implement every NTP operating
mode. Plain NTP is not authenticated; NTS protection and certificate
signature limitations are described below. The [Test](#test) section
documents unit and interoperability testing. Independent review is still
needed before making a complete standards or cryptographic assurance claim.

## Network Time Security, post-quantum

Plain NTP has no authentication: anyone on the path can shift a client's
clock, and with it certificate expiry, TOTP codes, logs and Kerberos.
NTS (RFC 8915) fixes that. Zamantp runs both halves:

- **Key establishment** on TCP 4460 over TLS 1.3, preferring the hybrid
  X25519 + ML-KEM-768 key exchange. The keys that protect a client's time
  come out of that handshake, so a recording made today cannot be
  decrypted later by a quantum computer. `-pq-only` refuses clients that
  cannot do ML-KEM.
- **Authenticated NTP** on the usual port, with AEAD_AES_SIV_CMAC_256.
  Replies that fail to authenticate get an `NTSN` kiss so the client
  re-keys; nothing is answered in the clear for an NTS request.

The server keeps no per-client state: everything it needs is in the
client's cookies, sealed under a key that changes daily. Give every server
in a fleet the same `-nts-cookie-seed` file and a cookie from one works at
all of them, so a client keeps its time when anycast moves it.

    head -c 64 /dev/urandom > /etc/zamantp/nts-seed     # once, copy to every node
    zamantp -upstream time.google.com -upstream pool.ntp.org \
        -nts-cert /etc/zamantp/cert.pem -nts-key /etc/zamantp/key.pem \
        -nts-cookie-seed /etc/zamantp/nts-seed

Any certificate clients trust will do, such as one from Let's Encrypt.
`kill -HUP` reloads it without dropping anyone. Clients: chrony 4.0+
(`server time.example.net iburst nts`), ntpd-rs, and NTPsec.

The signature on the certificate is still classical (ECDSA or RSA). That is
fine for now: a quantum computer would have to exist while the session is
being set up to forge it, unlike the key exchange, which can be attacked
years later from a recording. Post-quantum certificates will follow when
public CAs issue them.

## Build

    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o zamantp .

Needs Go 1.27.5 or newer. Cross-compile for ARM servers with `GOARCH=arm64`.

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
    -nts-cert FILE    certificate chain (PEM) for NTS; turns NTS on
    -nts-key FILE     private key (PEM) for -nts-cert
    -nts-listen ADDR  address for NTS key establishment (default ":4460")
    -nts-cookie-seed FILE  at least 32 random bytes shared by every server in
                      a fleet so cookies work everywhere (default: random per process)
    -nts-ntp-port N   NTP port to tell NTS clients, if not 123
    -nts-ntp-server H NTP server to tell NTS clients, if not this one
    -pq-only          refuse NTS clients without X25519MLKEM768
    -trust-clock      serve even if the kernel does not report the clock as
                      synchronised (containers, VMs synced by the hypervisor)
    -version          print the version and exit

Without `-upstream`, set `-stratum` to your time daemon's stratum plus one.
A host with a GPS or PPS reference would run `-stratum 1 -refid GPS`.

`kill -USR1` prints served, rate-limited and ignored packet counts, the
last measured offset from upstream, and NTS key establishments (how many
were post-quantum), authenticated replies and NAKs. `kill -HUP` reloads the
NTS certificate.

## Test

    go test ./...
    python3 tests/smoke.py ./zamantp
    sh tests/nts.sh ./zamantp          # needs chrony and openssl, as root

Covers the protocol, the requests that must be ignored, rate limiting, a
second server chained to the first, and 20,000 random packets. The Go tests
check AES-SIV and CMAC against the RFC 5297 and RFC 4493 vectors, the
post-quantum key exchange, tampered and forged requests, and cookies
shared across a fleet. `nts.sh` has chrony sync to Zamantp over NTS.

## License

BSD 3-Clause. See LICENSE.

NTS cookie seed files must be private regular files (0600 or 0400), not symlinks, and contain 32–4096 bytes.

## Project information

Project overview: [Zamantp](https://mehmet.akcin.net/tools/zamantp/), an open-source project by [Mehmet Akcin](https://mehmet.akcin.net/).
