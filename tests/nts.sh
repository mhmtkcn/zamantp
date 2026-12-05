#!/bin/sh
# NTS interop: chrony (a real NTS client) against Zamantp.
#
#   sh tests/nts.sh ./zamantp
#
# Needs chronyd, chronyc and openssl; run as root (chronyd insists).
# Passes when chrony completes NTS-KE, authenticates replies and selects
# Zamantp as its source.
set -eu
BIN=$(realpath "${1:-./zamantp}")
S=$(mktemp -d)
trap 'kill $Z $C 2>/dev/null || true; rm -rf "$S"' EXIT
cd "$S"
mkdir -m 0750 run

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
	-keyout key.pem -out cert.pem -subj /CN=localhost \
	-addext subjectAltName=IP:127.0.0.1,DNS:localhost 2>/dev/null
head -c 64 /dev/urandom >seed

"$BIN" -listen 127.0.0.1:1130 -trust-clock -rate 0 \
	-nts-cert cert.pem -nts-key key.pem -nts-listen 127.0.0.1:4460 \
	-nts-ntp-port 1130 -nts-cookie-seed seed 2>zamantp.log &
Z=$!

cat >chrony.conf <<EOF
server localhost iburst nts port 1130 ntsport 4460 minpoll -2 maxpoll -2
ntstrustedcerts $S/cert.pem
nosystemcert
bindcmdaddress $S/run/chronyd.sock
cmdport 0
pidfile $S/run/chronyd.pid
driftfile $S/drift
ntsdumpdir $S
EOF
chronyd -d -x -u root -f chrony.conf 2>chrony.log &
C=$!

ok=0
for _ in $(seq 1 30); do
	sleep 1
	if chronyc -h "$S/run/chronyd.sock" -n sources 2>/dev/null | grep -q '^\^\* 127.0.0.1'; then
		ok=1
		break
	fi
done
chronyc -h "$S/run/chronyd.sock" -n authdata
chronyc -h "$S/run/chronyd.sock" -n sources
chronyc -h "$S/run/chronyd.sock" -n ntpdata | grep -E 'Authenticated|Total RX'
kill -USR1 $Z
sleep 0.3
grep -i nts zamantp.log || true

auth=$(chronyc -h "$S/run/chronyd.sock" -n ntpdata | awk '/Authenticated/ {print $3}')
if [ $ok = 1 ] && [ "$auth" = Yes ]; then
	echo "PASS: chrony selected Zamantp over NTS"
else
	echo "FAIL"; cat chrony.log zamantp.log
	exit 1
fi
