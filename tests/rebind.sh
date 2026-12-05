#!/bin/sh
# Checks that an address added to lo after startup gets NTP service, and
# that a removed one is let go. Needs root.
set -e
fails=0
cd "$(dirname "$0")/.."
T=$(mktemp -d)
A=10.99.0.123
trap 'kill $P 2>/dev/null; ip addr del $A/32 dev lo 2>/dev/null; rm -rf "$T"; exit $fails' EXIT
go build -o "$T/zamantp" .
"$T/zamantp" -listen :1127 -rescan 1s -trust-clock -rate 0 > "$T/log" 2>&1 &
P=$!
sleep 1
ask() { python3 -c "
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
s.sendto(bytes([0x23]) + bytes(47), ('$A', 1127))
try: print('answer' if len(s.recv(100)) == 48 else 'short')
except Exception: print('none')"; }
check() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1 (got $2)"; fails=$((fails+1)); fi; }
check "address not there yet: no answer" "$(ask)" none
ip addr add $A/32 dev lo
sleep 2.5
check "address added after startup is served" "$(ask)" answer
ip addr del $A/32 dev lo
sleep 2.5
grep -q "stopped listening on $A:1127" "$T/log" && check "removed address released" ok ok || check "removed address released" missing ok
echo FAILS $fails
