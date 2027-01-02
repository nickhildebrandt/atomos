# SPDX-License-Identifier: Apache-2.0
set -u
export LC_ALL=C
# E2: the floor's first raise counted in one connection, as one process
# holding one TPM context would count it: TPM2_NV_Increment sent raw to
# swtpm, 359 times (2026-01-01 to 2026-12-26), each answer read before the
# next is sent; beside it the same raise as the unit counts it today
# (tpm2_nvread, od, tr and tpm2_nvincrement a day).
for tool in swtpm tpm2_nvdefine tpm2_nvread tpm2_nvincrement python3; do
  command -v "$tool" >/dev/null || { echo "missing $tool"; exit 3; }
done
echo "host $(hostname) cores $(nproc) load $(cut -d' ' -f1-3 /proc/loadavg)"
I=0x01A70001
DAYS=359
d=$(mktemp -d -p "$PWD")
port=$(( 20000 + RANDOM % 20000 ))
swtpm socket --tpm2 --tpmstate dir="$d" --server type=tcp,port=$port \
  --ctrl type=tcp,port=$((port + 1)) --pid file="$d/pid" --flags not-need-init,startup-clear &
pid=$!
export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
end=$((SECONDS + 20))
until tpm2_nvdefine $I -C o -s 8 -a 0x2040014 >/dev/null 2>&1; do
  [ "$SECONDS" -lt "$end" ] || { echo "swtpm never answered"; kill "$pid"; exit 1; }
  sleep 0.1
done
python3 -I -c '
import socket, struct, sys, time
port, days = int(sys.argv[1]), int(sys.argv[2])
index = 0x01A70001
# TPM2_NV_Increment: TPM_ST_SESSIONS, authHandle and nvIndex the index,
# one password session of the empty authorization.
body = struct.pack(">II", index, index) + struct.pack(">I", 9) + struct.pack(">IHBH", 0x40000009, 0, 0, 0)
command = struct.pack(">HII", 0x8002, 10 + len(body), 0x134) + body
s = socket.create_connection(("127.0.0.1", port))
def answer():
    head = b""
    while len(head) < 10:
        head += s.recv(10 - len(head))
    tag, size, rc = struct.unpack(">HII", head)
    rest = size - 10
    while rest > 0:
        rest -= len(s.recv(rest))
    return rc
began = time.perf_counter()
for day in range(days):
    s.sendall(command)
    rc = answer()
    if rc != 0:
        print("refused: rc 0x%x at day %d" % (rc, day)); sys.exit(1)
took = time.perf_counter() - began
print("one connection: %d increments in %.3f s, %.2f ms each" % (days, took, took * 1000 / days))
' "$port" "$DAYS"
tpm2_nvread -C $I -s 8 -o "$d/count" $I && echo "count after one connection: $(od -An -tu8 --endian=big "$d/count" | tr -d ' ')"
s=$EPOCHREALTIME
for _ in $(seq $DAYS); do
  tpm2_nvread -C $I -s 8 -o "$d/count" $I 2>/dev/null
  count=$(od -An -tu8 --endian=big "$d/count" | tr -d ' ')
  tpm2_nvincrement -C $I $I 2>/dev/null || echo "increment refused"
done
e=$EPOCHREALTIME
awk -v s="$s" -v e="$e" -v n="$DAYS" 'BEGIN { printf "as the unit counts: %d days in %.3f s, %.2f ms each\n", n, e - s, (e - s) * 1000 / n }'
kill "$(cat "$d/pid")"; wait "$pid" 2>/dev/null
rm -rf "$d"
