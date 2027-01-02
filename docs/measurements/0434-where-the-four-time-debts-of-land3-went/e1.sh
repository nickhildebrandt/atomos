# SPDX-License-Identifier: Apache-2.0
set -u
export LC_ALL=C
ms() { awk -v s="$1" -v e="$2" -v n="$3" 'BEGIN { printf "%.1f", (e - s) * 1000 / n }'; }
# E1: what one day of the floor's first raise costs, host side: swtpm alone,
# tpm2-tools as the raise runs them, state on the NVMe and in memory.
for tool in swtpm tpm2_nvdefine tpm2_nvread tpm2_nvincrement; do
  command -v "$tool" >/dev/null || { echo "missing $tool"; exit 3; }
done
echo "host $(hostname) cores $(nproc) load $(cut -d' ' -f1-3 /proc/loadavg)"
swtpm --version | head -1
tpm2_nvread --version 2>&1 | head -1
I=0x01A70001
run() {
  where=$1; label=$2
  d=$(mktemp -d -p "$where")
  port=$(( 20000 + RANDOM % 20000 ))
  timeout 300 strace -f -qq -c -o "$d/strace" -e trace=fsync,fdatasync,rename,openat \
    swtpm socket --tpm2 --tpmstate dir="$d" --server type=tcp,port=$port \
    --ctrl type=tcp,port=$((port + 1)) --pid file="$d/pid" --flags not-need-init,startup-clear &
  pid=$!
  export TPM2TOOLS_TCTI="swtpm:host=127.0.0.1,port=$port"
  end=$((SECONDS + 20))
  until tpm2_nvdefine $I -C o -s 8 -a 0x2040014 >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$end" ] || { echo "$label: swtpm never answered"; kill "$(cat "$d/pid" 2>/dev/null)" 2>/dev/null; wait "$pid"; return 1; }
    sleep 0.1
  done
  n=100
  s=$EPOCHREALTIME
  for _ in $(seq $n); do
    tpm2_nvread -C $I -s 8 -o "$d/count" $I 2>/dev/null
    count=$(od -An -tu8 --endian=big "$d/count" | tr -d ' ')
    tpm2_nvincrement -C $I $I 2>/dev/null || echo "increment refused"
  done
  e=$EPOCHREALTIME
  echo "$label: read+od+increment, $n days: $(ms "$s" "$e" "$n") ms a day (count $count)"
  s=$EPOCHREALTIME
  for _ in $(seq $n); do tpm2_nvincrement -C $I $I 2>/dev/null || echo "increment refused"; done
  e=$EPOCHREALTIME
  echo "$label: increment alone, $n days: $(ms "$s" "$e" "$n") ms a day"
  s=$EPOCHREALTIME
  for _ in $(seq $n); do tpm2_nvread -C $I -s 8 -o "$d/count" $I 2>/dev/null; done
  e=$EPOCHREALTIME
  echo "$label: read alone, $n: $(ms "$s" "$e" "$n") ms each"
  s=$EPOCHREALTIME
  for _ in $(seq $n); do /bin/true; done
  e=$EPOCHREALTIME
  echo "$label: /bin/true, $n: $(ms "$s" "$e" "$n") ms each"
  kill "$(cat "$d/pid")"; wait "$pid" 2>/dev/null
  echo "$label: swtpm's syscalls:"; grep -E "fsync|fdatasync|rename|openat|total" "$d/strace" | sed 's/^/   /'
  rm -rf "$d"
}
run "$PWD" nvme
run /dev/shm memory
