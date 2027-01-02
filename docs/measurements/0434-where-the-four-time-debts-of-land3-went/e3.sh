# SPDX-License-Identifier: Apache-2.0
set -u
export LC_ALL=C
# E3: how many TPM commands each of the raise's programs sends a day --
# tpm2_nvread and tpm2_nvincrement as the unit runs them -- counted at
# their TCTI (tss2's debug log of each command buffer sent), against
# swtpm, the same programs the tested machine runs against /dev/tpmrm0.
for tool in swtpm tpm2_nvdefine tpm2_nvread tpm2_nvincrement; do
  command -v "$tool" >/dev/null || { echo "missing $tool"; exit 3; }
done
echo "host $(hostname) load $(cut -d' ' -f1-3 /proc/loadavg)"
I=0x01A70001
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
tpm2_nvincrement -C $I $I
for program in "tpm2_nvread -C $I -s 8 -o $d/count $I" "tpm2_nvincrement -C $I $I"; do
  TSS2_LOG=tcti+debug $program > /dev/null 2> "$d/log"
  echo "$program: rc $? -- $(grep -ci 'sending' "$d/log") command buffers sent"
  grep -i 'sending' "$d/log" | sed 's/^/   /' | cut -c1-160
  # each command's code: the debug log's hex dump's bytes 6..9 follow it
  grep -A1 -i 'sending' "$d/log" | grep -v -i 'sending' | cut -c1-120 | sed 's/^/     /'
done
kill "$(cat "$d/pid")"; wait "$pid" 2>/dev/null
rm -rf "$d"
