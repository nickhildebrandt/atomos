# SPDX-License-Identifier: Apache-2.0
set -u
cd "$(git rev-parse --show-toplevel)" || exit 9
cargo build --locked --release -p atomos-time 2>&1 | tail -1
program="$PWD/target/release/atomos-time"
n=${N:-1000}
tag="spl$(date +%s)"
batch() {
  local name=$1; shift
  local i
  for i in $(seq 1 "$n"); do
    systemd-run --user --quiet --collect --wait -p Type=oneshot "$@" --unit="$tag-$name-$i" "$program" wait 0 >/dev/null 2>&1
  done
}
for round in 1 2; do
  echo "round $round load before: $(cut -d' ' -f1-3 /proc/loadavg) cpus: $(nproc)"
  t0=$(date +%s.%N); batch native$round; t1=$(date +%s.%N)
  sleep 2
  t2=$(date +%s.%N); batch stream$round -p UnsetEnvironment=JOURNAL_STREAM; t3=$(date +%s.%N)
  sleep 5
  echo "round $round load after: $(cut -d' ' -f1-3 /proc/loadavg)"
  for b in "native$round $t0 $t1" "stream$round $t2 $t3"; do
    set -- $b
    journalctl --user -o json --since="@$2" --until="@$3" SYSLOG_IDENTIFIER=atomos-time 2>/dev/null \
      | python3 -c '
import json,sys
name,tag,n=sys.argv[1],sys.argv[2],int(sys.argv[3])
entries=[json.loads(l) for l in sys.stdin if l.strip()]
unit=[e for e in entries if str(e.get("_SYSTEMD_USER_UNIT","")).startswith(tag+"-"+name+"-")]
none=[e for e in entries if "_SYSTEMD_USER_UNIT" not in e]
print(f"batch={name} runs={n} entries={len(entries)} with_unit={len(unit)} without_unit={len(none)}")
fields=sorted(k for k in (unit or entries)[0] if not k.startswith("__"))
print("fields:", " ".join(fields))
print("message:", (unit or entries)[0].get("MESSAGE"))
if none:
    print("lost entry fields:", " ".join(sorted(k for k in none[0] if not k.startswith("__"))))
' "$1" "$tag" "$n"
    echo "seconds=$(echo "$3 - $2" | bc)"
  done
done
