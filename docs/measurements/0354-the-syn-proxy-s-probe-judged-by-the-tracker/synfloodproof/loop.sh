# SPDX-License-Identifier: Apache-2.0
set -u
name=$1; runs=$2; parallel=$3; shift 3
bin=$(cargo test --locked -p atomos-modules --test filtering --no-run 2>&1 | sed -n 's/.*Executable tests\/filtering.rs (\(.*\))/\1/p')
echo "binary: $bin"; uname -r; nproc
dir=$PWD/target/loops/$name; rm -rf "$dir"; mkdir -p "$dir"
export DIR="$dir"; start=$(date +%s)
for i in $(seq "$runs"); do for t in "$@"; do echo "$t $i"; done; done |
  xargs -P "$parallel" -n 2 sh -c 'timeout 600 "$0" --ignored --exact --nocapture "$1" > "$DIR/$1.$2.log" 2>&1; echo $? > "$DIR/$1.$2.exit"' "$bin"
echo "took $(( $(date +%s) - start )) s"
for t in "$@"; do
  n=$(ls "$dir" | grep -c "^$t\..*\.exit$"); failed=$(grep -L '^0$' "$dir"/$t.*.exit | wc -l)
  echo "SUMMARY $t: $failed failed of $n"
done
echo "PROBES (met: count) over every run:"; cat "$dir"/*.log | grep -o '^probe [0-9]* [a-z,]*' | cut -d' ' -f2- | sort | uniq -c
echo "FLOOD seconds per test (min median max):"
for t in "$@"; do grep -h '^flood:' "$dir"/$t.*.log | awk '{print $5}' | sort -n | awk -v t="$t" '{a[NR]=$1} END {print t, a[1], a[int((NR+1)/2)], a[NR], NR}'; done
for f in $(grep -L '^0$' "$dir"/*.exit); do echo "=== FAILED ${f%.exit} exit $(cat $f)"; sed -n '/panicked/,/^note:/p' "${f%.exit}.log" | head -40; done
