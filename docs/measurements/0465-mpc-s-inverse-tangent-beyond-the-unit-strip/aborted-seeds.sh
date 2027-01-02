# SPDX-License-Identifier: Apache-2.0
set -u
seeds=$1
base=$(mktemp -d); leader=$(mktemp -d)
git archive HEAD | tar -x -C "$base"
git archive 85a14b90b2dff48edd11375fb0085b35f6a797ae | tar -x -C "$leader"
for pair in "base:$base" "mprunaway:$leader" "new:$PWD"; do
  label=${pair%%:*}; tree=${pair#*:}
  out=$(cd "$tree" && CARGO_TARGET_DIR="$tree/target-aborts" nice -n 19 timeout 2400 cargo test --locked --release -p atomos-multiprecision --test rounding --no-run 2>&1)
  bin=$(printf "%s\n" "$out" | sed -n 's/.*Executable tests\/rounding.rs (\(.*\))$/\1/p' | tail -1)
  [ -x "$tree/$bin" ] && bin="$tree/$bin"
  [ -x "$bin" ] || { printf "%s\n" "$out" | tail -5; echo "$label: no binary"; continue; }
  for seed in $seeds; do
    o=$(cd "$tree" && PROPTEST_CASES=1000 PROPTEST_RNG_SEED=$seed prlimit --as=8589934592:unlimited timeout 1800 nice -n 19 "$bin" --exact every_function_rounds_as_its_value_at_twenty_more_bits_rounds 2>&1); rc=$?
    what=$(printf "%s\n" "$o" | grep -o "GNU MP: Cannot allocate memory[^)]*)\|Complex::[a-z_]* part [0-9] at [0-9]* bits\|the case it began last: [^)]*)\|test result: [a-z]*" | head -2 | tr '\n' ' ')
    echo "RESULT $label seed $seed rc $rc $what"
  done
done
rm -r "$base" "$leader" "$PWD/target-aborts"
