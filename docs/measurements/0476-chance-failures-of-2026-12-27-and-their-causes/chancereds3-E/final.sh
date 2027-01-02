# SPDX-License-Identifier: Apache-2.0
set -u
mkdir -p target
echo "host $(hostname) loadavg $(cat /proc/loadavg)"
cargo clippy --locked -p atomos-config -p atomos-engine -p atomos-cli --all-targets --all-features -- -D warnings > target/e-clippy.log 2>&1; c=$?
grep -E "^(error|warning)" -A6 target/e-clippy.log | head -60; echo "clippy exit $c"
for p in atomos-config atomos-engine atomos-cli; do
  cargo test --locked -p $p > target/e-test-$p.log 2>&1; r=$?
  grep -E "^test result|FAILED|panicked|^---- " target/e-test-$p.log | sort | uniq -c | sort -rn | head -15
  echo "test $p exit $r"
done
