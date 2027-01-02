# SPDX-License-Identifier: Apache-2.0
set -o pipefail
cd "$(git rev-parse --show-toplevel)" || exit 9
echo "== engine audit"; cargo test --locked -p atomos-engine --test audit 2>&1 | grep -E "^test .*FAILED|^---- |panicked|^test result|^error" -A4 | head -40
echo "== journal oracle"; cargo test --locked -p atomos-journal --test ended_sender -- --ignored 2>&1 | grep -E "^test |panicked|^test result|^error" -A6 | head -40
echo "== MEASURE"; bash -c "$MEASURE"
