# SPDX-License-Identifier: Apache-2.0
set -u
cov=$(ls -t target/strand-a-coverage/debug/deps/atomos_testd-* 2>/dev/null | grep -v '\.d$' | head -1)
echo "coverage binary $cov instrumented sections: $(grep -c __llvm_prf_cnts "$cov" 2>/dev/null)"
cargo clippy --locked -p atomos-syscall -p atomos-testd --all-targets --all-features -- -D warnings; echo "CLIPPY exit=$?"
cargo test --locked -p atomos-syscall; echo "TEST atomos-syscall exit=$?"
cargo test --locked -p atomos-testd; echo "TEST atomos-testd exit=$?"
cargo test --locked -p atomos-permissions --test properties; echo "TEST atomos-permissions properties exit=$?"
