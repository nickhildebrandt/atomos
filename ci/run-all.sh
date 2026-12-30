#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The pipeline's old entry, kept for what still calls it -- the commit
# hook, vm-gate.sh -- until they call `cargo xtask` themselves (decision
# 0200's slice CI-8): `cargo xtask` with the same words (`validate`, `test`
# or `publish`, as the command-line standard's grammar spells them, roadmap
# M3.221) and its exit codes. cargo's own failure to build the driver, 101,
# is the pipeline's failure, 1.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
cargo xtask "$@"
status=$?
[ "$status" -eq 101 ] && exit 1
exit "$status"
