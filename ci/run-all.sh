#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The pipeline's old entry, kept for what still calls it -- the commit
# hook, vm-gate.sh -- until they call `cargo xtask ci` themselves (decision
# 0200's slice CI-8): the same arguments, the same exit codes. cargo's own
# failure to build the driver, 101, is the pipeline's failure, 1.
cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
cargo xtask ci "$@"
status=$?
[ "$status" -eq 101 ] && exit 1
exit "$status"
