#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The pipeline's old entry, kept for what still calls it -- the commit
# hook, vm-gate.sh -- until they call `cargo xtask` themselves (decision
# 0200's slice CI-8): `cargo xtask` with the same words (`validate`, `test`
# or `publish`, as the command-line standard's grammar spells them, roadmap
# M3.221) and its exit codes. cargo's own failure to build the driver, 101,
# is the pipeline's failure, 1.
#
# One compound command, so that bash has read all of it before cargo runs:
# bash reads a script as it goes, and a build script or test of the run --
# the account's code -- could rewrite what follows the cargo line before
# bash reads it, and end a red run 0 (verdictaccount, 2026-12-30).
{
    cd "$(dirname "${BASH_SOURCE[0]}")/.." || exit 1
    cargo xtask "$@"
    status=$?
    [ "$status" -eq 101 ] && exit 1
    exit "$status"
}
