#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
#
# What OpenZFS printed on a running atomos machine, as the version its image
# carries prints it -- the texts src/storage.rs's scripts read, and its host
# tests run them against: `zpool status -x` of a pool degraded and healthy,
# `zpool list -H -v -P -o name,health` of a mirror's devices whole and with a
# member absent (listed by its GUID), and `zpool import` of pools seen whole
# and with a member missing. Each from one run of the QEMU scenario that
# starts a mirror whole, with its second disk absent, and with it back
# (crates/atomos-cli/tests/acceptance/mirrored.rs), which writes them into
# the directory ATOMOS_ZPOOL_RECORDINGS names -- this one -- once every
# assertion of the run held; without it the scenario writes nothing, and no
# crate but this one reads them (CONTRIBUTING.md 5d rule 7). Run on a machine
# with KVM, the release programs built first, as the QEMU stage builds them;
# read the diff before committing it. GUIDs, times and paths are one run's.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../../../.."
ATOMOS_ZPOOL_RECORDINGS="$here" exec cargo test -p atomos-cli --features qemu --test qemu -- \
    --exact a_mirror_started_without_a_member_is_imported_degraded_and_heals_once_it_is_back
