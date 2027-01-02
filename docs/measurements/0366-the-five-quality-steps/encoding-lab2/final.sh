#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Remove the lab: the root file system belongs to the slot's subordinate ids (mmdebstrap --mode=unshare), removed from a user namespace mapping them.
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
du -sh $L 2>/dev/null | tail -1
unshare --map-root-user --map-auto rm -rf $L/rootfs; echo "rootfs removed rc=$?"
rm -rf $L; echo "lab removed rc=$?"
ls -la "${TMPDIR:-/tmp}/"
