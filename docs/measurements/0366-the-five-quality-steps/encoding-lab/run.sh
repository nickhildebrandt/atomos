#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Run a command inside the throwaway rootfs, the lab's data at /mnt.
set -euo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
exec bwrap --bind $L/rootfs / --dev /dev --proc /proc --tmpfs /tmp --bind $L /mnt \
  --ro-bind /etc/resolv.conf /etc/resolv.conf --unshare-all --share-net --die-with-parent \
  --setenv HOME /mnt --setenv LC_ALL C.UTF-8 --chdir /mnt "$@"
