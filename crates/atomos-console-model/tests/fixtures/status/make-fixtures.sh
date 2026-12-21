#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
#
# The status of a process as Linux 6.12 writes it, a shell's: this
# script's own /proc/self/status, its identifiers set to a person's
# (user and group 1000) and its name to bash.
set -eu
cd "$(dirname "$0")"
sed -e 's/^Uid:.*/Uid:\t1000\t1000\t1000\t1000/' \
    -e 's/^Gid:.*/Gid:\t1000\t1000\t1000\t1000/' \
    -e 's/^Name:.*/Name:\tbash/' /proc/self/status > bash
