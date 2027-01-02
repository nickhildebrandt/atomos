#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# The eight 10 s references of measurement 0366, made as there (prep.py).
set -uo pipefail
L=${TMPDIR:-/tmp}/encoding-lab
bash $L/bin/run.sh python3 -I /mnt/bin/prep.py
