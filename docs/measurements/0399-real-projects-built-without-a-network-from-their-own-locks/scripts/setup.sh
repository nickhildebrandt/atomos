#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -u
L=/var/tmp/ecosystemrecipes-lab; mkdir -p $L
echo "HOME=$HOME USER=${USER:-} RUSTUP_HOME=${RUSTUP_HOME:-} CARGO_HOME=${CARGO_HOME:-}"
timeout 900 python3 -I docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/tools.py $L; echo "tools exit=$?"
NODE=$(echo $L/tools/node/node-*-linux-x64); $NODE/bin/node --version; PATH=$NODE/bin:$PATH npm --version
$(echo $L/tools/uv/uv-*/uv) --version; $L/tools/go/go/bin/go version
timeout 1800 bash docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/clone.sh
