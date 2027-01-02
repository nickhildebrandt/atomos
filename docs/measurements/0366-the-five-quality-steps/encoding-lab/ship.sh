#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Build the bash -c argument run on the build VM: unpack this lab's scripts into the VM's lab bin/, then run the named steps in order.
# usage: ship.sh step1.sh [step2.sh ...]   (prints the script text)
set -euo pipefail
cd "$(dirname "$0")"
payload=$(tar -czf - $(ls *.sh *.py 2>/dev/null | grep -v "^ship.sh$") | base64 -w0)
echo 'set -uo pipefail; L=${TMPDIR:-/tmp}/encoding-lab; mkdir -p $L/bin'
echo "echo $payload | base64 -d | tar -xzf - -C \$L/bin"
echo 'echo "host=$(hostname) user=$(id -un) load=$(cut -d" " -f1-3 /proc/loadavg)"; rc=0'
for s in "$@"; do echo "echo '@@step=$s'; bash \$L/bin/$s ; r=\$?; echo \"@@end=$s rc=\$r\"; [ \$r = 0 ] || rc=\$r"; done
echo 'exit $rc'
