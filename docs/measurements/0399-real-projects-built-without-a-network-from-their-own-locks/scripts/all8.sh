#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Round 8: does npm itself replace sha1 pins with sha512 when the lock is refreshed (online)?
set -u
L=/var/tmp/ecosystemrecipes-lab; W=$L/work/jelly-relock; rm -rf $W; mkdir -p $W
NODE=$(echo $L/tools/node/node-*-linux-x64)
cp $L/src/npm-jellyfin-web/package.json $L/src/npm-jellyfin-web/package-lock.json $W/; cp $W/package-lock.json $W/before.json
(cd $W && timeout 900 env -i HOME=$W/h PATH=$NODE/bin:/usr/bin:/bin npm install --package-lock-only --ignore-scripts --no-audit --no-fund --cache $W/cache > $W/relock.log 2>&1; echo "relock exit=$?"; tail -n 3 $W/relock.log)
python3 -I -c "
import json,sys
a=json.load(open(sys.argv[1]))['packages']; b=json.load(open(sys.argv[2]))['packages']
s1=lambda d: sum(1 for e in d.values() if e.get('integrity','').startswith('sha1-'))
ch=sum(1 for k in a if k in b and a[k].get('version')!=b[k].get('version'))
print('sha1 before', s1(a), 'after', s1(b), 'versions changed', ch, 'entries', len(a)-1, len(b)-1)
" $W/before.json $W/package-lock.json
