#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
set -u
timeout 600 python3 -I docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/sha1check.py /var/tmp/ecosystemrecipes-lab/src/npm-jellyfin-web/package-lock.json
L=/var/tmp/ecosystemrecipes-lab; T=$L/tamper; UV=$(echo $L/tools/uv/uv-*/uv)
NET=(timeout 1200 unshare --user --map-root-user --net --)
echo "== uv: werkzeug wheel still a valid zip, one file added, --require-hashes"
rm -rf $T/wheels2 $T/venv2 $T/uvcache2; cp -a $L/wheels/flask $T/wheels2; w=$(ls $T/wheels2/werkzeug-*.whl); python3 -I docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/tamper.py addfile $w
"${NET[@]}" env -i HOME=$T/h PATH=/usr/bin:/bin UV_CACHE_DIR=$T/uvcache2 UV_PYTHON_DOWNLOADS=never UV_NO_CONFIG=1 $UV venv --offline --python /usr/bin/python3 $T/venv2 > /dev/null 2>&1
"${NET[@]}" env -i HOME=$T/h PATH=/usr/bin:/bin UV_CACHE_DIR=$T/uvcache2 UV_PYTHON_DOWNLOADS=never UV_NO_CONFIG=1 VIRTUAL_ENV=$T/venv2 $UV pip install --offline --no-index --find-links $T/wheels2 --require-hashes -r $T/req.txt > $T/uv2.log 2>&1; echo "RESULT uv-tamper2 exit=$?"; grep -v "^\s*$" $T/uv2.log | tail -n 8
