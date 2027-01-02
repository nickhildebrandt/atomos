#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
# Round 3: build backends pinned to what the projects ask; direct-URL wheels as files.
set -u
L=/var/tmp/ecosystemrecipes-lab; mkdir -p $L/logs $L/out
R="bash docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/run.sh"
rm -rf $L/backends3
timeout 300 python3 -I docs/measurements/0399-real-projects-built-without-a-network-from-their-own-locks/scripts/backends.py $L/backends3 setuptools wheel "flit-core<4" hatchling packaging pathspec pluggy trove-classifiers tomlkit pdm-backend > $L/logs/backends3.log 2>&1; echo "backends exit=$?"; cat $L/logs/backends3.log
B=$L/backends3
BACKENDS=$B $R uv flask 49943b5a94413a530761350f04e896f76e8d620e backends3 -- bash -c 'set -o pipefail; flask --version && python -m pytest --collect-only -q tests | tail -n 2' > $L/logs/lane3-uv.log 2>&1 &
BACKENDS=$B $R uv posting 0ce7d887c90a02c24562bc9650add5037e393029 backends3 -- bash -c 'set -o pipefail; posting --help | head -n 5' > $L/logs/lane3-uv2.log 2>&1 &
EXPORT_ARGS="--all-extras --all-groups" BACKENDS=$B $R uv fastapi a2041abbd9a840b67d3e0567852ac548303bbdde allgroups -- bash -c 'python -c "import fastapi, jieba; print(fastapi.__version__)" && python -m pytest --collect-only -q tests 2>&1 | grep -v "^tests/" | tail -n 25' > $L/logs/lane3-uv3.log 2>&1 &
REWRITE_URLS=1 EXPORT_ARGS=--no-dev ALLOW_HOSTS=github.com,download.pytorch.org BACKENDS=$B PROJECT_PATH=skip $R uv paperless-ngx 1965f35d70899bfe21f256463d4a222ac278edde hostsfiles -- bash -c 'cd src && PAPERLESS_DATA_DIR=/var/tmp/ecosystemrecipes-lab/out/pd PAPERLESS_MEDIA_ROOT=/var/tmp/ecosystemrecipes-lab/out/pm python manage.py check' > $L/logs/lane3-uv4.log 2>&1 &
wait
grep -h '^RESULT\|fetch exit\|backends exit' $L/logs/lane3-*.log
