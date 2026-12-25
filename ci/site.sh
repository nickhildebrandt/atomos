#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The atomos website, built ready to upload (CONTRIBUTING §8b, roadmap
# M14.47): the manual's diagrams drawn, the manual built, then the site
# with it into one directory,
# target/site/ -- its public/ what a web server publishes, uploaded whole;
# beside it README-DEPLOY.txt, which says what is still to be done before
# it is published and which file of headers belongs to which server, and
# those for nginx (nginx.conf).
#
#   ci/site.sh [--url <address>] [--release <directory>]
#              [--impressum <file>] [--draft]
#
# Every argument goes to `cargo xtask site build` as it is: the address the
# site is published at (a placeholder without one), the release the
# download page offers, the Impressum's text file kept outside the
# repository, and --draft to look at a figure not measured yet as its gap.
# The build is dated by the revision's day, the date part of the commit's
# time ci/revision.py states (decision 0068): security.txt expires 364 days
# after it, and the same commit gives the same bytes. The build checks its own output and fails on
# what it finds. It uploads nothing: publishing is the owner's. One command
# from a fresh checkout: the diagrams the manual draws into its pages are
# rendered first (ci/manual-diagrams.sh, into the target directory cargo
# states), as the docbuild stage renders them.
set -euo pipefail

checkout="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$checkout"
stated="$(python3 -I ci/revision.py "$checkout")"
committed="${stated#*ATOMOS_COMMIT_DATE=}"
day="${committed%%T*}"

ci/manual-diagrams.sh
cargo xtask manual build
cargo xtask site build --date "$day" "$@"
