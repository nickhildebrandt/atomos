#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# IANA's IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890), as
# the CSV files IANA publishes, each named by the date of the registry's last
# update as its XML says it. Run by hand, when IANA updates one; the files it
# writes are committed, and `tests/filtering.rs` holds
# `atomos_config::filtering::BOGONS` and `atomos_config::ipv6::BOGONS` to
# them. Nothing builds or runs this. Line ends are made Unix's, as the
# repository keeps every text file.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
base="https://www.iana.org/assignments"
for registry in iana-ipv4-special-registry iana-ipv6-special-registry; do
    updated="$(curl -fsS "$base/$registry/$registry.xml" \
        | sed -n 's|^ *<updated>\([0-9-]*\)</updated>|\1|p' | head -n 1)"
    curl -fsS "$base/$registry/$registry-1.csv" | tr -d '\r' > "$here/$registry-$updated.csv"
done
