#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# IANA's IPv4 Special-Purpose Address Registry (RFC 6890), as the CSV file
# IANA publishes, named by the date of the registry's last update as its XML
# says it. Run by hand, when IANA updates it; the file it writes is
# committed, and `tests/it/filtering.rs` holds `atomos_config::filtering::BOGONS`
# to it. Nothing builds or runs this. Line ends are made Unix's, as the
# repository keeps every text file. IPv6 is off on every machine, and the
# firewall filters IPv4 alone.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
base="https://www.iana.org/assignments"
registry="iana-ipv4-special-registry"
updated="$(curl -fsS "$base/$registry/$registry.xml" \
    | sed -n 's|^ *<updated>\([0-9-]*\)</updated>|\1|p' | head -n 1)"
curl -fsS "$base/$registry/$registry-1.csv" | tr -d '\r' > "$here/$registry-$updated.csv"
