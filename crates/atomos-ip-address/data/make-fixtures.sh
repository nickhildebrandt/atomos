#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# IANA's registries the scope table of atomos-ip-address is held to (decision
# 0364): the IPv4 and IPv6 Special-Purpose Address Registries (RFC 6890) and
# the IPv4 and IPv6 Address Space registries, each as the CSV file IANA
# publishes, named by the date of the registry's last update as its XML
# says it. Run by hand, when IANA updates one; the files it writes are
# committed, and `tests/registry.rs` generates the table
# `atomos_ip_address::BLOCKS` (`src/table.rs`) from them under
# `ATOMOS_BLESS=1` and holds it to them otherwise. Nothing builds or runs
# this. Line ends are made Unix's, as the repository keeps every text file.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
base="https://www.iana.org/assignments"
# Each registry, and the name of its CSV file beside its XML.
for pair in \
    iana-ipv4-special-registry:iana-ipv4-special-registry-1 \
    iana-ipv6-special-registry:iana-ipv6-special-registry-1 \
    ipv4-address-space:ipv4-address-space \
    ipv6-address-space:ipv6-address-space-1; do
    registry="${pair%%:*}"
    csv="${pair#*:}"
    updated="$(curl -fsS "$base/$registry/$registry.xml" \
        | sed -n 's|^ *<updated>\([0-9-]*\)</updated>|\1|p' | head -n 1)"
    curl -fsS "$base/$registry/$csv.csv" | tr -d '\r' > "$here/$registry-$updated.csv"
done
