#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Releases of a Wayland project of the protocol tasks' tests' own
# (src/wayland.rs), as freedesktop.org publishes them: an xz-compressed
# tarball and its binary detached signature, made by a key of the tests'
# own whose public half is `signer.pgp`; and one of wlroots, a gzip-compressed
# tarball, as wlroots publishes them.
#
#   wayland-9.1.0.tar.xz   the protocol at protocol/wayland.xml, version 2
#   wayland-9.2.0.tar.xz   no protocol at all: a README alone
#   wayland-9.3.0.tar.xz   no tarball: text, signed all the same
#   wayland-9.4.0.tar.xz   protocol/wayland.xml past the reader's 4 MiB
#   wayland-9.5.0.tar.xz   protocol/wayland.xml that reads and does not
#                          generate: an argument names an interface no
#                          protocol has
#   wlroots-9.1.0.tar.gz   the protocol wlr_tiny at protocol/wlr-tiny.xml
#
# Run by hand, once, with GnuPG, tar, xz and gzip; the files it writes are
# committed. Nothing builds or runs this. The key and the signatures are
# dated 2026-10-01 00:00:00 UTC, and the key never expires.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'gpgconf --kill gpg-agent; rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
at="20261001T000000"
gpg=(gpg --batch --yes --quiet --pinentry-mode loopback --passphrase '' --faked-system-time "$at!")

"${gpg[@]}" --quick-generate-key 'atomos test' ed25519 sign never
"${gpg[@]}" --export > "$here/signer.pgp"

protocol() {
    cat <<XML
<?xml version="1.0" encoding="UTF-8"?>
<protocol name="wayland">
  <interface name="wl_tiny" version="$1">
    <request name="ping"/>
  </interface>
</protocol>
XML
}

tarball() {
    (cd "$work/$1" && tar --format=ustar --owner=0 --group=0 --numeric-owner \
        --mtime=@1790812800 --sort=name -cf - "$1") | xz -9 > "$here/$1.tar.xz"
    "${gpg[@]}" --detach-sign --digest-algo SHA512 --output "$here/$1.tar.xz.sig" "$here/$1.tar.xz"
}

mkdir -p "$work/wayland-9.1.0/wayland-9.1.0/protocol"
protocol 2 > "$work/wayland-9.1.0/wayland-9.1.0/protocol/wayland.xml"
tarball wayland-9.1.0

mkdir -p "$work/wayland-9.2.0/wayland-9.2.0"
echo 'No protocol here.' > "$work/wayland-9.2.0/wayland-9.2.0/README"
tarball wayland-9.2.0

mkdir -p "$work/wayland-9.4.0/wayland-9.4.0/protocol"
{
    printf '<?xml version="1.0" encoding="UTF-8"?>\n<!-- '
    head -c 4194304 /dev/zero | tr '\0' x
    printf ' -->\n'
    protocol 4 | tail -n +2
} > "$work/wayland-9.4.0/wayland-9.4.0/protocol/wayland.xml"
tarball wayland-9.4.0

mkdir -p "$work/wayland-9.5.0/wayland-9.5.0/protocol"
cat > "$work/wayland-9.5.0/wayland-9.5.0/protocol/wayland.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<protocol name="wayland">
  <interface name="wl_tiny" version="5">
    <request name="ping">
      <arg name="other" type="object" interface="wl_elsewhere"/>
    </request>
  </interface>
</protocol>
XML
tarball wayland-9.5.0

mkdir -p "$work/wlroots-9.1.0/wlroots-9.1.0/protocol"
cat > "$work/wlroots-9.1.0/wlroots-9.1.0/protocol/wlr-tiny.xml" <<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<protocol name="wlr_tiny">
  <interface name="wlr_tiny" version="2">
    <request name="ping"/>
  </interface>
</protocol>
XML
(cd "$work/wlroots-9.1.0" && tar --format=ustar --owner=0 --group=0 --numeric-owner \
    --mtime=@1790812800 --sort=name -cf - wlroots-9.1.0) | gzip -9 -n > "$here/wlroots-9.1.0.tar.gz"
"${gpg[@]}" --detach-sign --digest-algo SHA512 --output "$here/wlroots-9.1.0.tar.gz.sig" \
    "$here/wlroots-9.1.0.tar.gz"

printf 'not a tarball\n' > "$here/wayland-9.3.0.tar.xz"
"${gpg[@]}" --detach-sign --digest-algo SHA512 --output "$here/wayland-9.3.0.tar.xz.sig" \
    "$here/wayland-9.3.0.tar.xz"

protocol 1 > "$here/wayland.xml"
