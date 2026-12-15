#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A Debian archive of a test's own, for a whole build that reaches no
# network (tests/offline.rs): one suite, `trixie`, in two components --
# `main`, with a root of its own -- the essential and required packages a
# build lays first, as it lays Debian's -- and the package a step installs,
# and `rescue`, with the package the initramfs takes its rescue shell from
# -- signed by a key of its own,
# whose public half is `signer.pgp`. Laid out as Debian's archive is, so that
# it is served from a directory as it stands: the release file under
# `dists/`, each index in its xz form under `by-hash/` too, the packages
# under `pool/`.
#
# Run by hand, once, with GnuPG, dpkg-deb, xz, Python and a static busybox
# at /usr/bin/busybox (Debian's busybox-static); the files it writes are
# committed. Nothing builds or runs this. The key and every signature
# are dated 2026-10-01 00:00:00 UTC, the release file says so too and names
# no Valid-Until: what the tests read never expires, and a build verifies it
# as of its own now, as every build does.
#
# The packages:
#   busybox            Essential: the shell, and the dpkg that installs
#                      every package -- busybox's applet, standing in for
#                      Debian's dpkg, which a test cannot carry with its C
#                      library and Perl; Debian's own root is laid the same
#                      way and measured in docs/measurements/0091
#   base-files         Essential: /bin a link to usr/bin, as trixie's is,
#                      the accounts and the release this is
#   init-system-helpers Essential: invoke-rc.d, which asks policy-rc.d
#                      before it starts a service, as Debian's does
#   atomos-test-boot   required: the kernel, the stub, the boot loader and
#                      the microcode a build makes a bootable file of
#   greeting 2.0-1     a file, and a maintainer script that writes another
#                      and asks invoke-rc.d to start its service: what a
#                      step installs
#   systemd            journalctl, libsystemd-shared and the libraries they
#                      link, from the machine that runs this (Debian 13)
#   libgcrypt20        libgcrypt and libgpg-error: what journalctl verifies
#                      a seal with -- these two the tools root of `atomos
#                      journal verify` asks for
#   busybox-static     a static program of the smallest kind -- it exits --
#                      where the rescue shell is: what the initramfs carries

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
at="20261001T000000"
gpg=(gpg --batch --quiet --pinentry-mode loopback --passphrase '' --faked-system-time "$at!")

rm -rf "$here/dists" "$here/pool" "$here/signer.pgp"

"${gpg[@]}" --quick-generate-key 'atomos test archive <archive@atomos.invalid>' ed25519 cert,sign never
"${gpg[@]}" --export > "$here/signer.pgp"

# A package of `name` at `version`, in `component`, holding what `tree` holds,
# with the control fields `fields` adds -- Essential, Priority, Depends.
package() {
    local name="$1" version="$2" component="$3" tree="$4" fields="${5:-}"
    local file="${name}_${version#*:}_amd64.deb"
    local pool="pool/$component/${name:0:1}/$name"
    mkdir -p "$tree/DEBIAN" "$here/$pool"
    {
        printf 'Package: %s\nVersion: %s\nArchitecture: amd64\n' "$name" "$version"
        [ -n "$fields" ] && printf '%s\n' "$fields"
        printf 'Maintainer: atomos test archive <archive@atomos.invalid>\nInstalled-Size: 1\n'
        printf 'Description: %s, for a build that reaches no network\n' "$name"
        printf ' Made by make-fixtures.sh beside it.\n'
    } > "$tree/DEBIAN/control"
    SOURCE_DATE_EPOCH=1790812800 dpkg-deb --root-owner-group -Zxz --build "$tree" \
        "$here/$pool/$file" >/dev/null
}

# The root: busybox, whose shell and dpkg install everything else.
tree="$work/busybox"
mkdir -p "$tree/usr/bin" "$tree/var/lib/dpkg/info" "$tree/var/lib/dpkg/updates"
cp /usr/bin/busybox "$tree/usr/bin/busybox"
for applet in sh dpkg; do
    ln -s busybox "$tree/usr/bin/$applet"
done
package busybox 1:1.37.0-6 main "$tree" $'Essential: yes\nPriority: required'

tree="$work/base-files"
mkdir -p "$tree/etc" "$tree/usr/lib" "$tree/usr/sbin" "$tree/var/lib" "$tree/var/tmp" "$tree/tmp" \
    "$tree/root"
chmod 1777 "$tree/tmp" "$tree/var/tmp"
ln -s usr/bin "$tree/bin"
printf 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_CODENAME=trixie\n' \
    > "$tree/usr/lib/os-release"
ln -s ../usr/lib/os-release "$tree/etc/os-release"
printf 'root:x:0:0:root:/root:/bin/sh\n' > "$tree/etc/passwd"
printf 'root:x:0:\n' > "$tree/etc/group"
package base-files 13.8 main "$tree" $'Essential: yes\nPriority: required\nPre-Depends: busybox'

# invoke-rc.d as init-system-helpers' does it, as far as a test asks: the
# policy first, and a service started only where it allows it -- here,
# written down where the tree keeps it.
tree="$work/init-system-helpers"
mkdir -p "$tree/usr/sbin"
cat > "$tree/usr/sbin/invoke-rc.d" <<'INVOKE'
#!/bin/sh
service="$1" action="$2"
if [ -x /usr/sbin/policy-rc.d ]; then
    /usr/sbin/policy-rc.d "$service" "$action"
    if [ "$?" = 101 ]; then
        echo "invoke-rc.d: policy-rc.d denied execution of $action."
        exit 0
    fi
fi
mkdir -p /var/lib/invoke-rc.d
echo "$action" > "/var/lib/invoke-rc.d/$service"
INVOKE
chmod 755 "$tree/usr/sbin/invoke-rc.d"
package init-system-helpers 1.69 main "$tree" $'Essential: yes\nPriority: required\nDepends: busybox'

# What a build makes a bootable file of: the kernel, its settings, the stub,
# the boot loader a disk starts its UKI through, the agent a vault's unit
# starts, and each vendor's microcode.
tree="$work/atomos-test-boot"
kernel=6.12.0-atomos-amd64
mkdir -p "$tree/boot" "$tree/usr/lib/systemd/boot/efi" "$tree/usr/bin" \
    "$tree/usr/lib/firmware/intel-ucode" "$tree/usr/lib/firmware/amd-ucode"
printf 'a kernel' > "$tree/boot/vmlinuz-$kernel"
printf 'CONFIG_BLK_DEV_LOOP=y\nCONFIG_SQUASHFS=y\nCONFIG_OVERLAY_FS=y\nCONFIG_SQUASHFS_ZSTD=y\n' \
    > "$tree/boot/config-$kernel"
printf 'an agent' > "$tree/usr/bin/systemd-tty-ask-password-agent"
chmod 755 "$tree/usr/bin/systemd-tty-ask-password-agent"
printf 'intel' > "$tree/usr/lib/firmware/intel-ucode/06-8e-0a"
printf 'amd' > "$tree/usr/lib/firmware/amd-ucode/microcode_amd_fam17h.bin"
# The smallest PE file the UKI's assembler accepts, as tests/common/mod.rs's
# stub() makes it: one section, `.sdmagic`, naming systemd 257's stub as
# Debian's does, which the signed PCR policy is worked out for alone
# (decision 0065).
python3 -I - "$tree/usr/lib/systemd/boot/efi/linuxx64.efi.stub" <<'PY'
import struct, sys
magic = b'#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####'
pe = bytearray(0x600)
pe[0:2] = b'MZ'
pe[0x3c:0x40] = struct.pack('<I', 0x80)
pe[0x80:0x84] = b'PE\0\0'
pe[0x84:0x86] = struct.pack('<H', 0x8664)
pe[0x86:0x88] = struct.pack('<H', 1)
pe[0x94:0x96] = struct.pack('<H', 240)
pe[0x96:0x98] = struct.pack('<H', 0x0002)
pe[0x98:0x9a] = struct.pack('<H', 0x20b)
pe[0x98 + 8:0x98 + 12] = struct.pack('<I', 0x200)
pe[0x98 + 32:0x98 + 36] = struct.pack('<I', 0x1000)
pe[0x98 + 36:0x98 + 40] = struct.pack('<I', 0x200)
pe[0x98 + 56:0x98 + 60] = struct.pack('<I', 0x2000)
pe[0x98 + 60:0x98 + 64] = struct.pack('<I', 0x400)
# Every data directory, the certificate table among them: what the build's
# signature hangs from (Q-405).
pe[0x98 + 108:0x98 + 112] = struct.pack('<I', 16)
# The one section: its name, its size loaded, where it is loaded, what the
# file holds of it and where.
entry = 0x98 + 240
pe[entry:entry + 8] = b'.sdmagic'
pe[entry + 8:entry + 24] = struct.pack('<IIII', len(magic), 0x1000, 0x200, 0x400)
pe[0x400:0x400 + len(magic)] = magic
open(sys.argv[1], 'wb').write(bytes(pe))
PY
cp "$tree/usr/lib/systemd/boot/efi/linuxx64.efi.stub" \
    "$tree/usr/lib/systemd/boot/efi/systemd-bootx64.efi"
package atomos-test-boot 1 main "$tree" 'Priority: required'

mkdir -p "$work/greeting/usr/share/greeting"
printf 'hello, again\n' > "$work/greeting/usr/share/greeting/hello"
mkdir -p "$work/greeting/DEBIAN"
cat > "$work/greeting/DEBIAN/postinst" <<'POSTINST'
#!/bin/sh
set -e
mkdir -p /var/lib/greeting
echo configured > /var/lib/greeting/state
invoke-rc.d greeting start
POSTINST
chmod 755 "$work/greeting/DEBIAN/postinst"
package greeting 2.0-1 main "$work/greeting" $'Priority: optional\nDepends: init-system-helpers'

# What `atomos journal verify` lays its tools root of (CONTRIBUTING 15.14):
# Debian 13's journalctl, copied from the machine that runs this, with
# libsystemd-shared and every library the two link -- the dynamic loader at
# the path the program names, the rest where the loader looks without a
# cache -- in one package where Debian has several; and libgcrypt, which
# journalctl loads to verify a seal, with libgpg-error. Real programs, so
# that the tools root's journalctl is asked as a machine's is.
# Labelled with the versions the machine has, and refused on any other: the
# packages say the versions their programs are, and the source that LGPL and
# GPL ask for is Debian's of those versions.
installed() {
    local have
    have="$(dpkg-query -W -f '${Version}' "$1:amd64")"
    if [ "$have" != "$2" ]; then
        echo "this machine has $1 $have, and the fixture is labelled $2: relabel both" >&2
        exit 1
    fi
}
installed systemd 257.13-1~deb13u1
installed libgcrypt20 1.11.0-7+deb13u1
tree="$work/systemd"
libraries="usr/lib/x86_64-linux-gnu"
mkdir -p "$tree/usr/bin" "$tree/$libraries/systemd" "$tree/lib64"
cp -L /usr/bin/journalctl "$tree/usr/bin/journalctl"
cp -L /usr/lib/x86_64-linux-gnu/systemd/libsystemd-shared-257.so "$tree/$libraries/systemd/"
cp -L /lib64/ld-linux-x86-64.so.2 "$tree/lib64/ld-linux-x86-64.so.2"
ldd /usr/bin/journalctl | awk '/=> \// && !/systemd-shared/ { print $1, $3 }' |
    while read -r name path; do cp -L "$path" "$tree/$libraries/$name"; done
package systemd 257.13-1~deb13u1 main "$tree" 'Priority: important'
tree="$work/libgcrypt20"
mkdir -p "$tree/$libraries"
for name in libgcrypt.so.20 libgpg-error.so.0; do
    cp -L "/usr/lib/x86_64-linux-gnu/$name" "$tree/$libraries/$name"
done
package libgcrypt20 1.11.0-7+deb13u1 main "$tree" 'Priority: optional'

# The smallest static program for x86-64: one segment, `exit(0)`.
mkdir -p "$work/busybox-static/usr/bin"
python3 -I - "$work/busybox-static/usr/bin/busybox" <<'PY'
import struct, sys
code = bytes.fromhex('b83c00000031ff0f05')  # mov eax, 60; xor edi, edi; syscall
base, start = 0x400000, 64 + 56
header = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack(
    '<HHIQQQIHHHHHH', 2, 62, 1, base + start, 64, 0, 0, 64, 56, 1, 0, 0, 0)
segment = struct.pack('<IIQQQQQQ', 1, 5, 0, base, base, start + len(code),
                      start + len(code), 0x1000)
open(sys.argv[1], 'wb').write(header + segment + code)
PY
chmod 755 "$work/busybox-static/usr/bin/busybox"
package busybox-static 1:1.37.0-1 rescue "$work/busybox-static"

# Each component's index, unpacked and in its xz form, and the latter by its
# hash too, which is where a build fetches it from.
dists="$here/dists/trixie"
for component in main rescue; do
    directory="$dists/$component/binary-amd64"
    mkdir -p "$directory/by-hash/SHA256"
    : > "$directory/Packages"
    for deb in "$here"/pool/"$component"/*/*/*.deb; do
        relative="${deb#"$here"/}"
        dpkg-deb --field "$deb" Package Version Architecture Essential Priority \
            Pre-Depends Depends Maintainer Installed-Size Description >> "$directory/Packages"
        printf 'Filename: %s\nSize: %s\nSHA256: %s\n\n' "$relative" \
            "$(stat -c %s "$deb")" "$(sha256sum "$deb" | cut -d' ' -f1)" >> "$directory/Packages"
    done
    xz --keep --force -9 "$directory/Packages"
    cp "$directory/Packages.xz" \
        "$directory/by-hash/SHA256/$(sha256sum "$directory/Packages.xz" | cut -d' ' -f1)"
done

# The release file, naming every index by its hash and size, signed inline.
{
    printf 'Origin: atomos\nLabel: atomos test archive\nSuite: trixie\nCodename: trixie\n'
    printf 'Date: Thu, 01 Oct 2026 00:00:00 UTC\nAcquire-By-Hash: yes\n'
    printf 'Architectures: amd64\nComponents: main rescue\n'
    printf 'Description: a Debian archive of a test of its own\nSHA256:\n'
    for component in main rescue; do
        for name in Packages Packages.xz; do
            path="$component/binary-amd64/$name"
            printf ' %s %16s %s\n' "$(sha256sum "$dists/$path" | cut -d' ' -f1)" \
                "$(stat -c %s "$dists/$path")" "$path"
        done
    done
} | "${gpg[@]}" --clearsign --digest-algo SHA256 > "$dists/InRelease"
