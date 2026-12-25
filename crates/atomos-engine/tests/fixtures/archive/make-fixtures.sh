#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A Debian archive of a test's own, for a whole build that reaches no
# network (tests/offline.rs): one suite, `trixie`, in two components --
# `main`, with a root of its own -- the essential and required packages a
# build lays first, as it lays Debian's -- and the package a step installs,
# and `extra`, a second component (its name the fixture's) with one more
# package, which a build installs as any other -- signed by a key of its own,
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
#                      and the release this is in os-release and
#                      debian_version
#   base-passwd        Essential: the accounts and groups every Debian
#                      system has, base-passwd's own two tables as
#                      atomos-config carries them (decision 0026), which a
#                      build holds the image's accounts to (roadmap M15.108)
#   init-system-helpers Essential: invoke-rc.d, which asks policy-rc.d
#                      before it starts a service, as Debian's does
#   atomos-test-boot   required: the kernel with depmod's files, the stub,
#                      the boot loader and the microcode a build makes a
#                      bootable file of
#   greeting 2.0-1     a file, and a maintainer script that writes another
#                      and asks invoke-rc.d to start its service: what a
#                      step installs
#   exits              a static program of the smallest kind -- it exits --
#                      in the second component, installed as any package
#   pulseaudio         a sound server beside PipeWire, holding nothing: what
#                      the build refuses before a step runs (M22.147)
#   sound-panel        holding nothing, it depends on pulseaudio: a server
#                      only another package needs, refused the same way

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
mkdir -p "$tree/etc" "$tree/usr/lib" "$tree/usr/sbin" "$tree/var/lib" "$tree/tmp" "$tree/root"
chmod 1777 "$tree/tmp"
ln -s usr/bin "$tree/bin"
printf 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_CODENAME=trixie\n' \
    > "$tree/usr/lib/os-release"
ln -s ../usr/lib/os-release "$tree/etc/os-release"
# The point release, as base-files says which Debian its packages are: what a
# build holds to the one Debian it builds on, once the identity module has
# made os-release atomos's (decision 0044).
printf '13.8\n' > "$tree/etc/debian_version"
package base-files 13.8 main "$tree" $'Essential: yes\nPriority: required\nPre-Depends: busybox'

tree="$work/base-passwd"
mkdir -p "$tree/etc"
tables="$here/../../../../atomos-config/data/base-passwd"
cp "$tables/passwd.master" "$tree/etc/passwd"
cp "$tables/group.master" "$tree/etc/group"
package base-passwd 3.6.7 main "$tree" $'Essential: yes\nPriority: required'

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
# Its settings: every module below built in, as modules.builtin says, and
# what the build asks of the configuration itself -- squashfs's zstd and
# dm-verity's parity (atomos_engine::deliver's BUILT_IN).
printf 'CONFIG_%s=y\n' SQUASHFS SQUASHFS_ZSTD OVERLAY_FS BLK_DEV_DM DM_BUFIO REED_SOLOMON \
    DM_VERITY DM_VERITY_FEC CRYPTO_USER_API CRYPTO_USER_API_HASH EFIVAR_FS \
    > "$tree/boot/config-$kernel"
# The files depmod writes for it, as a kernel's package carries them: a
# kernel with every module atomos-init loads built in -- the system's file
# systems, dm-verity with what it needs, the kernel's hash for programs and
# the EFI variables -- and none beside it (roadmap M15.71).
modules="$tree/usr/lib/modules/$kernel"
mkdir -p "$modules"
: > "$modules/modules.dep"
printf '# Soft dependencies extracted from modules themselves.\n' > "$modules/modules.softdep"
printf '# Weak dependencies extracted from modules themselves.\n' > "$modules/modules.weakdep"
printf '# Aliases extracted from modules themselves.\n' > "$modules/modules.alias"
printf 'kernel/%s.ko\n' fs/squashfs/squashfs fs/overlayfs/overlay drivers/md/dm-mod \
    drivers/md/dm-bufio lib/reed_solomon/reed_solomon drivers/md/dm-verity crypto/af_alg \
    crypto/algif_hash fs/efivarfs/efivarfs > "$modules/modules.builtin"
printf 'an agent' > "$tree/usr/bin/systemd-tty-ask-password-agent"
chmod 755 "$tree/usr/bin/systemd-tty-ask-password-agent"
printf 'intel' > "$tree/usr/lib/firmware/intel-ucode/06-8e-0a"
printf 'amd' > "$tree/usr/lib/firmware/amd-ucode/microcode_amd_fam17h.bin"
# The smallest PE file the UKI's assembler accepts, as tests/common/mod.rs's
# stub() makes it: one section, `.sdmagic`, naming systemd 257's stub as
# Debian's does, which the signed PCR policy is worked out for alone
# (decision 0065), and its headers ending where Debian's stub's do, at
# 0x600: room for the section headers of every image's UKI, its profiles'
# among them (decision 0260).
python3 -I - "$tree/usr/lib/systemd/boot/efi/linuxx64.efi.stub" <<'PY'
import struct, sys
magic = b'#### LoaderInfo: systemd-stub 257.13-1~deb13u1 ####'
pe = bytearray(0x800)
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
pe[0x98 + 60:0x98 + 64] = struct.pack('<I', 0x600)
# Every data directory, the certificate table among them: what the build's
# signature hangs from (Q-405).
pe[0x98 + 108:0x98 + 112] = struct.pack('<I', 16)
# The one section: its name, its size loaded, where it is loaded, what the
# file holds of it and where.
entry = 0x98 + 240
pe[entry:entry + 8] = b'.sdmagic'
pe[entry + 8:entry + 24] = struct.pack('<IIII', len(magic), 0x1000, 0x200, 0x600)
pe[0x600:0x600 + len(magic)] = magic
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

# A sound server beside PipeWire and a package that needs it, each holding
# nothing: no image may carry the first (roadmap M22.147).
mkdir -p "$work/pulseaudio" "$work/sound-panel"
package pulseaudio 17.0-1 main "$work/pulseaudio" 'Priority: optional'
package sound-panel 1.0-1 main "$work/sound-panel" $'Priority: optional\nDepends: pulseaudio'

# The smallest static program for x86-64: one segment, `exit(0)`.
mkdir -p "$work/exits/usr/bin"
python3 -I - "$work/exits/usr/bin/exits" <<'PY'
import struct, sys
code = bytes.fromhex('b83c00000031ff0f05')  # mov eax, 60; xor edi, edi; syscall
base, start = 0x400000, 64 + 56
header = b'\x7fELF' + bytes([2, 1, 1, 0]) + bytes(8) + struct.pack(
    '<HHIQQQIHHHHHH', 2, 62, 1, base + start, 64, 0, 0, 64, 56, 1, 0, 0, 0)
segment = struct.pack('<IIQQQQQQ', 1, 5, 0, base, base, start + len(code),
                      start + len(code), 0x1000)
open(sys.argv[1], 'wb').write(header + segment + code)
PY
chmod 755 "$work/exits/usr/bin/exits"
package exits 1.0-1 extra "$work/exits"

# Each component's index, unpacked and in its xz form, and the latter by its
# hash too, which is where a build fetches it from.
dists="$here/dists/trixie"
for component in main extra; do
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
    printf 'Architectures: amd64\nComponents: main extra\n'
    printf 'Description: a Debian archive of a test of its own\nSHA256:\n'
    for component in main extra; do
        for name in Packages Packages.xz; do
            path="$component/binary-amd64/$name"
            printf ' %s %16s %s\n' "$(sha256sum "$dists/$path" | cut -d' ' -f1)" \
                "$(stat -c %s "$dists/$path")" "$path"
        done
    done
} | "${gpg[@]}" --clearsign --digest-algo SHA256 > "$dists/InRelease"
