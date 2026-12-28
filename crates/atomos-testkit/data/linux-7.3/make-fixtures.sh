#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# The depmod files and .modinfo sections atomos_testkit::kernel_module
# carries -- read by atomos-kernel-modules' tests/tree.rs and
# tests/modinfo.rs and by atomos-engine's initramfs differential -- as
# Linux 7.3.10 and kmod's depmod write them: a defconfig with the
# boot storage (ATA, NVMe, SCSI, virtio, USB storage and hosts, MMC), the
# device mapper's dm-verity, ext4, FAT, squashfs, overlay, efivarfs, pmem
# and a few drivers that ask for firmware (r8169, e100, iwlwifi) built as
# modules, compressed with zstd. Of the modules, only the .modinfo section
# is kept -- what a module says about itself, without its code.
#
# The tarball is checked against the stable maintainer's signature, the key
# named by its fingerprint. The seeds are upstream's defconfig, not atomos's
# own kernel configuration (roadmap M24.13, the recipe linux of
# atomos-recipe), which builds dm-verity, squashfs and efivarfs in where
# these fixtures hold them as modules: they are made again from that
# recipe's output, with the tests that read them, when the images and the
# test kit's guests move onto it (`INITRD=No`; roadmap M24.13's remainder,
# named in M15.71's Left too).
#
# Run from this directory on a build machine: it needs curl, gpg, xz, zstd,
# objcopy, depmod (kmod) and the kernel's build tools (gcc, make, flex,
# bison, bc, libelf, libssl headers); the build takes a few minutes on 32
# cores and about 3 GiB in TMPDIR.
set -euo pipefail
version=7.3.10
stable_key=647F28654894E3BD457199BE38DBBDC86092693E
export LC_ALL=C.UTF-8 TZ=UTC
umask 022
here=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

curl -sSfLO "https://mirrors.edge.kernel.org/pub/linux/kernel/v7.x/linux-$version.tar.xz"
curl -sSfLO "https://mirrors.edge.kernel.org/pub/linux/kernel/v7.x/linux-$version.tar.sign"
export GNUPGHOME="$work/gnupg"
mkdir -m 700 "$GNUPGHOME"
gpg --batch --quiet --keyserver hkps://keyserver.ubuntu.com --recv-keys "$stable_key"
xz -cd "linux-$version.tar.xz" \
	| gpg --batch --status-fd 1 --verify "linux-$version.tar.sign" - 2>/dev/null \
	| grep -q "^\[GNUPG:\] VALIDSIG $stable_key "
xz -cd "linux-$version.tar.xz" | tar x
cd "linux-$version"

make -s defconfig
for option in ATA SATA_AHCI ATA_PIIX BLK_DEV_NVME NVME_CORE BLK_DEV_SD \
	SCSI_VIRTIO VIRTIO_BLK USB_STORAGE USB_UAS USB_XHCI_HCD USB_XHCI_PCI \
	USB_EHCI_HCD USB_EHCI_PCI USB_OHCI_HCD USB_OHCI_HCD_PCI USB_UHCI_HCD \
	MMC MMC_BLOCK MMC_SDHCI MMC_SDHCI_PCI BLK_DEV_DM DM_VERITY \
	CRYPTO_USER_API_HASH EFIVAR_FS SQUASHFS OVERLAY_FS EXT4_FS JBD2 FAT_FS \
	VFAT_FS NLS_CODEPAGE_437 NLS_ASCII CRYPTO_CRC32C CRYPTO_CRC32C_INTEL \
	VIRTIO_PMEM LIBNVDIMM BLK_DEV_PMEM R8169 REALTEK_PHY E100 CFG80211 \
	MAC80211 IWLWIFI IWLMVM IWLDVM; do
	scripts/config --module "$option"
done
scripts/config --enable MD --enable DM_VERITY_FEC --enable SQUASHFS_ZSTD \
	--enable MODULE_COMPRESS --enable MODULE_COMPRESS_ZSTD \
	--disable MODULE_COMPRESS_NONE --disable DEBUG_INFO --enable DEBUG_INFO_NONE
make -s olddefconfig
make -s -j"$(nproc)" vmlinux modules
make -s modules_install INSTALL_MOD_PATH="$work/out" DEPMOD=/usr/sbin/depmod

tree="$work/out/lib/modules/$version"
for file in modules.dep modules.softdep modules.weakdep modules.alias modules.builtin; do
	cp "$tree/$file" "$here/$file"
done
for module in dm-verity e100 efivarfs ext4 r8169 squashfs; do
	path=$(grep -E "(^|/)$module\.ko\.zst:" "$tree/modules.dep" | cut -d: -f1)
	zstd -qdc "$tree/$path" > "$work/$module.ko"
	objcopy --only-section=.modinfo "$work/$module.ko" "$here/$module.modinfo.o"
done
