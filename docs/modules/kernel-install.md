# kernel-install

Installs the kernel, systemd, the systemd-boot UKI stub, and (when
configured) microcode and firmware blobs into the rootfs. This is the
first module of every build because the output stage cannot assemble
a UKI without these artifacts.

`kernel-install` does additional work that is not visible in the
parameter list:

- Enables `contrib` and `non-free-firmware` apt components when not
  disabled (Debian moved firmware blobs out of `main`).
- Injects a dummy `linux-initramfs-tool` dpkg record before running
  apt so the kernel package's `initramfs-tools | dracut` OR-dependency
  is satisfied without pulling in initramfs-tools. Atomos builds its
  own initramfs in the output stage; saving the alternative tree
  trims several megabytes from the squashfs and removes the
  misleading `update-initramfs` warnings during install.

## Parameters

| Field | Type | Default | Notes |
| --- | --- | --- | --- |
| `packages` | `[]string` | see below | Override the default package list. |
| `enableNonFreeFirmware` | `bool` | `true` | Set false for strictly-main-only images. |

The default `packages` set is:

```
linux-image-amd64
firmware-linux
amd64-microcode
intel-microcode
systemd
systemd-sysv
systemd-boot-efi
fakeroot
kmod
zstd
```

## Example

Plain (use defaults):

```yaml
- id: kernel
  module: kernel-install
```

Custom (e.g. backports kernel):

```yaml
- id: kernel
  module: kernel-install
  with:
    packages:
      - linux-image-6.13-amd64
      - systemd
      - systemd-sysv
      - systemd-boot-efi
      - fakeroot
```

## Auto-derived tests

**What is verified:** the kernel and the systemd packages we depend
on are actually installed, AND the on-disk artifacts the UKI builder
needs (the kernel image and the systemd-boot stub) are present.
Without all three, the build still produces an EFI but the image
will not boot.

For each package in the effective list:

- `kernel-install:dpkg-s/<pkg>` (level 2) — `dpkg -s <pkg>` reports
  `Status: install ok installed`.

Plus two artifact checks:

- `kernel-install:vmlinuz-present` (level 1) — `/boot/vmlinuz-*` glob
  resolves to at least one path.
- `kernel-install:linuxx64-stub` (level 1) —
  `/usr/lib/systemd/boot/efi/linuxx64.efi.stub` exists and is a
  regular file (the systemd-boot UKI stub the output stage appends
  sections to).
