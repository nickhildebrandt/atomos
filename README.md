# atomos

Build bootable, embedded operating system images from a YAML config — one EFI
file out, every step cached like Docker, no shell scripts.

## What atomos is

`atomos` turns a short YAML file into a single Unified Kernel Image (UKI): one
`.efi` binary that contains a Linux kernel, an initramfs holding the entire
root filesystem, the kernel command line, and OS metadata. UEFI firmware loads
and runs that file directly — no GRUB, no second-stage bootloader, no separate
kernel/initrd files to manage.

The image is produced by a content-addressed pipeline:

1. Pull the official Debian rootfs from an OCI registry.
2. Run an ordered list of modules (compiled-in Go packages) that customise the
   rootfs — install packages, copy files, set timezone, declare a hostname,
   add fstab entries for labeled btrfs volumes, and so on.
3. Pack the finished rootfs as a zstd-compressed cpio initramfs.
4. Assemble the UKI by appending PE sections to the systemd `linuxx64.efi.stub`
   that ships in the rootfs.

Every step in this pipeline is cached by content digest. Re-running a build
that changed nothing is sub-second; changing one step invalidates only that
step's layer and everything after it.

## What atomos solves

Most embedded-Debian build tooling falls into two camps. Either it is a stack
of shell scripts that wrap `mmdebstrap` and `cpio` and `ukify` (slow,
hard to test, hard to extend), or it is a containers-and-orchestration story
that does not produce a bootable single-file image. `atomos` exists to give a
small project a third option:

- **One Go binary, no host packages.** No `mmdebstrap`, no `systemd-nspawn`,
  no `cpio`, no `ukify`, no `objcopy`. The Debian rootfs comes from the
  official OCI image.
- **Rootless builds.** A user namespace with a single-uid map plus `fakeroot`
  inside the chroot — the same model `mmdebstrap --mode=unshare` uses. No
  setuid helpers required on the host.
- **Docker-style caching.** Re-running after editing one step is fast.
  Failed builds resume from the last successful step.
- **Custom modules in Go, not shell.** A module is a typed Go package that
  imports `internal/modulekit`. It receives a structured config from YAML, a
  scoped logger, an executor, and a path-traversal-safe rootfs handle.
- **Test-driven.** Pure-Go logic targets 100% line coverage. Integration tests
  build a real rootfs end-to-end. A QEMU smoke test boots the produced UKI
  under OVMF and asserts a clean shutdown.

`atomos` does **not** install bootloaders, partition disks, or write to the
target machine. It produces the `.efi` file. How that file ends up on the
target is left to a separate concern (a USB live medium, an installer, an
update channel — out of scope for v1).

## Quick install

Build from source. Requires Go ≥ 1.22.

```
git clone <repository-url> atomos
cd atomos
make build
sudo install -m 0755 atomos /usr/local/bin/atomos
```

Or run without installing:

```
./atomos build examples/minimal.atomos.yaml
```

## Hello world

```yaml
# atomos.yaml
schema: 1
name: hello

bootstrap:
  source: oci
  image: debian:stable

cache:
  dir: ~/.cache/atomos
  backend: auto

output:
  dir: ./artifacts
  initramfs:
    compression: zstd
    level: 9
  uki:
    cmdline: [rw, quiet, loglevel=3]

steps:
  - id: kernel
    module: kernel-install
    with:
      packages:
        - linux-image-amd64
        - systemd
        - systemd-sysv
        - systemd-boot-efi
        - fakeroot

  - id: host
    module: hostname
    with:
      hostname: hello
```

```
atomos build atomos.yaml
ls artifacts/
# hello.efi  hello.efi.sha256  build.manifest.json
```

The first run downloads the Debian OCI image and runs every step. The second
run is sub-second — every layer is a cache hit.

## CLI commands

| Command | Purpose |
|---|---|
| `atomos build <config.yaml>` | Run the pipeline. Writes `<output.dir>/<name>.efi` and updates `atomos.lock`. |
| `atomos build <config.yaml> --refresh` | Re-resolve `bootstrap.image` tag → digest before building. Drops the lockfile pin. |
| `atomos validate <config.yaml>` | Validate config and every module's `with:` schema. No build, no network. |
| `atomos cache prune` | Garbage-collect cached layers no longer reachable from any recent build manifest. |
| `atomos cache info` | Print cache dir, selected backend (tar/btrfs), total size, layer count. |
| `atomos version` | Print atomos version, Go runtime, selected cache backend. |

Global flags: `--log-level={debug,info,warn,error}`, `--cache-dir=<path>`, `--no-color`.

## YAML reference

See the spec at
[`docs/superpowers/specs/2026-05-02-atomos-foundation-design.md`](docs/superpowers/specs/2026-05-02-atomos-foundation-design.md)
for the full schema, the typed config of every module, and the cache key
formula. A short summary:

- `schema: 1` — schema version.
- `name: <string>` — output basename, produces `<name>.efi`.
- `bootstrap.source: oci`, `bootstrap.image: debian:stable` — the only source
  in v1.
- `cache.backend: auto` — picks btrfs subvolumes if available, tar fallback
  otherwise.
- `output.uki.cmdline: [...]` — kernel command line baked into the UKI.
- `steps:` — ordered list of `{id, module, with}`. Must include the two
  required modules: `kernel-install` and `hostname`.

## Built-in modules

| Module | Required | Purpose |
|---|---|---|
| `kernel-install` | yes | install kernel, systemd, UKI stub, and microcode/firmware |
| `hostname` | yes | write `/etc/hostname` and `/etc/hosts` |
| `apt-install` | no | install arbitrary `.deb` packages |
| `file-copy` | no | copy host files into the rootfs |
| `btrfs-mount` | no | add fstab entries for a labeled btrfs volume + subvolume binds |
| `timezone` | no | set system timezone |
| `keyboard` | no | set keyboard layout (XKB) |
| `locale` | no | generate locales and set the default |

The engine **refuses to build** if either required module is missing from
`steps`. Adding a third-party module means writing a Go package that imports
`internal/modulekit` and registers itself; the build tag for first-party
modules lives at `internal/modules/all`.

## Caching and reproducibility

- Cache layout: `<cache-dir>/blobs/sha256/<digest>.tar.zst` (tar driver) or
  `<cache-dir>/subvols/<digest>` (btrfs driver). Auto-detected.
- Each step's cache key is `SHA256(parent || atomos_version || module_id ||
  canonical_yaml(with) || aux_inputs)`. Modules that read host-side files
  (e.g. `file-copy`) hash file content; the YAML alone is not enough.
- The first successful build writes `atomos.lock` next to the YAML, pinning
  the resolved OCI digest. Subsequent builds reuse the pin until you pass
  `--refresh`.
- Failed builds preserve the failing step's working rootfs at
  `<cache-dir>/scratch/<step-id>-<short-key>/` for inspection. `cache prune`
  cleans these up.

## Dependencies

### To run `atomos build` (after the binary is built)

| Requirement | Mandatory | Notes |
|---|---|---|
| Linux kernel with `unprivileged_userns_clone=1` | **yes** | Default on Debian, Fedora, Arch. Ubuntu may need a sysctl flip. |
| Internet (first build only) | **yes (once)** | To pull the Debian OCI image. Subsequent builds are offline. |
| btrfs filesystem under cache dir | optional | Enables the btrfs cache backend. Without it the tar backend is used automatically. |
| btrfs kernel module loaded | optional | Same — only needed for btrfs backend. |

There are **no required userspace packages** on the host. Everything atomos
needs at build time — OCI client, cpio writer, zstd compressor, btrfs ioctls,
PE writer, FAT32 image creation — is linked into the binary.

### To build `atomos` from source

| Requirement | Mandatory | Notes |
|---|---|---|
| Go ≥ 1.22 | yes | We use Go 1.24's `*os.Root` for path-traversal-safe rootfs ops. Go 1.22 works with a small back-port shim; recommend ≥ 1.24. |
| `make` | yes | Drives `make build`, `make test`, `make lint`. |
| `git` | yes | Just to clone. |

### To run the test suite

| Requirement | Mandatory | Notes |
|---|---|---|
| `go` toolchain | yes | Same version as for build. |
| `qemu-system-x86_64` | only for QEMU smoke test | The QEMU test calls `t.Skip()` if absent. Other tests run without it. |
| `ovmf` package (UEFI firmware) | only for QEMU smoke test | Same — skipped if absent. Path is auto-discovered (`/usr/share/OVMF/OVMF_CODE.fd`). |

### Inside the produced rootfs (installed automatically by `kernel-install`)

The build pipeline puts these into the image — they are not host requirements,
they are image contents:

- `linux-image-amd64` (the kernel)
- `systemd`, `systemd-sysv` (PID 1 and SysV init compatibility)
- `systemd-boot-efi` (provides `/usr/lib/systemd/boot/efi/linuxx64.efi.stub`,
  read by atomos at UKI assembly time)
- `fakeroot` (used inside the chroot when postinst scripts chown to non-root)
- Anything additional listed in `kernel-install.with.packages` (e.g. firmware,
  microcode) and in any later `apt-install` steps

## Status

Pre-1.0. Schema version `1`. Breaking changes will bump the schema and be
called out in release notes.

## License

To be decided before public release.
