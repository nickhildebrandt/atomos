# 0227 -- Where the running root hash is read, and what each source exposes

**Date:** 2026-12-23
**Question:** `atomos-update` holds the manifest of the version that runs,
and every update, to the root hash the running system was verified
against (decision 0078, check 5). Until roadmap M9.77 it read a file
`atomos-init` wrote for it, `/run/atomos-init/root-hash`, bound into the
writer's and the reporter's sandboxes -- a mark file between two of
atomos's programs, which the owner's rule of 2026-12-23 (07:20) removes.
Which source of the kernel's or the signed command line's can the
updater read instead, and what does each expose to the units that read
it, the writer (`atomos-update-push-{a,b}@.service`) and the reporter
(`atomos-update-report@.service`)?
**Answer:** **The device-mapper's identifier of the verified root**,
`/sys/block/<device>/dm/uuid`, made by `atomos-init` as
`ATOMOS-VERITY-<root hash>` -- the only source that widens no sandbox:
every unit already sees `/sys` read-only, and the writer already reads the
same device's `dm/name` and `slaves`. The kernel shows it to a process of
uid 65534 with no capability, and refuses to change it once set
(`DM_DEV_RENAME` of a `uuid`: `EINVAL`). The table itself
(`DM_TABLE_STATUS`) is refused without `CAP_SYS_ADMIN` -- `EACCES` even
on a control device opened before the capability was dropped -- and the
control device is root's alone (`0600`); `/proc/cmdline` is not there under
`ProcSubset=pid` (`ENOENT`).

---

## Input and hardware

- **Kernel:** Debian's `6.12.122+deb13-amd64` (`#1 SMP PREEMPT_DYNAMIC
  Debian 6.12.122-1 (2026-12-15)`), the generic kernel of Debian 13, which
  the images' `linux-image-amd64` installs; its `dm-mod.ko` of the same
  package, loaded by `finit_module`.
- **Machine:** a throwaway QEMU guest (KVM, 512 MiB) on the Azure build VM
  `atomos-build5`, started from a checkout on the build machine as the
  lane's own user: the kernel above with an initramfs of one static
  program as PID 1 (C, `gcc -static`, `<linux/dm-ioctl.h>`), which mounts
  devtmpfs, sysfs and `/proc` -- and `/proc` again with `subset=pid`, the
  mount option systemd's `ProcSubset=pid` uses -- makes a device-mapper
  device named `probe` with the identifier `ATOMOS-VERITY-3f0c...c4b3`,
  loads an `error` target, resumes it, and asks each source as root with
  every capability, as root without `CAP_SYS_ADMIN` (`capset`), and as
  uid 65534 -- a lab, not part of atomos, given whole under
  [Reproduction](#reproduction).

## Results

What the guest printed, in order (`MEASURE` lines, unedited but for the
digest shortened here):

| Step | Result |
| --- | --- |
| `/proc/cmdline` | 42 bytes, the command line |
| `/proc` mounted with `subset=pid`, its `cmdline` | `ENOENT` |
| `/dev/mapper/control` | mode `0600`, uid 0 |
| `DM_VERSION`, root, every capability | 0 |
| `DM_DEV_CREATE` with the identifier | 0 |
| `DM_TABLE_LOAD` (`error`), `DM_DEV_SUSPEND` (resume) | 0, 0 |
| `DM_TABLE_STATUS` with `DM_STATUS_TABLE_FLAG`, every capability | 0: the target and its parameters |
| `/sys/block/dm-0/dm/name`, `dm/uuid` | `probe`, `ATOMOS-VERITY-3f0c...c4b3` and a line's end (79 bytes) |
| `DM_DEV_RENAME` of the identifier to another | `EINVAL`; `dm/uuid` unchanged |
| `CAP_SYS_ADMIN` dropped: `DM_VERSION`, `DM_TABLE_STATUS` on the open device | `EACCES`, `EACCES` |
| `CAP_SYS_ADMIN` dropped, uid 0: opening the control device again | opened (the node's mode admits root) |
| uid 65534: opening the control device | `EACCES` |
| uid 65534: `dm/uuid` | read, the identifier |
| uid 65534: `/proc` with `subset=pid`, its `cmdline` | `ENOENT` |

(A first run loaded a `zero` target, which is `dm-zero.ko` in Debian's
kernel and was not loaded: `EINVAL`, and no `dm-0` in sysfs -- the kernel
adds the device's disk at its first table. The second run, with `error`,
which `dm-mod` carries, is the one above.)

## Exposure of each source

Six units read the root hash, through `Machine::runs` or directly: the
writer's two instances and the reporter, each with `/run` of its own
(`TemporaryFileSystem=/run`, the paths it reads bound back), and the
floor's check (`atomos-update floor held`), the raise (`floor record`,
`floor raise`) and the hardware's unit (`atomos-update hardware`), which
see `/run` and `/sys` read-only as the baseline leaves them. For the last
three nothing changes with any source that is under `/sys` or `/run`; for
(a) and (b) each would need what the table below says, too.

The writer and the reporter run as root with no capability
(`CapabilityBoundingSet=`), `ProcSubset=pid`, `ProtectKernelTunables=yes`
(`/sys` read-only), `TemporaryFileSystem=/run` with the paths each reads
bound back, and `DevicePolicy=closed`: the writer the free slot's two
partitions, the reporter no device.

| Source | Writer and reporter need, beyond today | Before (the file) | After |
| --- | --- | --- | --- |
| (a) `DM_TABLE_STATUS` on the verified root | `CAP_SYS_ADMIN` in the bounding set, `DeviceAllow=/dev/mapper/control rw`, `ioctl` on it | -- | wider: `CAP_SYS_ADMIN` is the capability of mounts, namespaces and the device-mapper itself (it may load any table) |
| (b) `roothash=` of `/proc/cmdline` | `ProcSubset=all`: every non-process file of `/proc` (`kallsyms`' names, `meminfo`, `modules`, `interrupts`, ...) | -- | wider; and with Secure Boot off the line may be the firmware's load options, not the UKI's (decision 0102) |
| (c) `dm/uuid` of the verified root in `/sys` | nothing: `/sys` is shown read-only to every unit, and the writer reads the device's `dm/name` and `slaves` already | `BindReadOnlyPaths=-/run/atomos-init` | narrower: the bind is gone |

So (c), with no new right at all, and one bind fewer for each of the three
units (the two writers' instances and the reporter): the golden units of
`atomos-modules` (`tests/golden/updates/takes-updates.txt`) lose exactly
`BindReadOnlyPaths=-/run/atomos-init`, three times.

## What the identifier is worth

It is what `atomos-init` says the root hash is, as the file was -- but the
kernel's: written in the same request that makes the device, from the same
`Root` value its table is loaded with (`atomos_init::verity::Root`), kept
unchanged for the device's life, and readable by nobody's file but the
kernel's. The file could be written by any process of root's where `/run`
was writable to it, with no capability at all; the identifier is changed
only by renaming the device away and making another named `root`, which
needs `CAP_SYS_ADMIN`. A process with `CAP_SYS_ADMIN` could load another table under it
(`DM_TABLE_LOAD` and a resume), where only (a) would say so; that process
can equally write any file, run a writer of its own or take a manifest
away -- what decision 0078 already leaves to root ("The copy in `/run` is
root's"). The prior art is the same idea: systemd names the verity devices
it shares between services by their root hash (`<root hash>-verity`,
`systemd-dissect`), and cryptsetup's identifiers begin with the subsystem,
`CRYPT-VERITY-`, as atomos's begin with `ATOMOS-VERITY-`.

## Reproduction

On a build VM, as an unprivileged user in the group `kvm`, with Debian's
`linux-image-6.12.122+deb13-amd64`, `gcc`, `libc6-dev`, `linux-libc-dev`,
`cpio`, `xz-utils` and `qemu-system-x86`: the program below as `init.c`
and the script beside it, run as `bash run.sh`. It prints the `MEASURE`
lines the table above was taken from.

```c
/* Measurement for roothashread (2026-12-23), PID 1 of a throwaway QEMU guest:
 * what the device-mapper's ioctls ask, what sysfs shows of a mapping, and what
 * ProcSubset=pid (proc's subset=pid) hides. Not part of atomos. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/dm-ioctl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

#define UUID "ATOMOS-VERITY-3f0c7a0b5e6d4c3b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3"
static char buf[16384];

static struct dm_ioctl *req(const char *name, unsigned flags) {
    memset(buf, 0, sizeof buf);
    struct dm_ioctl *io = (struct dm_ioctl *)buf;
    io->version[0] = 4; io->data_size = sizeof buf; io->data_start = sizeof *io;
    io->flags = flags;
    if (name) strncpy(io->name, name, sizeof io->name - 1);
    return io;
}
static int dm(int fd, unsigned long cmd, struct dm_ioctl *io, const char *what) {
    int rc = ioctl(fd, cmd, io);
    printf("MEASURE %s: rc=%d errno=%d (%s)\n", what, rc, rc ? errno : 0, rc ? strerror(errno) : "ok");
    return rc;
}
static void cat(const char *path) {
    char text[512] = {0};
    int fd = open(path, O_RDONLY);
    if (fd < 0) { printf("MEASURE read %s: errno=%d (%s)\n", path, errno, strerror(errno)); return; }
    ssize_t n = read(fd, text, sizeof text - 1); close(fd);
    printf("MEASURE read %s: %zd bytes: %s", path, n, n > 0 ? text : "\n");
    if (n > 0 && text[n - 1] != '\n') printf("\n");
}
static int drop_sys_admin(void) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) return -1;
    d[0].effective &= ~(1u << CAP_SYS_ADMIN); d[0].permitted &= ~(1u << CAP_SYS_ADMIN);
    d[0].inheritable &= ~(1u << CAP_SYS_ADMIN);
    return syscall(SYS_capset, &h, d);
}
static void status(int fd, const char *what) {
    struct dm_ioctl *io = req("probe", DM_STATUS_TABLE_FLAG);
    if (dm(fd, DM_TABLE_STATUS, io, what) == 0 && io->target_count) {
        struct dm_target_spec *t = (void *)(buf + io->data_start);
        printf("MEASURE %s: target %s, parameters \"%s\"\n", what, t->target_type, (char *)(t + 1));
    }
}
int main(void) {
    struct utsname u; uname(&u);
    mkdir("/dev", 0755); mkdir("/sys", 0755); mkdir("/proc", 0755); mkdir("/proc2", 0755);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    mount("sysfs", "/sys", "sysfs", 0, NULL);
    mount("proc", "/proc", "proc", 0, NULL);
    printf("MEASURE kernel %s %s\n", u.release, u.version);
    int rc = mount("proc", "/proc2", "proc", 0, "subset=pid");
    printf("MEASURE proc subset=pid mount rc=%d\n", rc);
    cat("/proc/cmdline");
    cat("/proc2/cmdline");
    int m = open("/dm-mod.ko", O_RDONLY);
    rc = syscall(SYS_finit_module, m, "", 0);
    printf("MEASURE finit_module dm-mod rc=%d errno=%d\n", rc, rc ? errno : 0);
    struct stat st;
    for (int i = 0; i < 50 && stat("/dev/mapper/control", &st); i++) usleep(100000);
    printf("MEASURE /dev/mapper/control mode %o uid %u\n", st.st_mode & 07777, st.st_uid);
    int fd = open("/dev/mapper/control", O_RDWR);
    printf("MEASURE open control as root with all capabilities: fd=%d\n", fd);
    dm(fd, DM_VERSION, req(NULL, 0), "DM_VERSION, all capabilities");
    struct dm_ioctl *io = req("probe", DM_READONLY_FLAG);
    strncpy(io->uuid, UUID, sizeof io->uuid - 1);
    dm(fd, DM_DEV_CREATE, io, "DM_DEV_CREATE with a uuid");
    io = req("probe", DM_READONLY_FLAG);
    io->target_count = 1;
    struct dm_target_spec *t = (void *)(buf + sizeof *io);
    t->sector_start = 0; t->length = 8; strcpy(t->target_type, "error");
    t->next = sizeof *t + 8;
    dm(fd, DM_TABLE_LOAD, io, "DM_TABLE_LOAD error");
    dm(fd, DM_DEV_SUSPEND, req("probe", 0), "DM_DEV_SUSPEND (resume)");
    status(fd, "DM_TABLE_STATUS, all capabilities");
    cat("/sys/block/dm-0/dm/name");
    cat("/sys/block/dm-0/dm/uuid");
    io = req("probe", DM_UUID_FLAG);
    strcpy(buf + sizeof *io, "ATOMOS-VERITY-0000000000000000000000000000000000000000000000000000000000000000");
    dm(fd, DM_DEV_RENAME, io, "DM_DEV_RENAME of the uuid once set");
    cat("/sys/block/dm-0/dm/uuid");
    printf("MEASURE drop CAP_SYS_ADMIN rc=%d\n", drop_sys_admin());
    dm(fd, DM_VERSION, req(NULL, 0), "DM_VERSION, without CAP_SYS_ADMIN, fd opened before");
    status(fd, "DM_TABLE_STATUS, without CAP_SYS_ADMIN, fd opened before");
    int fd2 = open("/dev/mapper/control", O_RDWR);
    printf("MEASURE open control without CAP_SYS_ADMIN, uid 0: fd=%d errno=%d\n", fd2, fd2 < 0 ? errno : 0);
    rc = setresuid(65534, 65534, 65534);
    printf("MEASURE setresuid nobody rc=%d\n", rc);
    fd2 = open("/dev/mapper/control", O_RDWR);
    printf("MEASURE open control as nobody: fd=%d errno=%d (%s)\n", fd2, fd2 < 0 ? errno : 0, fd2 < 0 ? strerror(errno) : "ok");
    cat("/sys/block/dm-0/dm/uuid");
    cat("/proc2/cmdline");
    printf("MEASURE done\n");
    fflush(stdout);
    reboot(RB_POWER_OFF);
    return 0;
}
```

```bash
#!/bin/bash
# roothashread measurement: boots the VM's Debian 6.12 generic kernel in QEMU with init.c as PID 1.
set -euo pipefail
cd "$(dirname "$0")"
k=6.12.122+deb13-amd64
w=$(mktemp -d)
gcc -static -O1 -o "$w/init" init.c
mod=/lib/modules/$k/kernel/drivers/md/dm-mod.ko.xz
echo "dm-mod depends: [$(/sbin/modinfo -F depends "$mod" 2>/dev/null || true)]"
xz -dc "$mod" > "$w/dm-mod.ko"
(cd "$w" && printf 'init\ndm-mod.ko\n' | cpio -o -H newc --quiet > initrd.cpio)
timeout 120 qemu-system-x86_64 -enable-kvm -m 512 -nographic -no-reboot -kernel /boot/vmlinuz-$k \
  -initrd "$w/initrd.cpio" -append "console=ttyS0 panic=-1 quiet roothash=abc" </dev/null 2>&1 | grep -a "MEASURE\|dm-mod\|Kernel panic" || true
rm -rf "$w"
```
