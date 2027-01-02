# 0555 -- IPE on the line's kernel: a policy laid at `/run/ipe`, systemd's loader, what it refuses, its missing seal, and the db key under Secure Boot

**Date:** 2026-12-30
**Question:** Q-578 puts the kernel's Integrity Policy Enforcement (IPE)
on every machine whose contents admit it, so that only what the verified
image holds executes (roadmap M4.9). Does the line's kernel, Linux 7.3.10
with the switches its recipe first asked (`SECURITY_IPE`,
`IPE_PROP_DM_VERITY`, no boot policy, neither the secondary nor the
platform keyring), take a policy signed by a key of its trusted keys
alone? Does systemd's own loader activate a policy that names the root
hash of the dm-verity volume the system is read from, when the policy is
laid at `/run/ipe/` before `switch_root` -- it cannot lie in the volume
whose root hash it names? What does such a policy refuse, what of a
running Debian 13 system does it break, what does PID 1 do with a
policy the kernel refuses, and can root lift it? Then, on the kernel
the coordinator ruled (Q-578 as amended 2026-12-30, option A: the
platform keyring, filled from the firmware's db) and under Secure Boot
with a db certificate enrolled: is a policy signed by the db key
believed, is a module signed by it still refused, and can a holder of a
db key replace the policy?
**Answer:** Yes to the first two: PID 1 (systemd 257.13) said
`Successfully loaded and activated the IPE policy atomos_verified.` 3.31 s
after the kernel started, before its own start banner and its first unit,
and the policy was active and enforcing. Handed a policy the kernel
refuses, PID 1 stopped the boot (`Freezing execution.`). It refused
every way tried of running what the image does not hold: a program written to `/tmp` or `/run`, the same program handed to
the dynamic loader, a `#!` script there, anonymous executable memory by
`mmap` and by `mprotect`, a `memfd` executed, and a module loaded from a
buffer. No IPE refusal was recorded in the boot; six units failed alike
with and without the policy, so what IPE would do to them (`ssh`,
`systemd-logind` and `systemd-timesyncd` among them) is not shown here,
and no network or login ran. A script read by its interpreter ran
(IPE's documented limit). A policy signed by a key the kernel does not trust was refused
(`ENOKEY`), the policy's text unsigned too (`EBADMSG`), the same version
again (`ESTALE`), and the active policy's deletion (`EPERM`). But root
switched enforcement off (`enforce` 0) and replaced the policy by a
higher version that allows everything: **IPE has no seal of its own**.
Under Secure Boot (the second series), the kernel read the db
certificate into its platform keyring, PID 1 activated the policy
signed by the db key, and every refusal held; a module signed by the db
key was refused as an unsigned one is, while one signed by the kernel's
trusted key loaded; and a higher version signed by the db key that
allows everything replaced the active policy: the price of option A.

---

## Input and hardware (first series)

- **The kernel:** Linux 7.3.10 from kernel.org (SHA-256 of the tarball as
  the recipe pins it), configured as the recipe's plan does -- Debian's
  6.12.122 configuration, the recipe's switches after it, `make
  ARCH=x86_64 LLVM=1 olddefconfig` -- by the official LLVM 23.1.8 (the
  toolchain's pin, SHA-256 checked), with the plan's environment
  (`SOURCE_DATE_EPOCH`, `KCFLAGS=-march=x86-64-v3`, the build's time, user
  and host). The same steps with the recipe's former switches gave the
  former golden `.config` byte for byte; the new `.config` is the
  golden `crates/atomos-base-line/tests/fixtures/effective/linux-7.3.10.config`.
  `bzImage` built from it, with a certificate made for this run alone
  (RSA 4096, SHA-512, "trusted by no product kernel") laid at
  `certs/atomos-release-modules.pem`, the kernel's trusted keys.
- **The system:** Debian 13's generic cloud image
  (`debian-13-genericcloud-amd64.qcow2`, SHA-512 checked against the
  image's `SHA512SUMS`), Debian 13.8 with systemd 257.13-1~deb13u1: its
  root file system read out of the image (`debugfs rdump`), its `fstab`
  emptied and cloud-init's units masked, packed by `mksquashfs` 4.6.1
  (`-all-root`, 234,536,960 bytes) and given a hash tree by `veritysetup`
  2.7.5 (`format`, SHA-256: root hash
  `eaac96e5b89abc25356e05e9b7354e852b3392b25775245a1c098fbb8f8279d1`).
  Beside it in the volume: the probe below as a unit of its own, and three
  test policies (they name no root hash).
- **The policy**, signed by the run's certificate (`openssl cms -sign
  -nodetach -binary -noattr -md sha512 -outform der`), as
  `atomos_verified.p7b`:

  ```
  policy_name=atomos_verified policy_version=0.0.1
  DEFAULT action=DENY
  op=EXECUTE dmverity_roothash=sha256:eaac96e5...f8279d1 action=ALLOW
  op=KMODULE dmverity_roothash=sha256:eaac96e5...f8279d1 action=ALLOW
  op=FIRMWARE dmverity_roothash=sha256:eaac96e5...f8279d1 action=ALLOW
  ```

- **The start:** an initramfs whose init stands in for `atomos-init`: it
  opens the volume with `veritysetup open` (the root hash from the
  initramfs), mounts it read-only, mounts a `tmpfs` on the new root's
  `/run`, lays the signed policy at `/run/ipe/atomos_verified.p7b` --
  unless the command line says `spike.nopolicy`, the breaker -- and hands
  over by `switch_root` to `/usr/lib/systemd/systemd`. The policy's
  file name is its `policy_name`: systemd's loader takes the name from the
  file (`src/core/ipe-setup.c@v257`, `policies/<file name>/active`).
- **Hardware:** `atomos-build12`, AMD EPYC 9V45 96-Core Processor, 64
  processors, 251 GiB, Linux 6.12.122+deb13-cloud-amd64; the guest under
  QEMU 10.0.13 with KVM, 4 processors, 4 GiB, both disks read-only
  virtio; the files on the VM's work disk (`/srv/work`, four NVMe disks
  of 880 GiB in RAID 0, XFS); from a checkout of the block's tree, as the
  lane's slot user, no root.
- **What it is not:** the guest starts its kernel directly (`-kernel`),
  without OVMF, Secure Boot keys or a TPM, and the init stands in for
  `atomos-init`: the signed UKI that is to carry the policy, and
  `atomos-init`'s hand-over, are not what ran. atomos's images still
  boot Debian's kernel (roadmap M24.14), and a test's parts cannot run
  under IPE as atomos-init lays them today (roadmap M4.9), so the line's
  kernel was measured with a system of Debian's.

## Command lines (first series)

In the order they ran, `$S` a scratch directory on the VM, `$B` the
worktree's copy there. The kernel, with the plan's environment:

```
export PATH=$S/LLVM-23.1.8-Linux-X64/bin:$PATH
export SOURCE_DATE_EPOCH=1797684761 PKG_CONFIG_LIBDIR= KCFLAGS=-march=x86-64-v3 \
  KBUILD_BUILD_TIMESTAMP=2026-12-19T12:52:41Z KBUILD_BUILD_USER=atomos KBUILD_BUILD_HOST=atomos
openssl req -new -x509 -newkey rsa:4096 -sha512 -nodes -days 30 \
  -subj "/CN=ipeverified spike test certificate, trusted by no product kernel" \
  -keyout test.key -out certs/atomos-release-modules.pem
{ cat $B/crates/atomos-base-line/data/configurations/debian-6.12.122-1-amd64.config
  awk '/^== linux 7.3.10 /{k=1} k&&/^write \/source\/.config/{f=1;next} f&&/^run in \/source/{exit} f{sub(/^    /,""); print}' \
    $B/crates/atomos-base-line/tests/fixtures/plans/plans.txt; } > .config
make ARCH=x86_64 LLVM=1 olddefconfig
make ARCH=x86_64 LLVM=1 -j64 bzImage
```

The system (the root file system's partition cut out of the converted
image at the start and size `sfdisk -J` gives for its largest partition):

```
qemu-img convert -O raw debian-13-genericcloud-amd64.qcow2 disk.raw
dd if=disk.raw of=root.ext4 bs=4M iflag=skip_bytes,count_bytes skip=$((start*512)) count=$((size*512))
debugfs -R "rdump / $PWD/rootdir" root.ext4
: > rootdir/etc/fstab
ln -sfn /dev/null rootdir/etc/systemd/system/<cloud-init's six units>.service
mksquashfs rootdir root.sqfs -all-root -noappend
veritysetup format root.sqfs root.hash --root-hash-file=roothash.txt
openssl cms -sign -in policy.txt -signer test.pem -inkey test.key -nodetach -outform der \
  -binary -noattr -md sha512 -out atomos_verified.p7b
```

The init, the initramfs's `/init` beside `bash`, `veritysetup`,
`switch_root`, `mount`, `mkdir`, `cp`, `cat` and their libraries:

```
#!/bin/bash
export PATH=/bin
mount -t proc proc /proc; mount -t sysfs sysfs /sys; mount -t devtmpfs devtmpfs /dev
k() { echo "spike-init: $*" > /dev/kmsg; }
mkdir -p /run/cryptsetup
DM_DISABLE_UDEV=1 veritysetup open /dev/vda root /dev/vdb "$(cat /roothash)" || exit 1
mount -t squashfs -o ro /dev/mapper/root /newroot || exit 1
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs /newroot/run
case " $(cat /proc/cmdline) " in
  *" spike.nopolicy "*) k "no policy laid (breaker)";;
  *" spike.badpolicy "*) mkdir -p /newroot/run/ipe && cp /untrusted.p7b /newroot/run/ipe/atomos_verified.p7b;;
  *) mkdir -p /newroot/run/ipe && cp /atomos_verified.p7b /newroot/run/ipe/;;
esac
exec switch_root /newroot /usr/lib/systemd/systemd
```

The start, once with the policy, once with `spike.nopolicy`, once with
`spike.badpolicy` (`untrusted.p7b`: `DEFAULT action=ALLOW`, signed by a
key made beside the run's, which no kernel trusts):

```
qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4096 -display none -no-reboot \
  -kernel bzImage -initrd initrd.cpio \
  -append "console=ttyS0 panic=-1 sysctl.kernel.printk_ratelimit=0 systemd.show_status=1 [spike.nopolicy|spike.badpolicy]" \
  -drive file=root.sqfs,format=raw,if=virtio,readonly=on \
  -drive file=root.hash,format=raw,if=virtio,readonly=on \
  -serial file:console.log -serial file:probe.log
```

The probe, `/usr/local/sbin/ipe-probe` in the volume, a `bash` script run
by a oneshot wanted by `multi-user.target`, 20 s after its start, as
root, to the second serial line: it reads `/sys/kernel/security/ipe`,
PID 1's journal (`journalctl -b _PID=1`), the kernel's audit records of
IPE (`journalctl -b`, types 1420 to 1422 and 1404) and `systemctl
--failed`, then runs each case of the table and prints its exit status
and the first 300 bytes it said: `/usr/bin/true`; a copy of it in `/tmp`
and in `/run`, `chmod 755`, executed and given to
`/lib64/ld-linux-x86-64.so.2`; `/tmp/s.sh` (`#!/bin/bash`) executed and
given to `bash`; and, through `python3 -I`, `mmap.mmap(-1, 4096,
prot=PROT_READ|PROT_EXEC)`, `mmap` RW then `mprotect` RX through
`ctypes`, `memfd_create` written with `/usr/bin/true` and
`os.execv("/proc/self/fd/<n>")`, and `syscall(175, <64 zero bytes>, 64,
"")` (`init_module`); then the policy operations by `cat` and `echo` into
the nodes. The scripts and every line the runs wrote are kept with the
lane's evidence (`ipeverified-spike/`: `a2.sh`, `b.sh`, `c.sh` and their
output).

## Results (first series)

| What | With the policy | Without (breaker) |
| --- | --- | --- |
| `policies/atomos_verified`: `active`, `version`; `enforce` | 1, 0.0.1; 1 | no policy; 1 |
| PID 1's line, on the console | `Successfully loaded and activated the IPE policy atomos_verified.` at 3.305786 s; its start banner (`systemd 257.13-1~deb13u1 running in system mode`) at 3.366327 s, its first unit's line at 3.870939 s | none |
| IPE's records before the probe | 1422 (loaded, `res=1`), 1421 (activated); no refusal | none |
| Failed units | `grub-common`, `ssh`, `systemd-logind`, `systemd-networkd-persistent-storage`, `systemd-timesyncd`, `unattended-upgrades` | the same six |
| `/usr/bin/true`, from the volume | 0 | 0 |
| A copy in `/tmp`, executed | 126, `EACCES` (1420 `ipe_hook=BPRM_CHECK`, `rule="DEFAULT action=DENY"`) | 0 |
| A copy in `/run`, executed | 126, `EACCES` (`BPRM_CHECK`) | 0 |
| `ld-linux-x86-64.so.2 /tmp/true-copy` | 127, "failed to map segment" (`MMAP`) | 0 |
| `/tmp/s.sh`, `#!/bin/bash`, executed | 126, "bad interpreter: Permission denied" (`BPRM_CHECK` on the script) | 0 |
| `bash /tmp/s.sh` | 0, ran | 0, ran |
| `mmap(-1, PROT_READ\|PROT_EXEC)`, anonymous | `EACCES` (`MMAP`, `path=?`) | mapped |
| `mmap` RW, then `mprotect` RX, anonymous | `EACCES` (`MPROTECT`) | 0 |
| `memfd_create`, written, `execv("/proc/self/fd/N")` | `EACCES` (`BPRM_CHECK`, `dev="tmpfs"`) | ran |
| `init_module` of a 64-byte buffer | `EACCES` (`ipe_op=KMODULE ipe_hook=KERNEL_LOAD`) | `EPERM` |
| `new_policy`, signed by a key the kernel does not trust | `ENOKEY` (1422 `res=0 errno=-126`) | `ENOKEY` |
| `new_policy`, the policy's text unsigned | `EBADMSG` (-74) | `EBADMSG` |
| `update`, the same name and version | `ESTALE` (-116) | -- |
| `delete` of the active policy | `EPERM` | -- |
| `echo 0 > enforce`, as root | accepted (1404 `enforcing=0 old_enforcing=1`) | accepted |
| `update`, version 0.0.2, `DEFAULT action=ALLOW`, signed by the trusted key | accepted (1422, 1421: 0.0.1 to 0.0.2) | -- |
| The copy in `/tmp` after both (`enforce` 0 and version 0.0.2 active) | 0 | 0 |

The third start, `spike.badpolicy`, laid a policy signed by the untrusted
key as `/run/ipe/atomos_verified.p7b`: PID 1 said `Failed to load IPE
policy.` and `Failed to copy the IPE policy /run/ipe/atomos_verified.p7b
to /sys/kernel/security/ipe/policies/atomos_verified/update: Required key
not available` (its message names the `update` node though it wrote
`new_policy`: `ipe-setup.c@v257:68-89` keeps the first path for the
message), then `Freezing execution.` at 3.165787 s; IPE's record 1422
`res=0 errno=-126`. No unit started.

## Second series: the ruled kernel under Secure Boot

The coordinator ruled the first series' open question the same day
(16:20, Q-578 as amended, option A): the project's db key signs the
policy, and the kernel believes it from its platform keyring. Measured
on that kernel, under the firmware a machine has.

- **The kernel:** the recipe with the ruling's switches
  (`INTEGRITY_PLATFORM_KEYRING`, `LOAD_UEFI_KEYS` and
  `IPE_POLICY_SIG_PLATFORM_KEYRING` on,
  `DM_VERITY_VERIFY_ROOTHASH_SIG_PLATFORM_KEYRING` off), by the same plan
  steps and toolchain: the first series' fragment gave the first series'
  `.config` byte for byte again, and the new one differs from it by those
  four lines alone and is now the golden. kernel-hardening-checker
  0.6.17.1 gave the same report, all 250 checks equal. A module
  certificate made for the run as before ("ipeverified spike module test
  key, no product trusts it"), and a db key made for it (RSA 3072,
  SHA-256, "ipeverified spike test db key, no real firmware holds it")
  standing for a project's.
- **The firmware:** Debian's `OVMF_CODE_4M.secboot.fd`, its variables
  `OVMF_VARS_4M.fd` with the db certificate enrolled as PK, KEK and db and
  Secure Boot on (`virt-fw-vars`), on `q35` with SMM, as atomos's own
  tests start a machine (`atomos-qemu`, `machine/arguments.rs`). The
  kernel signed with the db key (`sbsign`, verified by `sbverify`), its
  command line `module.sig_enforce=1` besides, as the UKI's says.
- **The system:** the same Debian 13 cloud image, its SHA-512 checked
  again; root hash
  `ac8c09b3dc58870a5b1a8aa9ecdb17856f3a31bd431048331605d4ca74969a7d`.
  In the volume beside the probe: one module that does nothing, built
  against the kernel's tree (`make M=`), unsigned, signed by the module
  test key (`scripts/sign-file sha512`) and signed by the db key
  (`sign-file sha256`); the policies of the first series, signed by the
  db key, and a foreign one signed by a key nobody trusts.
- **What it is not:** the kernel started by `-kernel`, not a UKI from the
  ESP by systemd-boot. OVMF's `-kernel` path started the same kernel
  unsigned as well, after `Secure boot image verification failed`,
  through its "legacy linux kernel loader (insecure and deprecated)": so
  that path says nothing of the firmware's own refusal, only the signed
  kernel's start, without that message, does. No TPM.

The commands, beyond the first series' (scripts and output in the lane's
evidence, `ipeverified-spike/`: `d.sh`, `e.sh`, `f.sh`):

```
virt-fw-vars --input /usr/share/OVMF/OVMF_VARS_4M.fd --output vars.fd \
  --set-pk $G db.pem --add-kek $G db.pem --add-db $G db.pem --secure-boot
sbsign --key db.key --cert db.pem --output bzImage.signed bzImage
make ARCH=x86_64 LLVM=1 modules_prepare
make ARCH=x86_64 LLVM=1 -C $K M=$PWD/mod modules
scripts/sign-file sha512 module.key module.pem ipespike.ko module-signed.ko
scripts/sign-file sha256 db.key db.pem ipespike.ko db-signed.ko
qemu-system-x86_64 -accel kvm -cpu host -smp 4 -m 4096 -display none -no-reboot \
  -machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on \
  -drive if=pflash,format=raw,unit=0,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
  -drive if=pflash,format=raw,unit=1,file=vars.fd \
  -kernel bzImage.signed -initrd initrd.cpio \
  -append "console=ttyS0 panic=-1 sysctl.kernel.printk_ratelimit=0 systemd.show_status=1 module.sig_enforce=1" \
  -drive file=root.sqfs,format=raw,if=virtio,readonly=on \
  -drive file=root.hash,format=raw,if=virtio,readonly=on \
  -serial file:console.log -serial file:probe.log
```

| What | The signed kernel under Secure Boot |
| --- | --- |
| The firmware, the kernel | no verification message; `Secure boot enabled`; lockdown `integrity` |
| The kernel's keyrings | `.builtin_trusted_keys: 1` (the module test certificate), `.platform: 1` (`integrity: Loading X.509 certificate: UEFI:db`, the db certificate), `.blacklist: 1`; no secondary, no machine keyring |
| PID 1's line; the policy | `Successfully loaded and activated the IPE policy atomos_verified.` at 1.962771 s; `active` 1, 0.0.1; `enforce` 1 |
| Failed units | the same six as the first series |
| `insmod` the module unsigned, from the volume | 1, `Key was rejected by service`; the kernel: `Loading of unsigned module is rejected` |
| `insmod` the module signed by the db key | 1, `Key was rejected by service`; the kernel: `Loading of module with unavailable key is rejected` |
| `insmod` the module signed by the module key | 0, in `/proc/modules`; `rmmod` 0 |
| The same module copied to `/tmp`, `insmod` | `EACCES` (1420 `ipe_op=KMODULE ipe_hook=KERNEL_READ`) |
| A copy in `/tmp` and in `/run`, `ld.so`, `#!`, anonymous `mmap` X, `memfd` | refused, as in the first series (1420, `rule="DEFAULT action=DENY"`) |
| `bash /tmp/s.sh` | 0, ran |
| `new_policy`, signed by a key nobody trusts | `ENOKEY` (1422 `res=0 errno=-126`) |
| `update`, the same version, signed by the db key | `ESTALE` (-116) |
| `update`, version 0.0.2, `DEFAULT action=ALLOW`, signed by the db key | accepted (1422 `res=1`, 1421: 0.0.1 to 0.0.2); the copy in `/tmp` then ran |

The unsigned kernel's start through OVMF's legacy loader gave the same
rows, the PID 1 line at 2.040917 s.

## Conclusion

- **The line's kernel takes IPE as its recipe asks**, from its built-in
  keys and, as ruled, from the platform keyring the firmware's db fills;
  a key outside both is refused (`ENOKEY`). The secondary keyring is not
  built, and module signatures do not read the platform keyring: a module
  signed by the db key is refused as an unsigned one is, so the release's
  module key stays the one key a module loads by.
- **systemd's own loader is the activation:** a policy laid on `/run`
  before `switch_root` is loaded and activated by PID 1 before any unit
  (`initialize_security()` before the manager starts, `main.c@v257:3111`),
  and a policy the kernel refuses stops the boot there: fail-closed,
  by systemd itself. No code of atomos's writes to securityfs. The policy cannot lie in
  `/etc/ipe` of the image whose root hash it names, so it travels in the
  signed UKI and is handed on `/run`, as the signed PCR policy is.
- **A dm-verity-only policy refuses what Q-578 means by "nothing outside
  the verified image executes"**, the kernel's module loading from a
  buffer included; no IPE refusal was recorded in a Debian 13 system's
  boot (its services that failed failed alike without it); a script
  given to its interpreter stays its limit.
- **No seal:** root with `CAP_MAC_ADMIN` turns enforcement off, and
  replaces the policy by a higher version signed by a key the kernel
  trusts (any policy so signed whose version is not lower than the active
  one's can be activated, `security/ipe/policy.c:222-243`). Under option
  A that is any key in the machine's db, Microsoft's and a maker's among
  them where the machine keeps them: the price, measured with the db key.
  The hardening page says so until SELinux keeps IPE's nodes to PID 1's
  domain at boot (06-selinuxbase3).
