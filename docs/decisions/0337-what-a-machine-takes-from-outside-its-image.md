# 0337 -- What a machine takes from outside its image: systemd's credentials closed, its advisories mitigated until 261

**Date:** 2026-12-24 · **Status:** amended; accepted 2026-12-24 by the coordinator
(the brief `securitygaps`: "they only strengthen"), on three findings that
were reported and never put to anybody (forgottenblocks B4-440, B7-49,
B3-555); its one departure from the brief, every image closed alike,
accepted by the coordinator at 08:35 the same day · **Adds to:** Q-064's
module blocklist (a category) · **Paragraphs:** §12 · roadmap M4.168, M4.169, M4.170 · research: the
reports of missedruns (Q4), securityintake (the advisories' addendum) and
graphicsdevice (the console's framebuffer) · **Amended by:** the owner's
decision D-20261226-1715 (2026-12-26 17:15: no text login on any console;
the getty generator masked and the gettys' units not unpacked, the note of
2026-12-27)

## Context

systemd 257, the version Debian's trixie ships (257.13-1~deb13u1), reads
things a machine is handed from outside its image and acts on them as root
before anything of atomos's runs. Read in systemd's source at v257.13
(`src/core/import-creds.c`, `src/debug-generator/debug-generator.c`, the
units' `ImportCredential=`):

- **Credentials**, imported by PID 1 at every boot into
  `/run/credentials/@system` from four roads: the firmware's SMBIOS table,
  type 11 OEM strings `io.systemd.credential:<name>=<value>`; QEMU's
  firmware configuration device, `opt/io.systemd.credentials/`; the kernel's
  command line, `systemd.set_credential=`; and the `*.cred` files systemd's
  stub finds on the boot partition, which it hands an initramfs under
  `/.extra/credentials`. SMBIOS and the firmware configuration device are
  refused in a confidential virtual machine only. The firmware configuration
  is read as early as SMBIOS: under KVM or QEMU PID 1 loads
  `qemu_fw_cfg` itself before it imports (`src/core/kmod-setup.c`), so both
  roads are live on an atomos machine, as the QEMU acceptance below shows.
- **What acts on them**, by name: `systemd-debug-generator` writes any unit
  a `systemd.extra-unit.*` credential carries and any drop-in a
  `systemd.unit-dropin.*` lays over any unit; `systemd-fstab-generator`
  mounts what `fstab.extra` names; the gettys' units hand `agetty.*` and
  `login.*` to util-linux's `agetty` and `login` (`agetty.autologin`,
  `login.noauth`); tmpfiles takes `tmpfiles.extra` and, by Debian's
  `provision.conf`, `ssh.authorized_keys.root` for `/root/.ssh`; sysusers and
  firstboot take `sysusers.extra` and root's password (`passwd.*`); sysctl
  takes `sysctl.extra`; udev's loader takes `udev.rules.*`; journald takes
  `journal.forward_to_socket`; networkd and its generator take `network.*`
  (shipped in Debian's package, started by no atomos image);
  `systemd-getty-generator` starts a serial getty on each line
  `getty.ttys.serial` names; PID 1 itself takes `system.machine_id`,
  `system.hostname` and `vmm.notify_socket`.

The roads, and what each needs of an attacker:

1. **The firmware's SMBIOS table on a physical machine** -- the most
   serious. Many firmwares keep the OEM strings in a writable store that a
   vendor's tool sets from a running system (AMI's `AMIDEDOS`/`AMIDEWIN`,
   for one): a person who can start another system on the machine -- a
   stick at an unlocked firmware, or the other system of a machine shared
   with `atomos install --beside` -- writes a `systemd.unit-dropin.*` string
   once. At every boot after, the signed image starts under Secure Boot
   with every PCR as its policy expects -- SMBIOS strings are measured by
   nothing the policy names -- so the TPM opens the vault (decision 0258),
   and the drop-in's command runs as root beside it. It needs physical
   access, or an administrator of the other system; no account on atomos.
2. **The hypervisor** -- its SMBIOS settings, `-smbios type=11`, or the
   firmware configuration device. A hypervisor that can read the guest's
   memory gains nothing it did not have; one whose management plane lets
   a role set a machine's SMBIOS without its console gains root in the
   guest. Closed by systemd itself in a confidential virtual machine.
3. **The kernel's command line** -- closed already: `atomos-init` stops
   every boot whose line is not the image's own, word for word, but for
   `atomos.rescue` ([0102](0102-the-image-s-own-command-line.md)), and the
   stub measures whatever it appended into PCR 12.
4. **The boot partition's `*.cred` files** -- closed already: systemd
   imports them only when it runs in the initramfs (`import_credentials_boot`
   returns at once outside it), and an atomos initramfs is `atomos-init`'s,
   which reads none of them; systemd starts in the root alone.

atomos takes one credential from outside the image, `atomos.vault`, the
hypervisor's passphrase of a virtual machine's vault, for the keyring alone
([0031](0031-the-vault-opened-at-boot.md)), and the tests hand the images
they boot credentials of the test daemon's (`atomos.failing`,
`atomos.left-out`, `atomos.test.setup`), which the daemon reads where systemd
put them. So the import itself stays; what acts on systemd's own names is
closed. Once the hypervisor's unlock goes (decision 0063, roadmap M20.4), no
shipped image takes any credential from outside, and the import can be closed
where it enters: `atomos-init` reading the firmware's credentials itself and
handing systemd the test daemon's alone, as it holds the command line -- a
block of its own, named in M4.168. **Amended 2026-12-29** (hypervisorout):
the hypervisor's unlock is gone, and with it `atomos.vault` -- see the note
of 2026-12-29.

And three advisories of systemd's, published 2026-08-10 without a CVE, are
open in 257.13 -- read again at their source on 2026-12-24
(`api.github.com/repos/systemd/systemd/security-advisories/<id>`): fixed in
258.8, 259.6, 260.2 and 261, in no 257 release (the `v257-stable` branch
ends at v257.13) and in no trixie suite (trixie, -security, -updates,
-proposed-updates and -backports read the same day). No fixed release is
within the pin's rules today: Q-490 keeps Debian's systemd, and the owner's
voice decision D-20261223-0713 that replaces it -- systemd's newest stable
release built for atomos -- is carried by the recipe block
(`01-systemdrecipe`, roadmap M24.19, v263), not yet started.

## Decision

### systemd's credentials closed on every image

- **Generators masked** (`atomos_config::expectations::MASKED_GENERATORS`,
  a link to `/dev/null` in `/etc/systemd/system-generators`):
  `systemd-debug-generator` and `systemd-fstab-generator`, beside
  `systemd-ssh-generator`. atomos uses neither: its units are the unit
  builder's, and it has no `/etc/fstab` (master prompt D-30).
- **Imports reset** (`CREDENTIAL_IMPORTS`): each of systemd 257's units that
  says `ImportCredential=` gets a drop-in of the image's,
  `15-atomos-credentials.conf`, with `ImportCredential=` empty, which resets
  every glob of the package's. What such a service needs it is given by
  `LoadCredential=` from the image's own files, as any service of atomos's
  is.
- **Kept**: ~~`systemd-getty-generator`, which starts the serial console's
  getty a virtual machine's `console=ttyS0` names; its credential adds a
  login prompt on another line of the hypervisor's, and the credentials that
  would skip the login are closed.~~ **Amended 2026-12-27** (nologinserial;
  the owner's D-20261226-1715, no text login on any console, the serial
  line among them): the generator is masked as the three above, and the
  gettys' units are not unpacked -- see the note of 2026-12-27; the old
  reason was that a virtual machine's serial line was its console's login.
  And PID 1's own three, which run
  nothing: the machine's ID is `atomos-init`'s, from the ESP, which systemd
  reuses before any credential; the host name is the configuration's file,
  read first; the notification socket tells the hypervisor how far the boot
  is.
- **The image kind** decides nothing here -- a departure from the brief,
  which asked the tests' images to keep the debug generator by their own
  kind, accepted by the coordinator on 2026-12-24 at 08:35: every image
  closes the same, the images the tests boot among them, so what is tested
  is what ships, and no test on this line hands the generator anything. A
  test that needs a unit of its own laid over a machine is to lay it in the
  test's archive, never by a credential; the test's archive cannot carry a
  drop-in yet (`TestParts`, written by `atomos_engine::deliver::tested`), and
  that waits for the one test that needs it, missedruns' `made_up.rs`, whose
  fold, lane `foldp`, carries it (roadmap M4.168).
- **Read again at every systemd version** the image takes: a unit or a
  generator that a newer systemd adds to read credentials is a row here, or
  closed, before the version ships. The lists name the version they were
  read at, `SYSTEMD_READ_AT` (257.13-1~deb13u1), and a test of
  atomos-config's,
  `the_ways_in_from_outside_were_read_at_the_systemd_the_image_takes`,
  holds the program behaviour catalogue's `systemd` and `udev` to it: the
  catalogue's first systemd of another version fails it, naming the lists to
  read again. It sees Debian's systemd; once systemd's own recipe replaces
  Debian's, the pin follows the recipe's version (M24.19).

### The advisories, mitigated until systemd 261

Each as its advisory's own workaround says, and each going when the image
takes systemd 261 or later (M24.19's v263; the version test above names
them):

- **GHSA-m8q3-73v4-wvg7** (udev; medium; CVSS 6.4, physical): the iSCSI
  initiator and every adapter that needs it on the blocklist -- the
  advisory's "disable the iscsi driver" -- and `debug-shell.service`, the
  unit it names, masked. The other road the advisory names, a SCSI
  device's own words through `scsi_id` (a medium changer through `sg`, a SAS
  disk), needs physical access and stays until 261; masking the debug
  shell takes the unit it would start.
- **GHSA-5rm9-cc37-35gq** (sd-json; low; local): the Varlink sockets of
  systemd's that nothing but root needs, `io.systemd.Credentials` and
  `io.systemd.Hostname`, root's alone (`SocketMode=0600`). Open until 261:
  PID 1's `io.systemd.ManagedOOM` and `userdb/io.systemd.DynamicUser`, which
  every account's name lookups ask.
- **GHSA-3jgj-3phh-hx5j** (PID 1 stalled; low; local): no mitigation. Its
  workaround, no unprivileged access to PID 1's interfaces, takes
  `systemctl status` and the desktop's reading of units from every account.

### The console's last text (M4.170)

What the console showed -- an administrator's or a rescue login's text --
is cleared, screen and scrollback, as the console leaves the front and
before a session's compositor may take the display. Not built in this
block: the compositor's and the consoles' code it changes is being rewritten
by the graphics device block (lane graphicsdevice, on its own pinned line
and not yet on this one), and the clearing needs `VT_SETMODE` and
`VT_RELDISP` of `atomos-syscall`'s that block takes away. The design and its
risk are M4.170's.

## Consequences

- A machine handed `systemd.extra-unit.*`, `systemd.unit-dropin.*`,
  `fstab.extra`, `tmpfiles.extra`, `udev.rules.*`, `agetty.autologin` (amended
  2026-12-27: `getty.ttys.serial` in its place, D-20261226-1715),
  `ssh.authorized_keys.root` or `sysctl.extra` by its SMBIOS table, or a
  `udev.rules.*` by the firmware configuration device, keeps each in
  systemd's store and acts on none: what a unit or a rule would have run
  leaves no mark (the QEMU acceptance
  `a_machine_handed_systemd_s_credentials_from_outside_takes_none_of_them`,
  and the same test against an image with the closures taken out fails).
- A test that laid units over a machine by `systemd.unit-dropin.*` fails
  on every image; it is to lay them by the test's archive once that carries
  drop-ins (M4.168, lane `foldp`).
- The kernel's command line is some 110 bytes longer: twelve more modules
  in `module_blacklist=`.
- An iSCSI disk does not attach to an atomos machine.

## Note of 2026-12-25: the mask replaces the switch

A line of the train merged with this decision had switched the ssh
generator off by its own switch on the command line, `systemd.ssh_auto=no`
(REQ-LOGIN-105, claim `hardening:kernel/ssh_generator`). That switch leaves
the generator reading a socket named explicitly -- the `ssh.listen`
credential, `systemd.ssh_listen=` -- which is what this decision closes. The
coordinator ruled on 2026-12-25 that the mask stands for all three
generators and the switch goes: one mechanism, systemd's own documented one
(`systemd.generator(7)`). REQ-LOGIN-105 is amended to the mask; the claim
`hardening:ssh_declared_only` asks its effect, that no socket of `sshd`'s
exists but the `ssh` block's. Generators are no units: the image's preset,
which refuses a mask of its own, decides units alone.

## Note of 2026-12-26: networkd is not in the image

The owner decided on 2026-12-26 that what atomos does itself or runs
nowhere may leave the image, each proven by a check (D-20261226-1707).
networkd and its generator were shipped in Debian's package and started by
no image (above); dpkg now leaves out their programs and units with the rest
of networkd (`atomos_modules::apt`, roadmap M4.228). So the two units that
would take `network.*` are not on the machine to import it: their drop-ins
and their claims `hardening:credentials_refused/<unit>` go, and the claims
`hardening:importer_not_shipped/<unit>` ask systemd that it knows neither
(`LoadState=not-found`), broken by a unit of the name added where systemd
reads units first. Every other import stays closed as above. The block is
unusedfiles.

## Note of 2026-12-27: no getty, and its generator masked

The owner decided on 2026-12-26 at 17:15 (D-20261226-1715): no text login
on any console, the serial line of virtual machines and servers among them;
the kernel's and PID 1's messages and the vault's passphrase prompt stay
there, and a machine is administered by SSH. So what this decision kept --
`systemd-getty-generator`, and with the gettys the credentials `agetty.*`
and `login.*` they would hand on -- goes, each by systemd's own facility
(the lane nologinserial, roadmap M4.233):

- `systemd-getty-generator` is the fourth of `MASKED_GENERATORS`: it would
  start a login on the line `console=` names, on each the
  `getty.ttys.serial` credential names, on a hypervisor's console and in a
  container (`src/getty-generator/getty-generator.c`, `run()` and its
  table of credentials, at v257.13). Its claim is
  `hardening:generator_masked/systemd-getty-generator`; the QEMU acceptance
  hands the machine `getty.ttys.serial` in place of `agetty.autologin`, and
  the generator lays nothing.
- The gettys' units -- `getty@.service` and its alias `autovt@.service`,
  `serial-getty@.service`, `console-getty.service`,
  `container-getty@.service` and Debian's `getty-static.service` -- are not
  unpacked (the apt module's dpkg settings), so they leave
  `CREDENTIAL_IMPORTS`: there is no unit left to import `agetty.*` or
  `login.*`.
- logind starts no login on a virtual terminal and reserves none:
  `NAutoVTs=0`, `ReserveVT=0` (`src/login/logind-core.c:37-38`, `:560-562`).
- `systemd-firstboot` and `systemd-storagetm` are not unpacked either, with
  their programs (the coordinator's ruling of 2026-12-27 on the lane's
  review): nothing atomos ships runs either, firstboot would ask for root's
  password on the console were its condition ever met, and storage target
  mode exports every disk without authentication. So
  `systemd-firstboot.service` leaves `CREDENTIAL_IMPORTS` too: no unit is
  left to import `passwd.*` and `firstboot.*` but sysusers, whose drop-in
  stays.
- What holds a terminal on an image is one declared set,
  `atomos_config::expectations::CONSOLES`, and the build refuses an image
  with another (REQ-LOGIN-169).

## Note of 2026-12-29: no shipped image takes a credential from outside

Amended 2026-12-29 (hypervisorout; Q-405, [decision 0063](0063-one-machine-type.md),
roadmap M20.4): the hypervisor's way of opening the vault is removed. The
schema refuses `vault.unlock: hypervisor` at its line, the keyring's reader
of the credential `atomos.vault` is gone, and neither the keyring's unit nor
the early unit says `ImportCredential=` any more -- nor can any unit of
atomos's own, as a program's manifest has no field for it -- and a virtual
machine's vault opens by its virtual TPM. So the one credential atomos took from outside the
image, above, is taken no more: no shipped image takes any credential from
outside its image now. The tests still hand the images they boot the test
daemon's credentials and their stand-in for atomos Setup's
(`atomos.failing`, `atomos.left-out`, `atomos.test.setup`), which the daemon
and the stand-in read where systemd put them, so the import itself stays
open where it enters; closing it there -- `atomos-init` reading the
firmware's credentials itself and handing systemd the tests' alone -- stays
the block M4.168 names. Every closure above stands unchanged.
