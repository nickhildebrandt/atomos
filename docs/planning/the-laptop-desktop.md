# The laptop's desktop image, and how it takes the laptop over

21 December 2026 · a plan, written before the laptop is touched

The owner's HP EliteBook 650 G10 is the first machine to run the atomos
Desktop as somebody's own (the owner, 2026-12-21: the first usable desktop on
the owner's laptop). This page is how its image is made, what it carries beside the
desktop, and how it is installed in steps that can each be undone. Nothing
here has been done to the laptop: installing is a step of its own, with the
owner there.

The project is [`examples/laptop-desktop/`](../../examples/laptop-desktop/):
the checks hold it as every example (`atomos-config`'s
`every_configuration_the_repository_keeps_passes_the_check`). Its QEMU test,
`the_laptop_s_desktop_image_boots_into_its_person_s_session`, which builds it
and starts it as the laptop's stand-in -- its card, its screen, its work
disk with the home's subvolume -- **is not in the repository yet**: it
starts the desktop machine path's session (M12.1), was run and passed on
that path before it landed, and is added over it once it lands and run
again ([M0.21](roadmap.md)'s one item left). Step 0 below waits for it.
The owner's own copy differs from the example in what is the owner's alone
and nothing else: the owner's SSH key where the example's stands in, the
Ethernet card's own hardware address, and the owner's entry as the
project's administrator (below, [Afterwards](#afterwards-every-change-is-an-update)).
Since 2026-12-23 its machine is named `kq7zvx`, a name that is no word, and
its file is `kq7zvx.atomos.yaml`: the machine's name is its host name, which
the hardware harness's capture refuses every archive and record for
([decision 0263](../decisions/0263-the-hardware-test-harness.md)), and as
`laptop` it was refused in the harness's own sentences about a laptop. The
steps below were run under the former name, `laptop.atomos.yaml` and
`dist/laptop.efi`; the name takes effect with the next image.

## What is on the laptop

- **The internal NVMe disk is Windows's**, with its own ESP and boot entry.
  Nothing on this page reads or writes it, its table included.
- **atomos's disk is `sda`**, a USB SanDisk Portable SSD of 931.5 GiB:
  - `sda1`, the ESP of 2 GiB, which atomos owns: systemd-boot at the
    fallback path `EFI/BOOT/BOOTX64.EFI` and under `EFI/atomos/`, the UKIs
    under `EFI/Linux/`;
  - `sda2`, btrfs labelled `atomos-work`, mounted at `/srv/work`: the
    release key's sealed credentials, the hardware tests' results, the GPT
    and ESP backups;
  - `sda3` to `sda6`, slot A and its verity partition, slot B and its
    verity partition ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)),
    slot A holding the image the laptop runs since 2026-12-20, slot B empty.
- **The firmware starts one entry**, `Boot0003`, its own device entry for
  the USB disk: HP's firmware deletes at its next start every file entry it
  did not make (QA, 2026-12-20), so the laptop always starts
  `EFI/BOOT/BOOTX64.EFI`, systemd-boot, which starts the newest UKI in
  `EFI/Linux/`. `Boot0003` hands it HP's vendor data as load options, which
  the image's own command line makes harmless
  ([decision 0102](../decisions/0102-the-image-s-own-command-line.md)).
  Secure Boot is off.

## The desktop and the release runner, on one machine

The question was how the desktop image and the release runner live on a
laptop that starts one entry: in the two slots of one installation, or the
runner inside the desktop image. **The runner goes inside the desktop
image**, because the alternatives are not open:

- **Two systems in the two slots: no.** The slots are two versions of *one*
  machine. The writer takes a version only of the project and the machine
  the running one is ([decision 0067](../decisions/0067-atomos-writes-its-own-updates.md)),
  always into the slot that is not running, so the next update of either
  system would overwrite the other; and boot counting falls back to the other
  slot when a version does not start, so a desktop that failed to start would
  come up as the runner, and the reverse, with nothing said.
- **Two installations on the one disk: no, by construction.** Every slot
  partition's name is fixed and its GUID derived from the disk's own and the
  slot's name ([`atomos_image::disk`](../../crates/atomos-image/src/disk.rs)),
  the same for a second installation on the same disk; the writer finds its
  slots only on a table that holds exactly one set
  (`atomos_image::disk::slots`), and `install --beside` refuses a disk that
  holds a partition named or identified as a slot's.
- **A second disk: no.** The firmware starts the one USB disk it keeps an
  entry for; another needs the owner at the boot menu at every start.

**A runner image built anew would cost the desktop its host key.** The
runner's image of 2026-12-20 predates the sealed host key and makes a key at
every start, so the desktop round learns it by a scan. An image built since
seals its key to the TPM on the ESP, as `EFI/atomos/ssh/host.tpm`, and
`atomos-init` opens only a key sealed to its own image's PCR policy key
([ssh](../modules/ssh.md#the-host-keys-lifecycle)). The
runner's images sign with the key its build made on 2026-12-20, the
desktop's with one made anew for it on 2026-12-22 (then `atomos build
--new-pcr-policy-key`, today `atomos key create pcr-policy`):
each would be refused the key the other sealed and seal its own in its
place, so every start of either would answer with a new host key
(`a_machine_whose_vault_keeps_no_key_keeps_it_sealed_to_its_tpm_across_reboots`
plants such a key, and it is refused). A runner built with the desktop's
keys directory (`--keys`) would open the desktop's key instead, and with it
everything the desktop seals to that policy. The desktop's first key would
not be lost: the first key refused is set aside as `ssh/host.old` and never
written over.

So the runner is not built anew (the coordinator, 2026-12-27): it keeps its
image of 2026-12-20 and makes a new key at every start. The desktop round
takes that key by a scan from the home network and an HMAC over a secret on
`/srv/work`, held outside this repository. That proves a system of this
laptop answered -- every system started on it mounts `/srv/work` -- not
that the runner's image did: a known gap, which stays until the runner
ends. The runner ends when the disk is laid anew with pools (the owner,
2026-12-26 21:18; the brief laptopzfs), which also keeps the journal across
restarts; that relaying takes step 8's place below, unless step 8 comes
first and ends the runner then.

And the runner has little left to carry. Since 2026-12-18 stage 3 runs on
`atomos-build4` ([M2.14](roadmap.md)); the laptop keeps the release key,
sealed to its TPM, for the step that compares two builds' sums and signs
them (M2.14's third step, not yet built), and is the machine of the hardware
tests. *(Amended 2026-12-30, block ownersigns: the laptop keeps no release
key and signs no release. Since 2026-12-23 the key in its TPM is a test
key, which signs only the laptop's images and never a release, in
service until 2027-01-02 and retired in writing that day
(D-20261222-2202, D-20261229-0241; the coordinator's ruling 4 of
2026-12-29 16:17); the release key is a file on the owner's own
computer, and he signs each version himself, by his command
(D-20261229-1147-8; [decision
0115](../decisions/0115-a-release-is-signed-only-where-an-independent-rebuild-agrees.md)
as amended 2026-12-30). The rows below that name a signer on the laptop
are history.)* What the desktop image carries for that, and what it leaves out:

| Kept | Why |
| --- | --- |
| `/srv/work`, by its label | the sealed credentials, the results, the backups |
| `openssl` | the signer's one program, which systemd hands the key it opened from the TPM |
| the TPM's libraries | systemd opens the credentials with them; the `updates` module brings them on every installation |
| SSH by key for the person and for root, from the home network | the release lane reaches the signer, QA the machine; root alone writes boot entries and the work disk |
| `kvm` for the person | the hardware tests' and development's virtual machines |

| Left out | Why |
| --- | --- |
| the build toolchains, QEMU and the test oracles | stage 3 runs on `atomos-build4`; the runner image carried them for its own release loop ([M0.21](roadmap.md)'s amendment of 2026-12-20) |
| the release page (nginx on port 80) | a machine that runs a service never sleeps, and this image allows sleep; where releases are published is not yet stated ([M2.14](roadmap.md)) |

**The release key is no safer in a runner of its own.** The release lane's
key script sealed its two halves with `systemd-creds encrypt
--with-key=tpm2`, which binds them to no image's PCR policy key -- only
`tpm2-with-public-key`, or `auto` where the key is there, does -- and to
the default PCRs, PCR 7 alone, the state of Secure Boot: any system started on this laptop with Secure Boot as
it is -- the runner's image as much as the desktop's -- opens them as root.
Keeping the runner apart from the desktop would separate nothing until the
credentials are sealed to a signed policy over PCR 11 that only a signer's
own image meets, or the key moves to a token ([M2.20](roadmap.md)). That
is a question for the owner, not a reason for a second system.

**Secure Boot stays as it is until then.** Turning it on, or enrolling the
project's db certificate, changes PCR 7, and the credentials no longer
open: the key exists nowhere else.

## A home that outlives a start

The image keeps nothing of its own across a start (it declares no pool), so
the person's files, settings and browser profile live on the work disk: a
btrfs subvolume `home-nick` of `atomos-work`, mounted at `/home/nick`
(`mounts:`, Q-114). Three consequences, all built with the image:

- **The keys that log in are not in the home.** A filesystem mounted over a
  home hides what the image put there, and a home that is a person's to
  write is one a key could be added to. Every account's keys are now root's
  file for it, `/etc/atomos/ssh/<account>`, `0640` in the account's own
  group, which `sshd` reads as the account
  (`AuthorizedKeysFile /etc/atomos/ssh/%u`, the [ssh](../modules/ssh.md)
  module) -- for every machine, not the laptop alone, and the home datasets
  unlocked at login ([M22.16](roadmap.md)) need it as much.
- **The home is the person's, whoever made it.** A filesystem's top is
  whoever made it -- root, for a subvolume made by hand. The rules
  `/etc/tmpfiles.d/atomos-homes.conf` give a home a mount holds to its
  person, `0700`, at every start once the local filesystems are mounted,
  and the claim `storage:home/home/nick` asks it, broken by the home given to
  root and mended by the rules themselves.
- **It is not encrypted**, as nothing on the work disk is: btrfs has no
  encryption of its own on Debian 13's kernel, and the disk was laid out
  before atomos's encrypted pools. The person's home datasets, unlocked at
  login, are M22.16's; until then the laptop's home is as safe as the room
  it is in.

## Installing it, step by step

QA runs the steps, the owner there for the restart. Each step says how it is
undone; none is taken before the one before it has been read back.

0. **Ready.** The owner's project validates; the image is built from it as
   the person, never as root; the QEMU test passes on the build VM against
   the same commit. Nothing else runs on the laptop.
1. **Evidence, and nothing changed.** `sgdisk --backup` of `sda` to
   `/srv/work/gpt/` and to the coordinator's machine, as on 2026-12-13; the
   ESP's files copied to both, its `settings.yml` among them; the release
   key's two `.cred` files copied to the coordinator's machine -- sealed to
   this TPM, they open nowhere else, and step 4 resizes the filesystem that
   holds their only copy; `efibootmgr -v` and `btrfs filesystem usage
   /srv/work` kept; and that the release key opens, without a byte of it
   shown: `systemd-run --wait -p
   LoadCredentialEncrypted=atomos-release-ed25519:/srv/work/release-key-ed25519.cred
   sh -c 'test -s "$CREDENTIALS_DIRECTORY/atomos-release-ed25519"'`, and the
   same for the ML-DSA-87 half. *Undone:* nothing to undo.
2. **The home.** `btrfs subvolume create /srv/work/home-nick`. Its owner
   and mode are the image's to give: at every start the desktop's image
   makes the home a mount holds its person's, `0700`, once the local
   filesystems are mounted. The running image does not use it. *Undone:*
   `btrfs subvolume delete /srv/work/home-nick`.
3. **The runner's slots out of the way.** Every slot partition's name and
   GUID are the ones the new installation's will have, and the installer
   refuses a disk that holds one. `sda5` and `sda6`, slot B, hold nothing:
   `sgdisk --delete` both, the kernel told (`partx -d`). `sda3` and `sda4`,
   slot A, hold the running system: renamed and given new GUIDs, `sgdisk
   --change-name=3:runner-a --change-name=4:runner-a-verity
   --partition-guid=3:R --partition-guid=4:R`. The runner keeps starting
   from them: `atomos-init` finds its slot by the verity partition's top
   block the signed command line's root hash is the digest of, and names no
   partition. *Undone:* the table from step 1's backup (`sgdisk
   --load-backup`).
4. **Room for the new slots.** As on 2026-12-13, by hand, since the
   installer's online shrink is not built ([M8.15](roadmap.md)): `btrfs
   filesystem resize -16897m /srv/work` -- the slots' 16.5 GiB and the
   mebibyte their alignment may take -- its new size read back, then
   `sda2`'s partition shrunk to it, its start unchanged, and the kernel
   told (`partx -u`). `atomos-work` keeps far more than what it holds and
   its margin. *Undone:* the partition grown back, then `btrfs filesystem
   resize max`.
5. **The desktop installed beside.** As root, with `sda1` unmounted:
   `atomos install laptop.atomos.yaml --settings <file> --image
   dist/laptop.efi --beside /dev/sda`, the file the runner's own
   `settings.yml` from step 1 (`hostname: laptop`) -- or, where the
   installer refuses its words, one that says the same in today's, which the
   runner is then shown to read before step 6. It places the four
   partitions in the room step 4 made -- the first free stretch that holds
   them -- writes slot A, and writes onto the ESP the settings,
   systemd-boot under `EFI/atomos/` and at the fallback path, the one there
   before kept as `EFI/atomos/previous.efi`, and the new UKI under
   `EFI/Linux/`; the old UKI and the runner's slot stay where they are,
   untouched, the system running from them. The command is given **without
   `--for-another-machine`**: the laptop starts from `sda` -- its firmware
   started it from that ESP, and its root is there -- so the disk is this
   machine's, its hardware is held to the image (decision 0099), and
   atomos's boot entry is written into its firmware, first in the boot
   order (decision 0102), its Secure Boot `db` required to hold the
   project's db certificate. The flag is for a disk another machine starts: there the entry is
   said in the summary, never written here (`atomos install --help`).
   *Undone:* the four new partitions deleted and the ESP's files put
   back from step 1's copy; systemd-boot starts the old UKI as before.
6. **The restart, with the owner there.** systemd-boot starts the newest
   UKI, the desktop's; its menu, shown by holding the space bar as the
   laptop starts, still offers the runner's. An installation is not on
   trial as an update is -- no boot count is started for it -- so a desktop
   that does not start is left by the owner, choosing the runner's entry
   there. *Undone:* the runner's entry chosen in the menu.
7. **Read back on the running desktop.** The person's session on the
   screen and its apps drawn; `/srv/work` and `/home/nick` mounted, the home
   the person's; SSH by key as the person and as root from the home
   network; Wi-Fi's, the graphics' and the sound's firmware loaded (the
   kernel's log: GuC, iwlwifi, SOF); step 1's check of the release key,
   again; every claim of the machine asked (`atomos test`'s claims on the
   machine itself). Two laptop checks of the media stack, which no virtual
   machine can make (decision 0220): **sound on the real card** -- SOF's
   card in `/proc/asound/cards`, its UCM profile chosen (`wpctl status`
   names the speaker and the headphone jack as UCM's devices, not a plain
   ALSA PCM), a tone played to the speakers heard, and one recorded from
   the built-in microphone read back above the silence; and **hardware
   video decoding through VA-API** (`proprietary: true`, `intel_graphics`)
   -- `vainfo` lists the iHD driver's decode profiles (H.264, HEVC, VP9,
   AV1 where the GPU has them), and GStreamer's registry holds `vah264dec`,
   `vah265dec`, `vavp9dec` and `vaav1dec` for each, read with
   `gst-inspect-1.0`, which the check brings (`gstreamer1.0-tools` is not
   in the image). They are laptop checks, not stage 3's: stage 3 runs on
   the build VM (Q-586), and the laptop only signs. *Undone:* step 6's.
8. **The old slot A taken away, days later**, once the desktop has started
   unattended, been suspended and resumed, and signed: `sda3` and `sda4`
   (`runner-a`, `runner-a-verity`) deleted and the old UKI removed from the
   ESP, the owner's yes first.
   From then the table holds exactly one set of slots again, which the
   writer needs to take updates. The 16.5 GiB they free stays free: it is
   not beside `atomos-work`. *Undone:* only by installing the runner's image
   again, kept with its build record on the coordinator's machine.
   Laying the disk anew with pools (the owner, 2026-12-26 21:18) ends the
   runner too, and takes this step's place where it comes first.

## Afterwards, every change is an update

The runner's image listed no administrator, so it could not be pushed a
version, and the first change is the install above. The owner's copy of the
project lists the owner as its administrator (`atomos admin init`, then
`atomos admin add`, by the owner), so every later version is pushed by `atomos publish`
into the slot not running ([decision 0098](../decisions/0098-versions-pushed-without-a-management-server.md)),
tried with boot counting and kept only where it starts: every step after
the first undoes itself.

## Laid anew with pools, as atomos lays a machine

The owner gave the SanDisk wholly to the tests (2026-12-26 21:18): it may
be laid anew at any time, with ZFS as soon as ZFS is ready there, and the
laptop follows atomos away from Debian. Its project in the products'
defaults is one pool `data` on its one disk -- `external`, since a USB disk
can be taken out, and `encrypted`, its key the vault's -- with the datasets
`home` (`/home`), `work` (`/srv/work`, what QA keeps: the desktop rounds,
the landings' bundle and states, the fuzz crashes, the results and backups)
and `release-key` (`/srv/release-key`, the release test key's two sealed
files), the vault opened by the TPM, the two system slots, and neither
`atomos-work` nor btrfs-progs. It validates whole, six findings
acknowledged; the six and the run are in the block's report
(laptopzfs, roadmap M0.617). The TPM alone is not a laptop's default: a
laptop's standard asks a PIN beside it (decision 0080 as amended, Q-585),
and a test machine started again from afar is to state the TPM alone as
`vault.pin: false`, acknowledged as `vault-opens-without-pin` -- a field
and a finding M8.21 brings, neither built yet.

No installer writes it yet, and nothing is written by hand in its place
(D-20261226-1701):

- every installer refuses a vault that opens at boot until atomos Setup
  seals the device's key to the TPM (M8.30), and a pool beside SSH, or an
  encrypted one, needs that vault;
- the disk the laptop starts from is installed over only by Setup from
  memory (M8.31): `install` refuses a disk with anything mounted, and
  `install --beside` refuses a pool;
- a home on an encrypted pool stays root's until M6.39 gives it to its
  person after the key, so the person's session could not keep its
  secrets there.

The laptop leaves on 2027-01-02, before M8.30 and M8.31 land. So the
laptop keeps its btrfs work disk and the runner until then, and a pool on
real hardware through the product is proven on another machine.

The coordinator's ruling (a) on runnerkey (2026-12-27) ends the runner: no
runner image remains, and the laptop is to end with one disk, one
installation and one host key in its vault, its versions coming by
`atomos publish` from a build VM and its updater (decision 0098), not built
on the laptop. Pushing a version needs a vault the TPM opens at boot
(`receives_pushes`), which is M8.30's. So **the runner stays until
2027-01-02 and goes with the laptop** (the coordinator's ruling of
2026-12-29, 10:50): until then the desktop rounds build on the laptop
through the runner, as the round's README says.

What only this laptop can show before it leaves is measured by the
hardware harness, which QA runs:

- `seal-opening`: after each start, how the start opened the SSH host
  key the TPM seals -- the sessions the TPM refused for a PCR measured
  while they were open (0x128), the opening's time, IMA's measurements of
  kernel modules, and the Secure Boot state;
- `restore-rate`: one scratch file of `/srv/work` written and read back
  past the cache, a fifth of the disk kept free.

## What waits

- **Wi-Fi to choose at the desktop**: the card's firmware is there, the
  networks to join wait for the atomos Network Manager's Wi-Fi and its
  interface to the desktop (M21.12, M21.31); until then the laptop is on
  its cable at home.
- **The shell** -- the top bar and the dock (M22.12, M22.13) -- and the
  login screen (M22.17): until they land the session opens at power-on for
  its one person and the apps start with it.
- **The home encrypted and unlocked at login** (M22.16, the storage
  design's datasets).
- **The signer** itself, M2.14's third step, and its unit in the image.
- **The risk analysis counts a mount as data** (M3.120): it says this
  machine keeps no data an image does not make again, though a person's
  home is mounted on it.
