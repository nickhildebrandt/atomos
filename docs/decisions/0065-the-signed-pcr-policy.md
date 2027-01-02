# 0065 -- The signed PCR policy

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13, by the
builder, as the implementation of roadmap M8.13 under Q-343 and Q-405; built
but for the vault sealed to it, which waits for M8.4 · **Paragraphs:** §4,
§12 ("Secure Boot and TPM in the first release"), §13 · **Amended by:**
[0080](0080-physical-access-and-the-pin.md) (as amended 2026-12-30: no PIN
in the sealing policy, as this record decided first); [0260](0260-atomos-setup-the-uki-s-second-profile.md);
D-20261230-0009 (the owner, 2026-12-30: no machine has a start PIN)

> **Amended 2026-12-30** (D-20261230-0009, the owner: no machine has a
> start PIN; D-20261230-0026, the coordinator: no field of physical
> access; [decision 0080](0080-physical-access-and-the-pin.md) as amended
> 2026-12-30): **no PIN.** No machine's start asks for one and no setting
> makes it ask: the vault's seal holds the moment below and no
> authorization value, the TPM opens it, and a person's data stays closed
> until that person signs in. The amendment of 2026-12-20 below is
> restated in its point on the PIN, and the Consequences say "no PIN".

> **Amended 2026-12-30** (block readykey, roadmap M6.27's leader; the
> coordinator's cut of 2026-12-30 05:16, rulings-1230-0522 item 8, which
> the amendment of 2026-12-20 below names as research's "second PCR-policy
> key for the `ready` phase"): **a second PCR-policy key signs PCR 11 for
> the `ready` phase alone**, beside the first, which signs it for the
> moment the stub leaves it at alone.
> - **Why two keys.** A person's wrap is to open on the running system a
>   person signs in to, and never in the initramfs or the early units,
>   where the vault opens; the vault is never to open there. A key's
>   approval opens whatever is sealed to it wherever PCR 11 holds a value
>   it signed, so one key signing both phases would open the vault at
>   `ready` and a person's wrap in the early boot. With two keys, the
>   vault's seal names the first key's `PolicyAuthorize`, a person's wrap
>   the second's (M6.27, 39-personwraps), and neither key's signature
>   satisfies the other's: the TPM takes an approval only by
>   `VerifySignature` under the key the policy names.
> - **What each key signs**, in `systemd-measure`'s phase words: the first
>   key PCR 11 as the stub leaves it, before any word (`--phase=:`, as
>   until now); the second PCR 11 once `systemd-pcrphase` has measured
>   `sysinit` and then `ready` (`--phase=sysinit:ready`;
>   `atomos_image::pcr::Phase`, `READY_PATH`). `atomos-init` measures no
>   word, so neither `enter-initrd` nor `leave-initrd` is on the path. On
>   a machine whose barrier measures `atomos-pools` before `sysinit`
>   (03-earlywindow), that word heads the path the second key signs, added
>   by whichever of the two blocks lands second: earlywindow, which signs
>   `--phase=atomos-pools:sysinit:ready` there
>   (`atomos_image::pcr::POOLS_READY_PATH`, by
>   `atomos_engine::pcr_policy::PolicyKeys::measuring_the_pools` for a
>   machine that keeps its device vault on a pool).
> - **`.pcrsig` carries both**: one list of the SHA-256 bank, the first
>   key's policy and then the second's, each by its key's fingerprint
>   (`pkfp`) -- what `ukify` makes of `systemd-measure` run once per key
>   (its `combine_signatures`), written short. Every reader picks a
>   policy by its key's fingerprint (`atomos_tpm::policy::SignedPolicy`,
>   systemd's `tpm2_find_signature`), so the second entry changes nothing
>   for what is sealed to the first. Held byte for byte to
>   `systemd-measure sign` per key, and on a software TPM: what is sealed
>   to the second key opens at `ready` alone -- not as the stub leaves
>   PCR 11, not at `sysinit`, not past `ready` -- and what is sealed to the
>   first stays closed at `ready` (`crates/atomos-engine/tests/deliver.rs`).
> - **Its public half in the image.** `.pcrpkey` holds one key, the first,
>   as the stub hands one on. The second's ends the initramfs, in an
>   archive of its own at `/atomos/tpm2-pcr-ready-public-key.pem`
>   (`atomos_image_names::READY_POLICY_KEY`), as the stub appends the
>   archive of `.pcrpkey`'s key: measured into PCR 11 with `.initrd`, so
>   that the image names both keys, and a signature is made only over an
>   image that does (`atomos_engine::pcr_policy::PolicyKeys`).
>   `atomos-init` hands it on beside the stub's two files, as
>   `/run/systemd/tpm2-pcr-ready-public-key.pem`, at the system's start
>   alone -- never in atomos Setup, where nothing sealed to either policy
>   opens -- and hands nothing on, with a warning, where the signature is
>   there and it is not (`atomos_init::policy`).
> - **Made, kept and used as the first.** `pcr-policy-ready.key` beside
>   `pcr-policy.key` in the machine's directory of keys, RSA-2048 with the
>   exponent 65537 as PKCS #8, the builder's alone, under this record's
>   exception and form; one key in both files is refused. `atomos init`
>   makes both; no build makes either, and a build without either is
>   refused naming it and the command; `atomos key create pcr-policy
>   --machine <name>` makes each that is not there and is refused where
>   both are. Losing the second stops the next build, never the machine's
>   start; made anew, nothing sealed to the old one opens under images
>   signed with the new one, and how a person's wraps are made again then
>   is the wraps' (M6.27). A test signs with a pair of its run's own.
> - **Not changed here:** both keys stay RSA-2048 until 04-pcrkeyecdsa
>   moves the pair; both sign the SHA-256 bank alone until 00-pcrbanks
>   (D-20261230-1444) signs both banks, for each key.

> **Amended 2026-12-29** (roadmap M4.60, REQ-BOOT-124, REQ-VAULT-113; the
> brief `earlywindow`): **on a machine with a pool the moment ends before
> any pool is read**, not at `sysinit`. Found in the code and in a start
> under QEMU with swtpm (the test
> `early_sealed::an_encrypted_pool_its_tpm_opens_derives_one_early_key_at_every_start`
> before the change): the pool was created and imported first
> (`atomos-pool-import-data.service` finished at 5.00 s), the early unit
> opened the seal after it (5.24 s), the keyring opened it a second time
> after the local filesystems (5.93 s), and `systemd-pcrphase-sysinit`
> closed the moment only after both (6.10 s) -- so whatever a crafted pool
> did to the kernel as ZFS read it met a TPM that would still open the
> seal, for root or anyone who reached `/dev/tpmrm0`.
> - **The order now.** Where the TPM opens the vault: the early unit,
>   `atomos-early-unlock.service`, opens the unlock key K from the seal on
>   the ESP -- in the moment, before `sysinit.target`, after systemd's
>   early TPM units and ordered after nothing of a pool's; then the
>   barrier `atomos-pcrphase-pools.service` measures the phase word
>   **`atomos-pools`** into PCR 11, which ends the moment; then each pool
>   is created where it is new and imported, by the GUID `pools.id` keeps
>   and from the members `members.id` names (Q-370) -- each of those units
>   requires the barrier and is ordered after it --; then the early key,
>   derived from K, is loaded, and the keyring takes K from the early unit
>   and never asks the TPM. The early unit holds K by no clock until the
>   keyring takes it, or until systemd stops it because the keyring's unit
>   ended without it (`BindsTo=`; the coordinator's ruling of 2026-12-30):
>   a timer would leave a slow first start's vault shut until the next.
>   The early unit and the barrier wait for systemd's units that measure
>   before `sysinit` and for `systemd-tpm2-setup-early.service`, which
>   makes the storage root key, but not for `systemd-tpm2-setup.service`,
>   which only copies that key's public half to `/var` (systemd 257.13's
>   units and `tpm2-setup.c`, read 2026-12-30). Where a person's passphrase or the
>   hypervisor's credential opens the vault, nothing of the vault is
>   sealed to the moment: the barrier stands before the pools all the
>   same -- one order for every way where it holds --, and the early unit
>   stays after the import it needs, as the order of opening and closing
>   the moment means nothing there.
> - **One phase vocabulary, an atomos word only where systemd has none.**
>   systemd 257's phases are `enter-initrd` and `leave-initrd` (an
>   initrd's own: `atomos-init` is the initramfs, no systemd runs in it),
>   `sysinit` (after `sysinit.target`, after the local filesystems, so
>   after the pools), `ready`, `shutdown` and `final`. None stands between
>   the seal's opening and the import, so the word is atomos's. It is
>   measured by systemd's own `systemd-pcrextend`, through its Varlink
>   service (`systemd-pcrextend.socket`, `io.systemd.PCRExtend.Extend`
>   with `pcr` 11 and `text` `atomos-pools`, asked by `varlinkctl call`),
>   so that systemd's record of its measurements,
>   `/run/log/systemd/tpm2-measure.log`, names it beside `sysinit`. Two
>   QEMU runs with swtpm ruled out running `systemd-pcrextend` itself in
>   the barrier's walls. First, `--graceful` as systemd's barriers run it:
>   in a PID namespace of its own it takes itself for a container's, said
>   "No complete TPM2 support detected, exiting gracefully" and succeeded
>   having measured nothing, the pools then read with the moment open.
>   Second, among the machine's processes and without `--graceful`: it
>   measured, but systemd 257 marks its record as being written (the
>   sticky bit) before it reads the boot's identifier from `/proc/sys`,
>   which the baseline's `ProcSubset=pid` hides, and so left the record
>   marked unfinished -- every later measurement, `sysinit`'s too, went
>   unrecorded. Only the claims saw either. The service runs in systemd's
>   own unit, among the machine's processes, and answers root alone over
>   a socket that is root's; the barrier is shown that socket alone of
>   `/run/systemd` (`PCR_EXTENSION`, by the unit module, for the one case
>   of root's that asks for a measurement) and fails where the service
>   answers with an error. The signed policy names PCR 11 as the stub leaves it,
>   before any phase word: `atomos-pools` -- and, on a machine without a
>   pool, `sysinit` -- is the first word measured after it, and either
>   ends the moment. The barrier halts the machine where it cannot measure
>   (`FailureAction=halt`, as `sysinit`'s), runs only where the stub
>   measured the image (`ConditionSecurity=measured-uki`) and never in
>   atomos Setup; it is root's (`Root::Barrier`): the service answers
>   root alone. It runs under the AppArmor profile its manifest gives it,
>   enforced and loaded before it by the one loader of the enforced
>   profiles, `atomos-apparmor-profiles.service` (D-20261230-0038-3,
>   D-20261230-1133); the profile lets it write that one
>   socket, granted for the case that asks for a measurement, and attaches
>   what no mount of its namespace holds beneath `/atomos-disconnected`,
>   read there alone: `varlinkctl` asks the kind of such a thing as it
>   ends, once for its own PID namespace and once for its own `/run`, which
>   `AppArmor` refused as a disconnected path until the compiler could say
>   it (seen under QEMU, 2026-12-30; the coordinator's ruling of 14:55).
> - **The boot's phase words, in their order, written here once:** the
>   early unit opens the seal before any phase word; the barrier measures
>   `atomos-pools` (on a machine with a pool); systemd measures `sysinit`;
>   systemd measures `ready`. A word measured before these, or between
>   them, is added to this list by the change that adds it.
> - **The roles** do not grow: the barrier reaches no TPM itself, systemd's
>   measuring service does.
> - **The journal's anchor key** signs "in the initramfs and the early
>   units alone": on a machine with a pool, that is before the pools are
>   read now, and the signer of M4.123 has to sign there -- its keys and
>   anything else sealed to the moment cannot be kept on a pool.
> - **Claimed** by `vault:closed_before_the_pools` (the barrier taken as
>   written, its word in systemd's record, ordered before every pool's
>   units and, for the TPM's way, after the early unit) and by
>   `vault:seal_shut/tpm` (root asks the TPM for the seal once the claims
>   are asked, after the pools were read, and the TPM refuses it for its
>   policy: `atomos-keyring shut`). That claim is asked after `sysinit`,
>   which ends the moment on every machine; what holds the barrier to its
>   place is a QEMU test that asks the same as root at once after the
>   import, before `sysinit.target`, where the TPM refuses -- and opens the
>   seal there, the claim of the order failing, where a drop-in leaves the
>   phase word out
>   (`early_sealed::the_seal_is_shut_at_once_after_the_import_and_opens_there_where_the_phase_is_left_out`).
> - **The order closes the seal, not K, against a broken kernel.** K is
>   opened before the import and held in the early unit's memory until the
>   keyring takes it, after the local filesystems (`BindsTo=` ends it
>   earlier where the keyring fails or is stopped): a crafted pool that
>   breaks the kernel as ZFS reads it can read K there -- and the early key
>   -- as before the change it could have had the TPM open the seal. What
>   the order takes away is the seal itself: after the import, root, and
>   anyone who reaches `/dev/tpmrm0` (a user space broken through `zpool`
>   or anything else after the pools are read), is refused by the TPM, so
>   no later step of an attack opens the vault from the seal. A kernel
>   broken while K is in memory is not answered by any order of units:
>   K is sealed once (decision 0258), and a K read is lost until the vault
>   is sealed anew by Setup.
> - **What still reads storage nobody signed while the moment is open:**
>   the kernel's reading of each disk's partition table as it finds it,
>   and udev's probe of each block device (`blkid`, ZFS's labels among
>   what it reads) -- both before any unit of atomos's, and neither
>   ordered by anything here. Named, not closed.
> - **What the order costs the start, measured** (the same QEMU test's
>   second start, `early_sealed::an_encrypted_pool_its_tpm_opens_derives_one_early_key_at_every_start`,
>   three paired starts before and after on one build machine, in the
>   order before, after, after, before, before, after; 2026-12-30): the
>   pools wait for systemd's early TPM units, the seal's opening and the
>   barrier, which before ran beside the import, and no longer for
>   `systemd-tpm2-setup.service`, which only copies the storage key's
>   public half to `/var/lib/systemd` and measures nothing (systemd 257's
>   `tpm2-setup.c`). From `tpm2.target`, before and after: the local
>   filesystems 3.55, 3.28, 3.72 s against 4.00, 3.62, 2.29 s;
>   `sysinit.target` 4.09, 4.02, 4.18 s against 4.49, 4.35, 2.73 s;
>   `multi-user.target` 9.47, 8.42, 8.34 s against 9.85, 8.88, 6.16 s.
>   Two pairs put the order 0.3 to 0.5 s later, the third 1.4 s earlier
>   with the whole start faster; the starts spread wider than the order
>   moves them, so the cost is not resolved by three: at most about half a
>   second to `sysinit.target`, the medians 0.07 s later to the local
>   filesystems and 0.26 s to `sysinit.target`. The seal is opened once
>   per start where it was opened twice. The order stays whatever it costs
>   (the coordinator's ruling of 2026-12-30).

> **Amended 2026-12-23** (roadmap M18.4 and M4.69, their identity-free
> core): **the moment governs atomos's own TPM objects too**, not only
> what `systemd-creds` seals.
> - **One computation of the moment**, `atomos_tpm::policy::Moment`:
>   `PolicyPCR` over PCR 11 as `.pcrsig` signs it, `PolicyAuthorize` by
>   `.pcrpkey` with an empty reference, then `PolicyPCR` over PCR 7 and 12
>   by value -- the PCRs `atomos_init::sealed_key`'s `POLICED` and `BOUND`,
>   PCR 7's value a parameter, so that atomos Setup can seal for the next
>   Secure Boot configuration with the same code (06-setupseals, M8.30).
>   Its digest is the policy `systemd-creds` 257 seals to, byte for byte:
>   an oracle with `swtpm` and `systemd-creds` holds the two equal
>   (`crates/atomos-tpm/tests/tpm.rs`); the build's own `PolicyPCR` over
>   PCR 11 (`atomos_image::pcr`) is worked out by the same reckoner
>   (`atomos_cryptography::tpm_policy`, since 2026-12-31), and no other
>   code works the moment out. The storage key it all
>   lives under is the one at `0x81000001`, read and held to a storage
>   key's attributes, never made, persisted or evicted by atomos.
> - **The journal's anchor key** is the first such object: an ECC signing
>   key the TPM makes (`fixedTPM`, `fixedParent`, `sensitiveDataOrigin`,
>   `sign`, `noDA`), P-384 where the TPM offers it and P-256 where not, its
>   `authPolicy` the moment's digest; `userWithAuth` clear -- nothing but
>   the policy uses it --; `adminWithPolicy` clear, so that the ADMIN
>   role's empty authorisation leaves `TPM2_Certify` of it open to
>   whatever identity certifies it later; `restricted` clear, since it
>   signs digests of the signer's own messages, each prefixed with what it
>   is (`atomos journal boot start v1`); and `decrypt` clear. It is `noDA`
>   because its use holds no authorisation a guess could find: its gate is
>   the PCRs, and a lockout others' wrong guesses caused must not stop a
>   boot's anchor (measured: in lockout it signs, an object without `noDA`
>   is refused). It signs in the
>   initramfs and the early units alone; after `sysinit` the TPM refuses,
>   as it does under another PCR 7, another policy key or an add-on's PCR
>   12 (the oracles beside the one above).
> - **Its trust class is the vault's, not an identity's.** Whatever
>   satisfies the moment -- the PCR-policy key's signature and a boot that
>   reaches PCR 11's signed value under PCR 7 and 12 -- can sign a boot's
>   start, exactly as it can open the vault; after `sysinit` nothing can,
>   root included. It is no usage key of a device identity (the device
>   identity proposed on 2026-12-22 and not accepted, whose work waits in
>   roadmap M18.4): there is no EK, AK, certification or
>   quote behind it, and its signature says only that whoever held this
>   TPM in the image's moment signed. The proposal's objection to usage
>   keys under this record's key -- an approval for the running phase
>   would open the vault's seals -- concerns keys used in the running
>   phase; this one is used in the moment alone. Not proven before
>   an identity exists: that the first public half the journal anchors is
>   this machine's TPM's (the genesis), and any read of it a third party
>   could check (a certified read) -- both the identity block's (M18.4's
>   rest). Not proven across a change of the PCR-policy key either: the
>   key's policy names the old key, so a new one ends the anchor key, and
>   the hand-over to the next is the key succession that is not built yet.
>   And the signer takes the image's PCR-policy key as `atomos-init`
>   handed it on under `/run/systemd`: after `sysinit` root can replace it
>   and have a key made or checked under a key of its own -- not the
>   anchor key the journal holds from its first boot, which only that
>   boot's genesis tells apart. During the moment anyone holding
>   `/dev/tpmrm0` and the kept key can have the TPM sign any digest (the
>   policy names no command); the prefix holds for what the signer signs,
>   and the roles keep the device to the units that need it.
> - **Who opens `/dev/tpmrm0` is a closed list of roles**,
>   `atomos_modules::systemd::TpmRole`: the device signer
>   (`atomos-device-signer`, M4.69), the early vault opener (M8.4), atomos
>   Setup's NV writer (M18.54) and -- amended 2026-12-29 (roadmap M5.179, the
>   block clockfloor) -- the time service's steerer (`ClockFloor`), which
>   reads and writes the record of the latest time the machine vouches for
>   ([decision 0207](0207-the-time-service.md)); and -- amended 2026-12-31
>   (roadmap M5.30, the lane sitesgroup) -- the sites' agreement member's
>   anchor (`SitesAnchor`, `atomos-sites-anchor`), which reads and counts
>   the member's NV counter before etcd starts and reaches no network
>   ([decision 0081](0081-the-site-switch-by-majority.md) as amended
>   2026-12-31). The steerer starts on the
>   synchronising process's first request, after `sysinit.target`, when the
>   moment is closed; what it can do with the device beyond its record --
>   count a counter of atomos's, as any member of `tss` can while the
>   owner's authorization is empty -- is the price of keeping the TPM from
>   the process that talks to the network. That any member of `tss` can so
>   count the minimum version's counter ahead is older than this role and a
>   finding of its own, not closed here. A role grants the device and the
>   group `tss`; whether a program may hold one stays the program manifest's
>   to say. Today the signer's unit and the keyring's opener of the vault's
>   passphrase are written through their roles; the units that still open
>   the TPM without one -- the keyring's seal and mark of the vault's
>   passphrase, SSH's sealing units, the update floor's and brake's -- go
>   with the blocks that replace them.

> **Amended 2026-12-23** (D-20261223-0242, by
> [decision 0258](0258-the-vault-sealed-to-the-tpm-at-installation.md) as
> amended): **the vault's seal is atomos's own object under the moment**,
> not a `systemd-creds` credential. atomos Setup seals it once, at
> installation, as a TPM sealed data object whose `authPolicy` is the
> moment of the machine's next start, through `atomos_tpm::vault::seal`;
> the keyring's two units open it themselves. So:
> - The role "early vault opener" is the vault opener, `VaultOpener`: the
>   keyring's unit and the early unit, each written through it. The
>   keyring's seal and mark of the vault's passphrase are gone, and with
>   them two of the units above that opened the TPM without a role.
> - The check of "every later sealed secret" by its headers (below, the
>   amendment of 2026-12-21) does not apply to the vault: the keyring loads
>   the seal under the storage key and holds its kind, attributes and
>   policy to the vault's seal's before the TPM is asked to open it.
>   `atomos_init::sealed_key` checks the SSH host key's credential alone.
> - `PolicyAuthorize` takes a policy reference as a parameter of the
>   moment (`Moment::referenced`), empty as `systemd-measure` signs; a
>   later policy -- the minimum version's (M9.19) -- may take approvals
>   under a reference of its own.
> - The seal is worked out for PCR 7 and PCR 12 as the next start holds
>   them, not read from the TPM while Setup runs, and its digest is held
>   to the TPM's own trial session before anything is sealed.

> **Amended 2026-12-22** by [decision 0260](0260-atomos-setup-the-uki-s-second-profile.md):
> every UKI carries two profiles, the system's and atomos Setup's; PCR 11
> is worked out and signed for the first alone, and `.pcrsig` is one of its
> own sections. Setup's start leaves both PCR 11 and PCR 12 apart from
> the values seals are bound to (measured on Debian 13's systemd-boot and
> stub), so nothing sealed to the image opens there.

> **Amended 2026-12-20** (reconciliation R-23, R-38; Q-489, Q-585). Not
> built yet; the text below stays for its reasons.
> - **One seal per admitted signer** (Q-489: the Management Server signs
>   with its own TPM-born key, certified by the project's Secure Boot CA,
>   never with copied project keys, on condition that it is verified
>   first). Verified by research (`ms-own-keys.md` §5 to §7): use
>   unchanged; a Secure Boot CA per key set with CLI and Management
>   Server leaves, PCR 7 the same under every leaf (it measures the db
>   entry), one sealed blob per admitted signer chosen by the policy
>   key's fingerprint, the updater writing no image whose signer has no
>   seal, leaves revoked by dbx. Proven only by the QEMU claims O1-O9
>   and the laptop's L1-L6 in roadmap M9.67 -- until L2 holds on real
>   firmware the condition is open.
> - **No PIN** (restated 2026-12-30: D-20261230-0009, the owner: no
>   machine has a start PIN; D-20261230-0026, the coordinator: no field of
>   physical access; the amendment at this record's head). The PIN that
>   followed the declared protection here (Q-585; D-20261223-0828) -- the
>   vault and the early key sealed with PolicyAuthValue as well where
>   `physical_access` was `open` -- is struck. Research `storage-design.md`
>   §7.3 and §14 name the rest, which stands: a second PCR-policy key for
>   the `ready` phase, used only by persons' wraps; no standing seal for
>   atomos Setup, which receives keys only through act-bound seals; a
>   prediction and `.pcrsig` per UKI profile.
> - **Corrected:** `systemd-creds` takes no PIN -- systemd's
>   `systemd-creds(1)` documents `--tpm2-pcrs`, `--tpm2-public-key` and
>   `--tpm2-signature` and no PIN option (`systemd-cryptenroll
>   --tpm2-with-pin` is for LUKS alone). The sentence below that said it
>   sealed "to a PIN" is corrected in place (2026-12-30).

## Context

Decision 0063 made the TPM the way every machine's vault opens, and Q-399
the way a pool's early key does. A secret sealed to a TPM is bound to PCR
values. Bound to their values as they are at sealing, it would not open
after the next update, whose UKI measures differently; bound to nothing but
the TPM, any image that boots on the machine -- another machine's of the
project, signed with the same db key, or one with a rescue shell on its
command line -- could open it. What every machine of a systemd distribution
does instead is the **signed PCR policy** *(amended 2026-12-24,
D-20261224-1352: the boot image carries no rescue shell any more, so no
image has one on its command line)*: the secret is sealed to a public
key, and the TPM opens it wherever PCR 11 holds a value that key signed. The
UKI carries the key's public half in `.pcrpkey` and the signed values in
`.pcrsig`; `systemd-creds` seals to the one and the service manager opens
with the other.

systemd builds the signature with `systemd-measure` or `ukify`. Neither can
run on atomos's build path (§3), so the measurement and the policy are
worked out here and the signature made with OpenSSL (§4).

What follows was read in systemd 257.13's own source, Debian's
`systemd_257.13.orig.tar.gz`, and in the units Debian's `systemd` 257.13
installs: `src/boot/stub.c`, `src/boot/pe.c`, `src/boot/measure.c`,
`src/shared/tpm2-util.c`, `src/shared/creds-util.c`, `src/creds/creds.c`,
`src/measure/measure.c`.

## Decision

- **Every image the build ships carries a signed PCR policy**: `.pcrpkey`,
  the public half of the key, in PEM; `.pcrsig`, PCR 11 as systemd 257's
  stub leaves it once it has measured this image, signed, in
  systemd-measure's short JSON. The image is laid out without `.pcrsig`,
  measured, signed and laid out again with it, which the stub does not
  measure (`atomos_image::pcr`, `atomos_engine::pcr_policy`,
  `atomos_engine::deliver::bootable`).
- **What the stub measures** is worked out from the finished file: every
  section systemd's stub knows, in its own order -- the stub's own `.sbat`
  among them -- that is not empty loaded (`PE_SECTION_VECTOR_IS_SET`), each
  as its name with a nought and then its bytes as loaded, extended into PCR
  11 from noughts. A measured section larger loaded than stored is refused
  rather than guessed at. **Only systemd 257's stub is signed for**: its
  `.sdmagic` names `systemd-stub 257…`, or the image is refused -- another
  release measures other sections (258 adds `.efifw`), and a policy signed
  for the wrong ones would open nothing on the machine and say so nowhere.
- **Signed for one moment: PCR 11 as the stub leaves it.** `atomos-init` is
  the initramfs and extends no phase; systemd extends `sysinit` by
  `systemd-pcrphase-sysinit.service`, which Debian orders
  `After=sysinit.target` and `Before=basic.target`. So what is sealed opens
  in the initramfs and in the early units alone, and no longer once
  anything with systemd's default dependencies starts -- every daemon that
  listens on a network, NetworkManager (decision 0032) and the socket
  services among them, which wait for `basic.target`. **Every unit that
  opens a sealed secret is ordered before `sysinit.target`**, with
  `DefaultDependencies=no` and after `tpm2.target`, as
  `atomos-early-unlock.service` already is (Q-399); what the vault needs is
  opened there and given to `atomos-keyring.service` as the early unit
  gives it the passphrase today, never opened by the keyring itself, which
  starts after `basic.target` (M8.4).
- **The barrier holds, or the machine stops** (M8.4, with the first unit
  that opens a sealed secret): a drop-in on
  `systemd-pcrphase-sysinit.service` -- `FailureAction=halt`, since a
  `sysinit` that could not be extended leaves the moment open while the
  network comes up, and `Before=network-pre.target`, so that a unit that
  configures a network without default dependencies -- systemd-networkd's,
  were an image to carry it -- waits for it too; and a claim on the booted
  machine that PCR 11 no longer holds the signed value by the time the
  claims are asked, and that PCR 12 holds noughts. *(Built 2026-12-21 with
  the first such unit, the SSH host key's where no vault keeps it:
  `atomos_modules::systemd::hold_the_pcr_barrier`, which refuses a step that
  does not install `TPM_STACK` with it, and the claim
  `ssh:sealed_moment_closed`, which asks systemd's manager whether it took
  the halt and the order, and reads `sysinit` in systemd's record of its
  measurements, `/run/log/systemd/tpm2-measure.log`. Debian's `systemd`
  opens the TPM Software Stack only when it needs it and only suggests it:
  without `libtss2-*` installed `systemd-pcrextend --graceful` measures
  nothing and succeeds, so the barrier holds only in an image that carries
  them -- today the one whose SSH host key is sealed, and every published
  image, through `tpm2-tools`.)*
- **Sealed to PCR 7 and PCR 12 too**, by their values, beside the signed
  PCR 11. PCR 7: a db with another key in it, or Secure Boot off, opens
  nothing; a firmware update that changes it is a machine opened by its
  recovery path once and sealed again (M8.4, M18.28). PCR 12 (systemd's
  `TPM2_PCR_KERNEL_CONFIG`): the stub measures into it what configures the
  kernel from outside the image -- the command line of a signed add-on
  (`\loader\addons\*.addon.efi`, `<uki>.extra.d\`), credentials and
  configuration extensions from the ESP, a command line passed where Secure
  Boot is off -- and systemd-boot an edited one. An add-on signed with the
  project's db key passes Secure Boot and leaves PCR 7 and PCR 11 as they
  were; with `rdinit=` on its command line it would run a shell where the
  policy opens. An atomos boot measures nothing into PCR 12, so it is sealed
  at noughts. `systemd-creds` 257 takes `--tpm2-pcrs` as a mask and binds
  each PCR to its value at sealing (`tpm2_parse_pcr_argument_to_mask`), so
  **the sealer reads PCR 12 first and refuses to seal where it is not
  noughts**: a machine whose boot measured something there is one to look
  at, never one to seal to it.
- **The key is the machine's own**: `pcr-policy.key` in its directory of the
  project's keys, as PKCS #8, read, trusted as every private key there is,
  by every build. Never the db key, which every machine of a project
  shares: an image of another machine of the project would open what this
  one sealed. **`atomos init` makes the first machine's, and no build makes
  one unasked**: a build of a machine without the key is refused, saying
  how one is made -- a key made where the machine's was lost would ship an
  update that no installed machine opens its sealed secrets under, and
  nobody would be told until it stopped at its next start. `atomos build
  --new-pcr-policy-key` makes one where none is, for one machine: another
  machine's first build, or a key knowingly replaced. Where one is there it
  is refused; a key is never replaced. The build cannot tell a machine
  never built from one whose keys directory was made again from the db
  pair alone, so it does not try.

  > **Amended 2027-01-01** (attack-r4-1, high; the coordinator's ruling of
  > 2026-12-29 13:53, dispatch/notes/acts-r3-rulings-1353.md item 8; the
  > design sealrootdesign, §3, as the attack line's review sealrootattack
  > changed it, SRA-1 to SRA-8, and the coordinator ruled it at 21:10,
  > 22:24 and 23:04; realuse-r13-1 (2); the block sealroot, roadmap M4.27):
  > **"a key is never replaced" no longer describes what the seal trusts.**
  > D-20261223-0242 fixes the sealed object, never the key that authorises
  > it.
  >
  > - **The layers.** The seal's `authPolicy` is to name no key: it is
  >   `PolicyAuthorizeNV` over the state index (`0x01A70006`), whose
  >   content names the root index (`0x01A70007`) and then PCR 7 at the
  >   approved Secure Boot state. The root's content names the machine's
  >   authorising key A(m): `PolicyAuthorize(A(m), "atomos-authority")`.
  >   Both hold a `TPMT_HA` and a generation after it, 42 bytes, so that no
  >   content recurs (`atomos_cryptography::tpm_policy::root`).
  > - **The authorising key is replaced by one write of the root**, signed
  >   by the project's top key's TPM form W -- ECDSA on NIST P-256, the
  >   key above the administrators' keys as the TPM checks it (the owner,
  >   2027-01-02, D-20270102-1042-7; how W follows from the top key is
  >   02-topkeystudy's) -- by compare-and-swap: two `PolicyNV` terms of
  >   equality over the whole content, 32 and 10 bytes, each within what
  >   every chip takes as an operand (SRA-7), then `PolicyCpHash` of the
  >   one write. Nothing is sealed again. Within one authority every write
  >   takes the next generation; the state's first write after a
  >   replacement a generation the new authority chooses above the one
  >   held, never at or below it, so that no content the state held comes
  >   back and no former authority's approval replays once W writes the
  >   root back to it (SRA-8, T09; `Error::Recurring`; the review of
  >   2027-01-02, finding 1). What either index is to hold is made inside
  >   the types -- the root's of an authorising key, the state's of a PCR 7
  >   value through the root --, so that no approval names another policy
  >   (finding 2).
  > - **A state of the machine never permits a write.** The root, the
  >   state, the signer epoch and the gate are written under their policy
  >   alone, none by the owner (no `OWNERWRITE`) or by their own
  >   authorization value -- the latter refused on swtpm (finding 3) --,
  >   and every branch of every policy begins with a signature. A term that
  >   names the machine's state -- the PCR of 00-sealrootwrite's write
  >   phase -- only narrows when a signed write can happen. The minimum is
  >   written so once 00-floorwriter defines it as the seal names it, a
  >   counter under its policy as the gate is; until then its own
  >   authorization value counts it.
  > - **Image signers** -- the PCR-policy keys of the command line and of
  >   each plane instance -- are admitted by A(m)'s delegation bound to
  >   the signer epoch (`0x01A70008`, [decision
  >   0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
  >   as amended 2027-01-01), pinned to `TPM2_Unseal` and `TPM2_Sign`,
  >   never to a write. A signer is removed by raising the epoch by one
  >   and delegating the remaining signers anew; from then on its
  >   delegation opens nothing in any boot, an image it laid on the ESP
  >   itself included. **A person's departure is such a removal**: the
  >   register's removal of a person who could read a signer's key -- an
  >   administrator holding `full`, by `atomos admin remove` or the act
  >   made in place of hers -- removes each such signer, and the epoch is
  >   raised for every machine whose signer's key she could read, a new
  >   one admitted at the new epoch by A(m)'s delegation. A PCR-policy key
  >   lost or exposed is replaced so too: a new key admitted, the old one
  >   removed by the epoch. The epoch only goes up: a new authority's
  >   first write after the root is replaced chooses a value above the one
  >   held, never at or below it, so that a root W writes back to a former
  >   authority (T09) reopens none of that authority's delegations
  >   (`Machine::epoch_rewritten`; the review of 2027-01-01, finding 3).
  > - **The one-time branches** of Setup's first writes hold for the first
  >   write alone: the root's and the minimum's are
  >   `PolicyAuthorize(S_r, "atomos-first")`, the gate below the machine's
  >   base plus one (`PolicyNV(G, <, b+1)`), `PolicyNvWritten(NO)`, the
  >   command; the state's, by Setup's own one-time key S_s,
  >   `PolicyAuthorize(S_s, "atomos-first")`, `PolicyNvWritten(NO)`,
  >   `TPM2_NV_Write` -- no gate, as S_s is made in Setup after the bundle is
  >   signed (SRA-1, SRA-4; the coordinator, 23:04 point 1). Without
  >   `PolicyNvWritten(NO)` a leaked one-time key writes the written root or
  >   state again after every replacement (measured, T05, T05d).
  > - **The gate** (`0x01A7000C`) is a counter the bundle's one-time key
  >   alone counts (`PolicyAuthorize(S_r, "atomos-gate")`,
  >   `PolicyCommandCode(NV_Increment)`); Setup counts it past the machine's
  >   base b once the signer epoch stands, and no first write holds after,
  >   on a TPM whose owner stays open too (G02, G03, G05, G07). The base is
  >   a constant of the machine's signed statement, never in the root
  >   (SRA-3; 00-floorwriter).
  > - **Setup again** (SRA-6): on a TPM atomos closed, no index is defined
  >   anew, so Setup again is (a) after a firmware clear, with a bundle
  >   whose base lies above the chip's largest count, or (b) adopting the
  >   indices intact, each read by its own empty authorization and held to
  >   the machine's record -- the root, the epoch and the state equal to the
  >   record's, the minimum and the gate at or above it -- refused, naming
  >   the index, where one differs (07-setupagain). The move of the root to
  >   a new writer signed by the former top key is not built (SRA-5): a
  >   replaced top key reaches an installed machine through Setup again.
  > - **What remains, said plainly:** a leak of S_r during Setup -- the
  >   bundle maker's trust, a denial of service too; a key leaked out of
  >   Setup's own memory, S_s, writing a state defined anew on a TPM whose
  >   owner stays open (G04); the former top key after an exchange, until
  >   Setup again (SRA-5); a machine that has not heard of a removal, until
  >   it hears; and "root on the running machine gains nothing beyond the
  >   moment" holds for root without a current signer's key (SRA-9). The
  >   residuals of the write phase and of the dbx entry are
  >   00-sealrootwrite's.
  > - **Proven so far, and not:** every policy, every Name of the seal's
  >   indices and every approval is worked out by the one reckoner and held
  >   to TPM 2.0 Part 3 by known answers worked out apart and by
  >   properties. The attack line's plays (sealrootattack-runall.log,
  >   `gate2` with `PolicyNvWritten(NO)`) are made again through atomos's
  >   own binding against swtpm, every digest from the reckoner, each
  >   refusal at the play's command and response code (`atomos-tpm`'s
  >   `tests/seal.rs`): Setup's first writes in its order and the gate
  >   closed past the base; T04, refused by its cpHash, which names the
  >   root unwritten, and T05 and T05d, their cpHash over the written Name,
  >   by `PolicyNvWritten(NO)`, each beside its positive control; T03 -- an
  >   admitted signer's approval of the empty image policy -- and T02a, T02b
  >   and T07's form on the epoch and the state; the root's
  >   `PolicyAuthorizeNV` and the epoch's and the gate's `PolicyNV` -- T06a
  >   to T06d for a removal and for a departure, T08a to T08d with the
  >   former authority's raise refused and the successor's taken, T09, G01
  >   to G07, and G09 in O01's form; the PCR 7 form of 05-dbxappend's ruling
  >   (b), a changed Secure Boot state opening nothing until the authority
  >   rewrites the state; and Setup again's reading of each index by its own
  >   empty authorization, set beside the record. Two forms differ from the
  >   plays': the approval of the root's first write carries no gate term,
  >   the branch does; and the minimum is the seal's, which 00-floorwriter
  >   defines, so the plays on it -- T07's own, T10, T11, the heal's H01 to
  >   H09 -- are 00-floorwriter's and 00-floorseal's, and the closing
  >   variant's C01 to C06 are gate2's G. T01, whose image policy carries
  >   the floor term, is 00-floorseal's; X01 to X18 and the toctou plays
  >   are 00-sealrootwrite's. **A command whose approval binds its
  >   parameters (`PolicyCpHash`) carries them unencrypted**: the TPM
  >   takes the `cpHash` over the parameters as they cross (TPM 2.0 Part
  >   1, §18.7 and §21), so an encrypted one matches no approval -- sent
  >   encrypted, every such write of the plays is refused with `0x99D` at
  >   Setup's first. So such a write may carry no secret -- only what its
  >   approval names, a policy's digest, an epoch, a count --, and the
  >   binding holds that by type: an NV write is typed open or secret
  >   (`NvData`), and a secret under a policy that binds the parameters is
  >   refused before anything is asked of the TPM (the coordinator's
  >   condition, 2027-01-01; the wire read by `atomos-tpm`'s
  >   `tests/seal.rs`). A secret written under approval is sealed into an
  >   object first, and the object's public result written under the
  >   cpHash approval: the one way. `PolicyNameHash`, which would keep the
  >   parameters encrypted, is not used, since it names the handles alone
  >   and so approves any value written, which is no approval (the
  >   coordinator, 2027-01-01). What the TPM answers stays encrypted.
  >   Nothing of the product seals or writes under these policies before
  >   06-setupseals defines the seal in Setup's order, and the block that
  >   first seals under them (00-floorseal, 06-setupseals) states that
  >   condition. Until then the seal is as this record's text above says,
  >   and `atomos build` still refuses to replace a PCR-policy key.
  > - **The chip's handles** (`atomos_cryptography::tpm_policy::nv`, one
  >   type; the coordinator's R133-4 and his rulings of 2026-12-30 08:31 and
  >   2026-12-31 11:08 to 12:00):
  >
  >   | Handle | Index | Kind | Block | Written |
  >   | --- | --- | --- | --- | --- |
  >   | 0x01A7_0001 | `Minimum` | counter | develop; 00-floorwriter's writers | at the start |
  >   | 0x01A7_0002 | `Proven` | ordinary | develop; 00-floorwriter's writers | at the start |
  >   | 0x01A7_0003 | `LedgerAnchor` | counter | develop; goes in 61-machinerecord2's commit (D-20261230-0917-7) | while running |
  >   | 0x01A7_0004 | `AnchorBegun` | ordinary | develop; goes with `LedgerAnchor` | at the start |
  >   | 0x01A7_0005 | retired | - | - | - |
  >   | 0x01A7_0006 | `State` | ordinary, 42 bytes | sealermoment's handle; laid by sealroot | at the start |
  >   | 0x01A7_0007 | `Root` | ordinary, 42 bytes | sealroot | at the start |
  >   | 0x01A7_0008 | `SignerEpoch` | ordinary, 8 bytes | sealroot | at the start |
  >   | 0x01A7_0009 | `Vouched` | ordinary | clockfloor | while running |
  >   | 0x01A7_000A | `RecordAnchor` | counter | machinerecord | while running |
  >   | 0x01A7_000B | `RecordBegun` | ordinary | machinerecord | while running |
  >   | 0x01A7_000C | `Gate` | counter | sealroot | in Setup alone |
  >   | 0x01A7_000D | `Installed` (reserved) | - | 01-tpmservicecore | - |
  >   | 0x01A7_000E/0F | `MemberAnchor`, `MemberBegun` (a seat's alone) | counter, ordinary | sitesgroup; a line of 04-poolsgeneration's list, laid by 48-sitescertificates | - |
  >   | 0x01A7_0010/11 | the persons' records' counter and begin | counter, ordinary | 03-ledgergeneration | - |
  >   | 0x01A7_0012/13 | `DeviceVaultAnchor` and its begin | counter, ordinary | 03-ledgergeneration (D-20270101-0033) | - |
  >
  >   The last column is information; each index's write phase is declared
  >   in the type by 00-sealrootwrite. 04-poolsgeneration's one list counter
  >   and its begin, and 06-setuprescue's counter of Setup's starts, take
  >   the handles their blocks claim. **The counters per machine**, against
  >   the six the PC Client platform profile guarantees: on this tree every
  >   machine has three (`Minimum`, `LedgerAnchor`, `RecordAnchor`), four
  >   once 06-setupseals defines the gate.
  >   As ruled, a machine with a state pool has six -- `Minimum`, `Gate`,
  >   `RecordAnchor`, the list counter, the counter of Setup's starts while
  >   it stands, and `DeviceVaultAnchor`, which is added in the release in
  >   which `LedgerAnchor` leaves (61-machinerecord2's commit), never later
  >   -- and one without a state pool, which keeps its lines in the machine
  >   record, five; no block adds a seventh, and a seat's member adds none
  >   (the coordinator's ruling of 2027-01-01 02:17).
- **RSA-2048 with the exponent 65537, PKCS #1 v1.5 over SHA-256** -- Q-202's
  exception to the strongest choice, forced twice. systemd 257 hands the TPM
  an RSASSA signature over SHA-256 and no other kind in `PolicyAuthorize`
  (`tpm2_policy_authorize`, `.sigAlg = TPM2_ALG_RSASSA`), so no elliptic
  curve: P-256 would be refused at every start. And the PC Client TPM
  profile has every TPM load RSA-2048 with that exponent and leaves RSA-3072
  optional -- swtpm loads it, not every TPM in a machine does -- and a
  machine whose TPM does not load the key opens nothing. A key of another
  size or exponent is refused. The scheme is deterministic too: the same
  image is signed into the same bytes (§13).
- **Handed to systemd by `atomos-init`**: the stub lays both into the
  initramfs under `/.extra/`, where systemd reads them only in an initramfs
  of its own; `atomos-init` copies them to the new root's `/run/systemd/`,
  on the `/run` it mounts there in a step of its own (`atomos_init::policy`).
- **A test image carries none**: `atomos_engine::deliver::tested` leaves both
  sections out, as it leaves the db key's signature, so that nothing a test
  makes opens what a machine sealed. A test that boots the TPM path signs a
  policy with a key of its run's own (M20.4). *(Built 2026-12-21, with the
  SSH host key sealed to the TPM: `atomos_engine::deliver::with_policy` lays
  the test image out again with a run's key's policy as it is signed --
  `atomos test` a key made for the run, the acceptance tests the PCR policy
  key the test made for its build -- so every test image boots the TPM
  path a machine boots.)*
- **Sealing**, on the machine: `systemd-creds encrypt
  --with-key=tpm2-with-public-key --tpm2-public-key-pcrs=11
  --tpm2-pcrs=7+12`, the public key the one `atomos-init` handed on, PCR 12
  read as noughts first; opening, `systemd-creds decrypt` or the service
  manager's `LoadCredentialEncrypted=` in a unit before `sysinit.target`,
  with the signature found where `atomos-init` put it. Which secret is
  sealed when is M8.4's. *(Amended 2026-12-21: neither checks how what it
  opens was sealed. systemd 257.13's `systemd-creds decrypt`, told
  `--with-key=tpm2-with-public-key` and another public key, opened a
  credential sealed with a host secret, and it opens one sealed with its
  null key everywhere but where a TPM is present and Secure Boot on. A secret kept where anyone may
  write -- the ESP -- is opened only after its unencrypted headers are held
  to this sealing: the key type, PCR 7+12 by SHA-256 value, the policy for
  PCR 11, the image's public key byte for byte. Anything else is refused
  and said. The SSH host key's is checked by `atomos-init`, which hands on
  a copy to be opened (`atomos_init::sealed_key`); every later sealed
  secret takes the same check (M8.4). A secret sealed exactly so by someone
  who can seal to the machine's TPM is not caught by any header: a seal
  keeps a secret, it does not prove who sealed it.)*

## The gap accepted: no rollback binding (Q-383)

*Since 2026-12-14 the minimum version itself is kept, in an NV counter of
the TPM the updater refuses every older release by ([decision
0078](0078-the-tpm-anchored-minimum-version.md)); what stays open below is
that counter in the sealing policy.*

Every image ever signed with the machine's key opens what it sealed --
an old one with a known hole among them, booted from the ESP by anyone at
the machine. Q-383 decides a TPM-anchored minimum version against that, and
M9.19 builds it. **It is not in the sealing policy, and is accepted as a
named gap until M9.19**, for these reasons, read in systemd 257:

- `systemd-creds` 257 seals to a public key and to PCRs by their values,
  and to nothing in the TPM's NV memory: its call passes
  `pcrlock_policy = NULL` (`src/shared/creds-util.c`), and `systemd-pcrlock`'s
  `PolicyAuthorizeNV` reaches LUKS alone, which atomos's pools do not use
  (Q-369) -- and even there not beside a signed policy: "Policies with both
  signed PCR and pcrlock are currently not supported"
  (`tpm2_make_policy_session`).
- The unsealing runs `PolicyPCR` and then `PolicyAuthorize` and nothing
  between, so a `PolicyNV` on a version counter signed into the policy --
  "this image's version is at least the counter" -- is a branch systemd never
  satisfies: the secret would open nowhere.
- A sealing and an unsealing of atomos's own, with an NV counter, is the
  mechanism of its own Q-383 rules out ("standard facilities").

**How it closes.** Not without sealing every machine's secrets again: no
seal systemd 257 makes can take a rollback binding later. What M8.4 builds
makes that sealing no person's work: the keyring holds the vault's secret
-- and the runtime vault the early key (Q-399) -- once the moment has
passed, and sealing needs no moment, only the public key and PCR 7 and 12
as they are. So M9.19, once systemd's credentials take an NV-bound policy
(`PolicyAuthorizeNV`, as `systemd-pcrlock` defines it) beside a signed one,
ships an image whose
keyring seals each secret anew beside the old one, under the policy with
the minimum version in NV, and drops the old seal once the new one has
opened at a start: every machine moves itself, at its first start of that
image, and from then on a version marked good raises the minimum by
rewriting the NV policy, never the secrets.

## Alternatives

- **`systemd-measure` or `ukify` in the build.** An external command on the
  build path (§3).
- **The db key as the policy key.** One key fewer, and every machine of the
  project opening every other's secrets with its own images.
- **Seal to PCR 11's value at sealing time, resealed at every update.**
  `systemd-pcrlock`'s way: a policy kept in the TPM's NV memory, predicted
  from an event log, every update a resealing that can fail halfway. The
  signed policy needs nothing written to the TPM after the first sealing.
- **Sign the moment with `sysinit` too.** It lasts from
  `systemd-pcrphase-sysinit.service` to `systemd-pcrphase.service`, which
  Debian orders only after `remote-fs.target` and before
  `systemd-user-sessions.service`: every daemon of `multi-user.target`
  starts and listens inside it, and one taken over there opens the vault.
- **Keep that moment and move `ready` before `sockets.target` and
  `network-pre.target` by a drop-in.** The keyring starts after
  `basic.target`, which comes after `sockets.target`, so `ready` before
  `sockets.target` would leave the keyring nothing to open; and the moment
  would end at an ordering among many units rather than at the one barrier
  systemd already has.
- **Sign the moments after `ready` too.** What is sealed would open on a
  running system, which is the moment an attacker has.
- **A PCR 12 left out.** The db key is the project's, and every machine of
  it holds a copy: one add-on signed with it would be a shell where any
  machine's policy opens.
- **P-256 or RSA-3072.** Refused by systemd 257's `PolicyAuthorize`, and not
  loaded by every TPM, respectively.

## Consequences

- Every update's UKI opens what the machine sealed, without a reseal; a
  changed byte of the image, another key's signature, a command line from
  outside the image or another Secure Boot state opens nothing.
- `systemd-measure sign` -- told of every section of the image it has an
  option for, read off the image's own section table -- writes the same
  `.pcrsig` for the same image on Debian's stub, byte for byte; and a
  software TPM, its PCR 11 extended with what the stub measures and held to
  `systemd-measure calculate`'s value, opens what `systemd-creds` sealed to
  the image's key and to PCR 7 and 12 as the stub leaves it, and refuses it
  once `sysinit` is extended, once PCR 12 holds an add-on's command line,
  and under another PCR 7: the oracles in
  `crates/atomos-engine/tests/deliver.rs`, which need `swtpm`, `tpm2-tools`
  and `systemd-boot-efi` (`ci/host-setup.sh`) and run in groups of their own
  in the mechanism stage.
- Each build signs twice in effect -- the policy, then Authenticode over the
  whole -- and lays the UKI out twice: a kernel and an initramfs copied once
  more, milliseconds.
- A systemd update in the image to another release is refused at the build
  until the stub's sections and order are read again here.
- **No PIN**, D-20261230-0009 (the owner, 2026-12-30; [decision
  0080](0080-physical-access-and-the-pin.md) as amended): no machine's
  start asks for one, so no start needs a person, as decision 0063 rules;
  the data stays closed without it, as a person's data opens only with
  that person's sign-in.
- **Losing `pcr-policy.key`** stops the next build, never the machine: the
  key is put back from where the keys are kept, or, knowingly, made anew
  with `--new-pcr-policy-key` -- and then every installed machine whose
  secrets were sealed to the old one is opened by its recovery path once
  and sealed again. It is material, kept as the db key is.
