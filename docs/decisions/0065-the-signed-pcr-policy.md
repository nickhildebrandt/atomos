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
>   by whichever of the two blocks lands second.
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
>   PCR 11 (`atomos_image::pcr`) is held equal to its first step by a
>   test, and no other code works the moment out. The storage key it all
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
>   ([decision 0207](0207-the-time-service.md)). The steerer starts on the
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
