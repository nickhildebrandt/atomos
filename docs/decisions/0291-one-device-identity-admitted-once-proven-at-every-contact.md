# 0291 -- One device identity: admitted once at installation, proven at every contact

**Date:** 2026-12-22 · **Status:** accepted 2026-12-24: §1-§5 under the
owner's 20:38 and 22:18 of 2026-12-22 and his decisions of 2026-12-24 (A1-A4:
D-20261224-0115, -0100, -0100-2, -0107; D-20261224-1337, -1338), §6 under
the coordinator's ruling on revocationway, decision 0379 (D-20261225-1325);
A2 (D-20261224-0100) since replaced by the owner's D-20261230-0009 (no
machine has a start PIN, §5). Proven so far: the TPM half by the research
block deviceidentity's prototype (proto3: 51 of 51 twice, `sshd` 4 of 4,
2026-12-22 22:25; its fourth round 63 of 63 twice); the link attestation's
transport only by the study contactway's lab (QUIC on OpenSSL's own server,
19 of 19) and the study contactproof's loopback check (PSK-DHE with
SecP384r1MLKEM1024, no certificate) -- its proof on the built stack is
still to run, by 00-quicprovider's spike and 05-linkacceptance's cases.
Its history: drafted by deviceidentity for the owner's decision of
2026-12-22 ~20:38 ("no interim, no person comparing numbers; one proper
mechanism, the same the first time and ever after, right by every security
standard"), revised after its independent security review; §4 written
again on 2026-12-23 by the research block admissionredesign, after the owner
refused the one-port design of that morning with its three weaknesses
(08:22, D-20261223-0822-3: "a proper solution with no problem in any case,
no hand work and the greatest comfort"), and revised after its two
independent reviews (security; daily use and faults); §1, §3 and §4 amended
on 2026-12-24 for the owner's decision of 13:37 (D-20261224-1337: the link
attestation on QUIC from the adopted quinn with TLS 1.3 from OpenSSL, silent
to everyone without the project's contact key, TLS by that key with no
certificate, and a post-quantum signature beside every quote; the three
departures granted) and of 13:38 (D-20261224-1338: quinn adopted), from the
research blocks contactway and contactproof; §6 written from decision 0379;
recorded on 2026-12-30 by the block devicerecord, with the later words laid
in where they bear: the coordinator's R2 of 2026-12-28 (D-20261228-0214-3,
§5), one administrator's permission for every act (D-20261227-1912, §6),
a lock acting at once (D-20261230-0015-4, -0015-8, §6), no list of
administrators on any machine (D-20261229-2358-5, D-20261230-0023, §2), no
machine listening for updates (D-20261229-2358-4, D-20261230-0028, §3),
the proof bound on the SSH path to the host key the command line demanded
(the coordinator, 2026-12-30 02:50, on D-20261230-0225-2, §3), the SSH host
key the kept one and no TPM key (the owner's D-20261230-0055, the
coordinator's reading D-20261230-0055-8 and his ruling of 2026-12-30 01:21,
§1), the backup's SSH client keys kept the same way (D-20261230-0225, §8),
the device keys made at the installation (D-20261227-1526-11, §1), the
start PIN gone (D-20261230-0009, §5), the EK row read as of certified keys,
a TPM without a certificate named by the L-2 key it makes
(D-20261230-1444-2, §1) ·
**Paragraphs:** §3, §4, §12, §12b, §12f · roadmap M8.14, M18.4, M18.9,
M18.10, M18.32, M18.44, M18.48, M4.54, M4.64, M4.69, M8.20, M11.11, M4.189
and M4.210 (00-quicprovider), M18.58 (this record), and the rows the blocks
04-hostkeytpm, 06-pqattestation (the dual signature), 02-linkmodels (the
formal models) and 05-linkacceptance (the link's acceptance tests) claim ·
**Builds on:** Q-343 (a TPM in every device), Q-484 (admission at
installation by a personal key), Q-485 (certificates only against a fresh
TPM quote; one offline root), Q-489 (one key model), Q-482 (the right to
enrol devices), [0057](0057-the-administrators-trust-model.md),
[0060](0060-the-administrators-keys.md) (an administrator's signature),
[0065](0065-the-signed-pcr-policy.md) (the signed PCR
policy), [0078](0078-the-tpm-anchored-minimum-version.md) (the minimum
version in an NV counter), [0080](0080-physical-access-and-the-pin.md)
(its start PIN taken away by D-20261230-0009, and physical access with
it by D-20261230-0026),
[0094](0094-one-state-model.md) (the last version marked good),
[0098](0098-versions-pushed-without-a-management-server.md) (the push),
[0149](0149-the-event-loop-adopted-from-calloop.md) (another's code
adopted), [0260](0260-atomos-setup-the-uki-s-second-profile.md) (Setup as
the UKI's profile `@1`),
[0261](0261-atomos-openssl-the-one-openssl-boundary.md) (`atomos-openssl`),
[0268](0268-ssh-host-certificates-from-the-project-s-vault.md) (the SSH
host authority),
[0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md)
(the admission register: §6), R-14 (CONTRIBUTING §4, established
implementations for cryptographic protocols) · **Amends:**
[0268](0268-ssh-host-certificates-from-the-project-s-vault.md) (admission by
the console's fingerprint and `host_keys` go; a class's devices are
certified like every machine),
[0098](0098-versions-pushed-without-a-management-server.md) (the receiver's
vault key and its pin go; CONTRIBUTING §12f's bullet on the receiver with
it), [0066](0066-post-quantum-key-exchange.md) (a second named TLS profile
for the link between two atomos devices, beside `tls::GROUPS`),
[0074](0074-the-cryptography-crate.md) (a standing exception: the dual
signature of a device's attestation),
[0096](0096-the-administrators-rights.md) (an `enrol` grant may carry a
count and an expiry), [0280](0280-atomos-identity-written-new-from-the-standards.md)
(its devices as directory objects: the register admits, Identity shows),
Q-273 (a class device's name from its EK), Q-485's amendment of
2026-12-22 (both departures reverted), M18.32, M18.48, M4.64 (the storage
root key persisted while the owner authorization is at hand)

## Context

The owner rejected every interim: no fingerprint read on a console and
compared, no first contact that works one way and later ones another. What
the code has today are three such second ways:

1. **Decision 0268** admits a machine's SSH host key by its fingerprint,
   read on the machine's console by an administrator (`atomos ssh admit
   --fingerprint`), records it in the project file (`host_keys`), and
   certifies no device of a class.
2. **Decision 0098** authenticates a machine to `atomos publish` by a
   receiver key the project made in its vault (`receiver_<machine>`),
   pinned by the client -- a key every vault holder can read, and none for
   a class, which is therefore never pushed to (`unbuilt-receiver`).
3. **The SSH host key** is an Ed25519 key `sshd-keygen` makes at the first
   boot and the machine seals to its TPM or keeps in its runtime vault
   (Q-128, M4.54): a software key in the memory of the agent that serves
   it, and -- as `docs/modules/ssh.md` says -- a key whoever can seal to
   the TPM can plant. Since the owner's D-20261230-0055 this key stays the
   machine's SSH identity -- made once at the installation, sealed, its copy
   in the project's one vault -- and the proof binds it beside the TPM's
   keys (§1); what goes of this item is a key made anew by a start and its
   admission by a person, not the key.

The decided frame is narrow. Every device has a TPM 2.0 and Secure Boot
under the project's keys (Q-343, Q-405). A device is admitted at its
installation, always by an administrator's personal key on a stick or
token, never by a code (Q-484); the certificate may complete at the first
contact. Certificates are issued and renewed only against a fresh TPM
quote, and the root stays offline (Q-485). Image projects have no plane
and no directory, "each device carrying its admin-signed admission"
(M18.35, dropped 2026-12-20). The SSH host authority signs only where an
owner's key opens the vault, never on a machine (0268).

### What the standards trust at the very first contact

| System | Hardware root | Who vouches for ownership | Freshness | Renewal |
| --- | --- | --- | --- | --- |
| IEEE 802.1AR / TCG DevID v1.10 r9 | IDevID/IAK from the OEM; or the EK and a Platform Certificate | the owner's CA, by a procedure the standard leaves open | credential activation's nonce (§6.6) on the EK path; the IAK path has none of its own | repeat the procedure |
| RFC 9334 (RATS) | the Endorser's keys | out of scope: endorsement alone is "not necessarily sufficient" (§8.2) | nonce, timestamp or epoch (§10) | -- |
| RFC 8995 (BRSKI) | IDevID | the manufacturer's MASA voucher | pledge nonce in the voucher | LDevID over EST |
| RFC 9683 (RIV) | IDevID and IAK | the manufacturer | the verifier's nonce in every quote | -- |
| ACME device-attest-01 (draft -10) | the attestation format's root; for TPMs an AIK certificate (EKU 2.23.133.8.3) | external account binding, recommended | the ACME token | a new order |
| SPIRE `tpm_devid` | DevID CA and EK CA | whoever issued the DevID out of band | server nonces, activation | the same proofs |
| Windows Autopilot | EK certificate, Microsoft's AIK service | the hardware hash registered by OEM, reseller or administrator | activation round trip | -- |
| Apple ADE and MDA | Secure Enclave, Apple's attestation root | the purchase record in Apple Business | freshness code | at most weekly |
| ChromeOS zero-touch | Google's Privacy CA after the EK check | a token handed to a reseller | the PCA's exchange | Verified Access per access |
| Keylime | the EK certificate store or a check script | the operator who adds the agent | the verifier's nonce in every quote | periodic quotes |

(Sources and section numbers: the research block's strand
`strand-standards.md`, in the coordinator's research folder.)

Every one of them pairs **a hardware root** with **an ownership
assertion** from outside the device. None admits on a genuine chip alone,
and in none does the first contact skip the proof later contacts make. A PC
has no manufacturer's voucher for atomos; the ownership assertion atomos
has is the one Q-484 decided: an administrator present at the
installation, with a personal key.

## Decision

**A device's identity is its TPM. It is admitted once, at installation,
by an administrator's signed act; at every contact after it -- the first
included -- it proves that identity by one and the same exchange; and every
certificate it holds is derived from a successful proof, never from
anything else.**

**Scope: atomos devices** -- what atomos builds and installs, physical
machines and guests. Foreign devices (Q-487: phones, printers, anything
atomos does not build) and the scanners of decision 0224 cannot prove an
atomos identity, having no Setup, no act and no TPM atomos governs; they
keep their own admission by a person's confirmation (the scope decided
for the owner by the coordinator, 2026-12-22). Every way an atomos
device is recognised -- its SSH host key (the kept one, bound by the proof,
§1), the anchor of its journal's sealer (§8), its 802.1X client, its site
links -- runs through this one.

### 1. The keys

| Key | Kind and attributes | Hierarchy, parent | Algorithm | Made | Kept |
| --- | --- | --- | --- | --- | --- |
| **EK** | the TPM maker's, restricted decryption | endorsement, primary from the TCG template | the certified ECC EK (P-384, template H-3, or P-256) where the TPM has one; the RSA-2048 EK (L-1, "for legacy use") only where it has no certified ECC EK; the EK only decrypts the activation's seed (the high-range templates set `userWithAuth`, so activation takes the empty password -- measured) | by the TPM's seed, at each use | nowhere: re-derived |
| **SRK** | restricted decryption, `noDA` | storage, primary from the TCG SRK template | RSA-2048, the template with a 256-byte zero `unique` (the one Windows persists; a parent's algorithm does not limit its children's) | in Setup, once, while the owner authorization is at hand (M4.64) | persistent at `0x81000001`, the SRK's handle in TCG's provisioning guidance |
| **LAK**, the attestation key | restricted signing, `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `noDA`, empty authorization | storage, child of the SRK (TCG DevID §3.7: owner keys there, so that a next owner's clear ends them) | ECDSA P-384 where the TPM offers it, else P-256 (EX-3) | in Setup, once per installation | its wrapped blob on every ESP |
| **The post-quantum attestation key** (PQ key) | where the TPM offers ML-DSA (TPM 2.0 Library, Version 185 and later): restricted signing, the LAK's attributes; elsewhere a software key | where in the TPM, storage, child of the SRK; elsewhere none: its private half is sealed by the TPM under the image approval's policy (below) | ML-DSA-87 (FIPS 204) | in Setup, once per installation; replaced at every re-key, the new key bound to the old (below) | where in the TPM, its wrapped blob on every ESP; elsewhere its sealed private half on every ESP; its public half a field of the admission act (§2) |
| **Usage keys**: where the project has a plane, the device's LDevID; on a node, its swtpm EK-certificate CA (M11.11); on an issuing CA's host, its issuing key (04-caroot) -- never the SSH host key (below) | unrestricted signing; exactly `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `sign`, `noDA`; `userWithAuth`, `adminWithPolicy`, `restricted`, `decrypt` clear | storage, child of the SRK | as the LAK | in Setup, at the installation (D-20261227-1526-11: device keys are made at the installation, none anew silently later), used only by the installed system | wrapped blobs on every ESP |

- **The EK row speaks of certified keys** (2026-12-31, the coordinator's
  D-20261230-1444-2): a TPM without an endorsement key certificate is
  named by the P-256 key it makes from the EK Credential Profile's L-2
  template, never by a key kept at `0x81010001`.
- **The SSH host key is no TPM key** -- this record's own statement of
  2026-12-30, after the owner's D-20261230-0055, the coordinator's reading
  of it (D-20261230-0055-8) and his ruling of 2026-12-30 01:21, which
  withdrew the block 04-hostkeytpm1; this record's text of 2026-12-24 made
  the host key a usage key, and that part is void. A machine's identity
  never changes by itself: no start ever makes a new SSH host key where one
  was ever kept. The host key is therefore the kept Ed25519 key, made once
  at the installation and sealed there (D-20261227-1526-11), with its copy
  in the project's one vault; its ways back are the seal opened again and
  that copy, and a change atomos itself makes to what the seal is bound to
  (the Secure Boot keys, db, dbx) seals it anew before it -- M8.20's SSH
  part, which stays. A key born in the TPM has neither way back, so a TPM
  key serves beside it as the machine's proof, never as its SSH identity.
  The proof binds the host key's public half beside the TPM's keys -- in e,
  with a signature of its possession (§3) -- and the SSH host certificate
  is issued for that kept key (§5). Said plainly: a kept key can be copied
  by design, its copy being in the vault, so the proof shows "this machine,
  in an approved state, holds this host key", never "this key cannot leave
  this machine"; a key replaced on purpose is proven again at the next
  contact and certified anew by the project's authority (0268,
  D-20261230-0055-8). The backup's SSH client keys are kept the same way,
  no TPM keys (D-20261230-0225; §8). What a start does whose seal does not
  open is the block 02-hostidentitykept's.
- **A usage key signs only in a signed state, on a proven boot path.**
  Its authorization policy chains two approvals, each by a key of its own
  and never by 0065's PCR-policy key (an approval by 0065's key opens the
  vault and the early key; one of these must never do that, nor the
  reverse):
  1. `TPM2_PolicyPCR` over PCR 2, 4 and 7, then `TPM2_PolicyAuthorize` by
     the **boot approval key** -- the verifier's: it approves a device's
     boot path only after replaying that device's event log (§3): PCR 7
     to the project's Secure Boot configuration with the authorities the
     project accepts, PCR 2 to the option ROMs and drivers that machine
     loaded before, PCR 4 to the device's own firmware applications
     followed by the project's boot loader, a release's UKI signed by the
     project at or above the machine's minimum, and that UKI's kernel. PCR
     4 is what the firmware measures of each boot application before
     handing it control, so no loader that runs before atomos (a shim, a
     Windows boot manager, any kernel of someone else's under Microsoft's
     db entries, which Q-323 as amended 2026-12-22 22:54 keeps only where
     they are needed: Microsoft's third-party UEFI CA only where a card's
     option ROM or a declared second system needs it, foreign boot media
     blocked everywhere else -- the composition the block bootkeysets builds,
     into which 03-uefidb was folded; recorded by 00-tonightrecords, I-14)
     can forge PCR 11 and 12 into a state the keys accept: what forges them
     shows in PCR 4 first, and the verifier approves no such log. The PCR 4
     binding stays wherever that CA remains;
  2. `TPM2_PolicyPCR` over PCR 11 and 12, then `TPM2_PolicyAuthorize` by
     the **identity approval key** -- the image's: it approves, once per
     image and the same for every device, "a boot path the verifier
     approved, and this image's running phase".

  Each approval kind carries its own `policyRef`, fixed in the key's
  policy (`atomos-boot-approval`, `atomos-image-approval`), so that
  no approval of one kind stands in for the other. The order is chosen:
  `TPM2_PolicyAuthorize` replaces the digest so far by its own, so the
  last approval of a chain is its root -- it can approve any policy, the
  earlier steps left out -- and the last one here is the image's, whose
  key is opened only by an image build, not the verifier's, which is
  online. A boot approval names one device's values and so helps only a
  device whose boot path is the same, a genuine one; it needs no binding
  to a device.

  One branch of a `TPM2_PolicyOR` per admitted signer (Q-489, 0065 as
  amended 2026-12-20). So:
  - PCR 11 is the running phase of an image the project signed; Setup
    (profile `@1`, its own PCR 11, PCR 12 not at noughts, decision 0260)
    can make the LAK but never use a usage key;
  - PCR 2, 4 and 7 are bound **by signature, never by value**, and per
    device. Measured on the test laptop: its PCR 7 holds, beside the
    Secure Boot variables, whatever its firmware logs, and its PCR 4 holds
    five of HP's own firmware-volume applications before the boot loader
    -- neither is foreseeable from an image. The verifier sends, at every
    contact, its approval of the device's replayed boot path and of the
    path the device will have once the version being pushed is booted:
    the device's own firmware events kept, the boot loader's and UKI's
    replaced by the release's, the Secure Boot variables by the release's
    dbx where it updates them. So the same keys sign before and after an
    update, with no new key or certificate; a change nobody announced (a
    firmware update, a card added, an update applied without a verifier's
    contact) stops the keys until the next contact, which approves the
    new path in the same exchange, and the device names the event;
  - an approval never expires inside the TPM (`TPM2_PolicyAuthorize` has
    no time), so a boot path once approved -- an older UKI, a dbx before
    an update -- opens the keys on that device again if it is booted
    again: the verifier refuses at the next contact a PCR 4 below the
    minimum and a dbx older than the newest it saw from that device, and a
    re-key of the boot approval key ends every earlier approval at once;
    between contacts this is the same residual as an older signed release
    (B13b), said;
  - what each key can do alone, said plainly. The identity approval key
    is the chain's root: stolen, it approves a policy without the boot
    step and opens every device's keys to whoever holds the device, as
    0065's key opens the vault; it is kept as 0065's is and answered by
    the re-key. The boot approval key, which the verifier holds online
    (§3), stolen, approves any boot path, a foreign loader's included,
    and a loader that forges PCR 11 and 12 then meets the image's
    approval: a thief who boots a device that way uses its keys on it
    until its next contact, whose event log shows the loader and is
    refused. Neither copies a key out of the TPM (`fixedTPM`).
- **Rollback and re-keying.** The policy holds no NV counter: decision
  0078's counter can run ahead of every release -- any process that may
  open the TPM can count it up, and a new counter starts at the highest
  count the TPM ever had -- and in the policy that would end the identity
  for good, a kill switch for root. An older image, still signed, is
  refused by the verifier instead (PCR 11 below the machine's minimum, at
  every contact), and where a release closes a hole through which an older
  image could use the keys, the project **re-keys**: the identity approval
  key is replaced -- also on a schedule (the cryptography standard's
  lifetime for it), when a signer is removed, and when it is suspected
  compromised. A re-key is one act: images carry approvals by the old and
  the new key through a transition; each device makes new usage keys under
  the new key at its next start and proves them at its next contact,
  which issues their certificates; the old keys' certificates are revoked.
  It is not done at every version (decision 0065's key is, M4.27): that
  would give every device new keys and certificates at every update. The
  boot approval key is re-keyed by the same act and on the same events --
  its name, too, is fixed in every usage key's policy -- and when it moves
  to a plane's signer.
- **The storage root key is persisted once.** M4.64 sets the owner
  authorization at installation; after that `TPM2_CreatePrimary` would
  need it at every boot, and the device signer would hold it -- and with it
  `TPM2_ClockSet` and the NV indices. So Setup persists the TCG SRK at
  `0x81000001` while it holds the authorization. Where the handle already
  holds the template's key under this TPM's seed -- as Windows leaves it:
  measured on the test laptop, Name for Name -- Setup uses it and writes
  nothing; where it holds anything else, Setup names the object and stops,
  for atomos never evicts another system's key (an administrator clears a
  TPM that is atomos's alone through the firmware). The handle is recorded
  in decision 0094's table of TPM state, and the salted sessions of M8.21
  bind to it.
- **`adminWithPolicy` is clear, a departure from TCG DevID §3.10.**
  Measured: with it set, `TPM2_Certify` needs a policy holding
  `TPM2_PolicyCommandCode` (the TPM answers 0x99D otherwise). Clear, the
  ADMIN role takes the empty authorization, which certifies and duplicates
  nothing (`fixedParent`); `userWithAuth` clear keeps every signature
  behind the policy. What the departure allows root: `TPM2_ObjectChangeAuth`
  re-wraps a key under a secret value -- a denial of certify, nothing more.
- **`noDA` on every identity key and its parent.** Measured: each power
  loss without `TPM2_Shutdown` counts as one dictionary-attack failure;
  in lockout a key or parent without `noDA` is refused, one with it signs
  on. The identity keys hold no secret to guess, and a lockout -- an
  authorization hammered, or a run of power cuts -- must not take the
  device's identity with it.
- **Every quote is signed twice: by the TPM and by a post-quantum key.** No
  PC TPM signs with anything but RSA or ECDSA today: the PC Client TPM
  profile 1.07 knows P-256 and P-384, and the TPM 2.0 Library Version 185
  (March 2026), which adds ML-DSA attestation keys, ships in no TPM found. A
  device identity that rests on ECDSA alone could be imitated, at the next
  contact, by an adversary with a quantum computer, whatever the TLS around
  it; and the European norms end classical signatures standing alone for
  authentication after 2030 for high risk and at the end of 2035 (BSI
  TR-02102-1 §5.3.4; ANSSI PG-083; the NIS Cooperation Group's roadmap),
  within the life of devices installed in 2027. So every quote of the LAK --
  at Setup, at every proof and at every renewal -- is accompanied by an
  ML-DSA-87 signature of the PQ key, and every judge requires both (§3).
  - **Where the TPM offers ML-DSA,** the PQ key is a second restricted
    attestation key in the TPM, `fixedTPM`, and quotes the same PCRs over
    the same q.
  - **Elsewhere** the PQ key is made by the device signer in Setup, in
    memory, signs Setup's quote there, and is sealed by the TPM under the
    policy every judge checks the running system against: `TPM2_PolicyOR`,
    one branch per admitted signer, of `TPM2_PolicyPCR` over PCR 11 and 12
    then `TPM2_PolicyAuthorize` by the identity approval key (policyRef
    `atomos-image-approval`) -- the image's running phase, signed by the
    project. Not the usage keys' policy: its boot approval comes only in
    step 4 of §3, after the quote, and peers send none (§4), so a key under
    it could sign no first proof and no proof after a change nobody
    announced. What that leaves, said: a loader that forges PCR 11 and 12
    (the residual §1 names for the boot approval key) can unseal the key on
    a device it boots; the key alone proves nothing without the LAK's
    quote, whose PCR 4 shows that loader to every judge, so it serves only
    an adversary who can also forge ECDSA and had the device in hand. It
    signs one message only: a fixed prefix and atomos's label
    `atomos-attestation-pq`, then the quote's `TPMS_ATTEST` and q, built in
    RFC 10073's way of building M' (the prefix, the label, then the message),
    so that the signature cannot be lifted into any other use. The device
    signer builds that message itself from a quote it has just obtained in
    the same call: it is no general signing oracle (below).
  - **What it is, said exactly.** It is not RFC 10073's composite: the
    TPM's attestation key is restricted and signs only structures the TPM
    makes, so the two halves sign different messages -- the quote, and a
    message holding the quote. It is a **dual signature of atomos's own
    composition** and, by the letter of CONTRIBUTING §4, a bare ML-DSA-87
    signature: a standing exception the owner granted (D-20261224-1337),
    beside the TPM exception (EX-3) it complements. It ends when every
    admitted device's TPM offers ML-DSA attestation keys.
  - **What the software key is not:** `fixedTPM`. Root on a running, signed
    device can read it once unsealed and copy it; that is a device
    compromise, which revocation answers.
  - **Its replacement is bound post-quantum.** At every re-key the device
    signer makes a new PQ key and, in the next proof, signs the new public
    key with the old PQ key (label `atomos-attestation-pq-rotate`, with the
    LAK's name) beside a quote of the LAK over its hash; a judge accepts the
    new key only through that chain from the key the act names, and records
    it. No PQ key is ever certified by the LAK alone, so a forger of ECDSA
    cannot substitute one. A device whose PQ key is thought copied is
    admitted anew, by a new act.
  - **Effective with a post-quantum act.** A quantum adversary who can forge
    the act's signature names a PQ key of its own; the PQ half therefore
    protects an identity once the act is signed by the composite (roadmap
    M4.20 on M4.16's signature: admissions signed by the composite). Until
    then it is built and checked, and said to protect only against a
    forger of the quote, not of the act.
- **WireGuard is the exception the hardware makes.** X25519 is not in the
  PC Client TPM profile (version 1.07 of March 2026, Table 4: P-256 and
  P-384; Curve25519 not even optional), no PC TPM offers it, and the
  kernel needs the key for every handshake. A device's WireGuard key is
  therefore made by its link agent whenever the agent starts, and kept in
  the agent's memory and the kernel's alone -- never on a disk, in a
  vault, in the act or on a medium (the owner, 2026-12-22 evening: made on
  the device, never in the vault, clean, no manual work). It is bound to
  the identity at every link attestation instead: each end's WireGuard
  public key is part of the e its quote covers, read by the device signer
  from the kernel itself (§3), and possession of both private halves
  enters the link's preshared key and its confirmation (§4). While the
  tunnel runs, its private half lives in kernel memory; that is said, not
  hidden (§4, a copied key).
- **The contact key is the project's, not a device's.** 32 random bytes made
  with the project and kept in the project's vault. It reaches a device in
  the secret bundle that Setup opens with the administrator's presence
  (Q-484; §2), and lives in the device's runtime vault -- never in the
  image's readable part, so a copy of an image file does not hold it. It
  authenticates membership of the project only, never an identity: every
  device of the project holds it. What it keys and how it changes is §4's.
- **No `TPM2_Clear`, nothing of another system's touched.** Every object
  but the SRK is loaded from a blob; the design uses the SRK's handle and
  no other TPM state.
- **One process uses them**: `atomos-device-signer` (M4.69), confined, with
  no network. It builds each purpose's signed message itself, so that a
  compromised caller gets no general signing oracle. It has no SSH front,
  the host key being no TPM key (above): `sshd` signs through the host
  key's own agent (`HostKeyAgent`, M4.54), which signs only data exactly
  one exchange hash long (32, 48 or 64 bytes), a parsed
  `hostkeys-prove-00@openssh.com` request naming the key, or the proof's
  possession message for that key, whose fixed prefix makes it longer than
  any of those. The device signer caps TPM signatures per source and in
  total (a token bucket), the proof first in its queue; and it validates a
  credential blob (sizes, the EK's algorithm) before it reaches
  `TPM2_ActivateCredential`. It signs with the PQ key only the message the
  bullet on the dual signature above names, over a quote it obtained in the
  same call, and never hands the unsealed key out. How it reaches the TPM
  follows the owner's one TPM service (D-20261229-2358-15: one service
  speaks to the TPM, like a driver, for every caller), which the study
  00-tpmservice designs and this record does not anticipate.

### 2. The admission: one act, at installation

In atomos Setup, after Secure Boot runs under the project's keys (Setup
enrols them in setup mode and restarts, Q-484), the administrator's
personal key -- the same presence that opens the image's secret bundle
(M8.14), and which Setup asks for before it shows anything else (the
owner's answer to evening item 16.1, (a), 2026-12-22 20:49) -- signs
**the admission act**:

*(Amended 2026-12-31, block onestatement: the act is a statement of the
one form, `atomos-statement` in the namespace `atomos-register/admit`,
decision 0349 as amended that day.)*

```
atomos-register-act, kind admit (decision 0379 item 1)
  project, machine name (a class's device: <class>-<8 hex of SHA-256(project ‖ the EK's public area)>, Q-273 as amended), class,
    the machine ID whole (128 bits)
  EK: its certificate and chain as read from the TPM, or its public key where it has none
  SRK: its public area and handle;  LAK: its public area
  PQ key: its public key, or its public area where in the TPM (§1)
  the backup's SSH client keys, where the machine has them: their public keys (D-20261230-0225)
  Setup's quote: TPM2_Quote by the LAK over PCR 0, 2, 4, 7, 11, 12, qualifyingData = SHA-256(the fields above)
  made: Setup's image version; the signer's credential with its chain to the project's one root
signature: in the namespace "atomos-register-admit", by the administrator's key (decision 0060)
```

The act is an act of the admission register (decision 0379 item 1, which
takes the place of the approval list, M18.8): written in the register's one
act form and signed in its namespace for an admission -- Ed25519 SSHSIG now
and the composite later (M4.16) -- so that it is verified, logged, locked
and revoked as every act of the register is, and counts once the register
has logged it (§6). Logged, it is the device's record: there is no second
statement of it beside the register (one register, D-20261224-0115). It
carries no time of its own: SSHSIG has none and Setup's clock is not to be
trusted; what orders acts is the TPM's clock in Setup's quote (§6) and the
register's order.

- **Who may sign in Setup**: a key whose credential holds the right
  `enrol` (Q-482, decision 0096), within its scope, **and no other
  right**. The right is granted by an act of the register (0379 item 1),
  and the act carries its signer's credential with the chain to the
  project's one root, which every judge checks with its validity and the
  revocations -- no image and no machine carries a list of administrators
  or their keys (the owner, 2026-12-29 23:58, D-20261229-2358-5; the
  coordinator, 2026-12-30 00:23, D-20261230-0023, which amends 0379 item
  15 through 47-registeranswer). A thousand devices are admitted without a
  code by a technician's grant: `enrol` for a class, with a count of
  devices and an expiry (0096 as this record amends it: an `enrol` grant
  may carry both). The expiry is a deadline for the acts' first record,
  so that a technician's acts are judged against the grant as it stood
  when it was made and its count not exhausted -- not against the day a
  device first reaches a verifier. Several administrators, and with them a technician's entry,
  exist only with the plane and Identity; a project without a plane has
  exactly one administrator (D-20261225-0852), whose own second credential
  granted `enrol` alone (below) is what its Setup takes. **The one
  exception, outside Setup:** what the plane stands on -- a router, a
  sites' member, a k3s member, the plane's host -- is admitted by `full`
  alone, signed on the administrator's own computer, never in Setup, and an
  `enrol` act for it is refused in a project without a plane (the
  coordinator, 2026-12-30 00:23, D-20261230-0023-3; carried by
  03-registerrule, which writes how such an act reaches the machine).
- **The key presented to a device is the least that admits.** Setup runs
  on hardware nobody has proven yet: a device that only pretends to be
  Setup is handed whatever is plugged in, and a key file's passphrase is
  typed on its keyboard; and a token signs whatever the computer it is
  plugged into sends it -- one touch on a false Setup would give a full
  administrator's signature over anything. So **Setup refuses every key
  that holds a right beyond `enrol`**. A full administrator who installs
  devices carries a second credential on the same FIDO2 token (evening
  item N4, decided (a) on 2026-12-22: a token required for full
  administrators), with its own application string (`ssh:atomos-enrol`),
  granted `enrol` alone; OpenSSH's `sk-` keys sign SSHSIG, one
  signature per touch. The full credential is not resident on the token
  (its key handle lives only on the administrator's own computer), or
  lives on a token of its own, so that a false Setup cannot ask the token
  for it. A technician's entry may be a key file; harvested,
  it admits up to its count until its expiry, and is removed by one act.
  The bundle's secret, which Q-484 opens with the same presence, is the
  token's `hmac-secret`, not a signature. And no act signed in Setup can
  take a name another TPM holds, nor bring back a revoked EK (§6): the
  worst a harvested signature admits is a new device, or the
  reinstallation of one not yet revoked -- which proves itself anyway
  until it is.
- **What the act proves at once**: a person with the right was there; the
  facts were read by the Setup the project published, under the project's
  Secure Boot keys -- the verifier holds the act's quote to PCR 11 of a
  signed Setup profile `@1`, PCR 12 to 0260's value for it, and PCR 7,
  replayed from the event log with its authority events, to the project's
  configuration, PCR 4 replayed to the machine's own firmware applications
  and then the published Setup's own UKI; and the firmware's measurements
  (PCR 0, 2) are recorded so that a change is named at a later contact.
- **What it cannot prove alone**: that the LAK lives in the TPM whose EK
  it names -- an EK only decrypts, so that needs the verifier's round trip
  (TCG DevID §6.6). The first contact does it, as every contact does.
- **Where it lives**: on every ESP of the device, with the LAK's blob,
  readable by root alone (the ESP is mounted `umask=0077`). The device
  carries its admission -- in an image project the only copy it needs to
  boot (Q-621) -- and the register logs it: on the plane's majority where
  a plane exists, Identity showing it (Q-511, M6.10), and in the project
  store where none does (0379 items 4 and 15); the EK's certificate is
  kept only where it is needed.

**An atomos guest** has no installer and no person at it (Q-424), and no
persistent vTPM state (M11.11 as changed 2026-12-20): its EK is new at
every start, certified by its node's swtpm EK-certificate CA. Its admission
is the signed configuration that places it (M11.18): a guest name on a
node. Its identity is therefore **derived from its node's**: the node's EK
CA key is one of the node's usage keys, proven in the node's own proof;
the guest proves at each start, by the same exchange, that its LAK lives
in a vTPM whose EK that CA certified for that guest name; its record is
the configuration's entry, not its EK, and is revoked with its nodes. A
node's CA certifies EKs only for the guests the signed configuration lets
run on it -- so a live migration, which carries the running vTPM's state
along, keeps the guest's proof valid on the target node -- and no node's
certificate supersedes a guest the configuration does not let run there.
A guest's certificates follow its proof after each start: on a plane, the
plane's CA issues them at the start, which the node requests; without a
plane, its SSH host certificate is issued at the next push (0268: never by
a machine), and until then the guest is reached through its node. For a
guest, "fixed in the TPM" means "in its node's keeping" -- said, not
hidden.

### 3. The proof: one exchange, at every contact

The verifier is authenticated first (the administrator's short SSH
certificate, or the plane CA's own); a device answers no challenge from
anyone else, so that an unauthenticated peer never makes its TPM sign or
decrypt. **The push's path changed after this text was designed:** no
machine listens for updates; the administrator's command line reaches a
machine without a plane over SSH with its short certificate and hands it
the signed version there, and a machine without SSH fetches from the
address its project names (the owner, 2026-12-29 23:58,
D-20261229-2358-4; the coordinator, 2026-12-30 00:28, D-20261230-0028;
written by 00-updatepathrecord, built by 04-updatefetch).

**On SSH the channel term is the host key** (the coordinator, 2026-12-30
02:50; 00-updatepathrecord cites it). There the exchange's channel term --
the TLS exporter below -- is the SHA-256 of the host public key the command
line demanded for this connection, and the device puts in the SHA-256 of
its own kept host key, which the proof binds anyway (§1). The command line
knows that key, for it writes that one key into the known-hosts file of
the call: the host key Setup handed back at the installation, until the
machine's certificate has been delivered; with neither a recorded key nor
a certificate it refuses before it sends anything -- never trust on first
use, and no question to a person whether a key looks right (D-20261230-0225-2).
A machine in the path cannot answer with the recorded key; one that relays
a quote to another key gets a q that differs. It is the thought of RFC
5929's `tls-server-end-point`. **What it does not give**, said: it binds
to the host's key, not to the one session; whoever holds the host key is
the device for SSH anyway. A binding to the session itself cannot be
built there: OpenSSH gives its exchange hash H neither to the command it
starts nor to its caller. A machine that only fetches makes no contact in
this record's sense: it proves itself to nobody when it fetches, nothing
is certified from a fetch, and it proves itself at its next contact with a
verifier; what travels to it under fetch is 00-updatepathrecord's. The
exchange itself, and every judgement of it, stand as written. Then:

```
device                                              verifier
 1  the act; the SRK's and the keys' public areas  ─►  act: SSHSIG valid; the signer's credential and its
                                                         chain to the project's root (enrol alone, scope,
                                                         count, expiry) as granted; not
                                                         revoked or superseded; name not held by another
                                                         EK (§6); EK chain to a maker's root, its model and
                                                         firmware not refused; LAK and SRK attributes
                                                         exact; Setup's quote as §2
 2                                                  ◄─  n = fresh 32 bytes; c = MakeCredential(EK, name(LAK), s)
 3  s' = ActivateCredential(LAK, EK, c)             q = SHA-256(n ‖ the channel term ‖ SHA-256(e)),
    Quote(LAK, PCR 0, 2, 4, 7, 11, 12; q)                  the channel term the TLS exporter (RFC 9266),
    the PQ signature over                                  on SSH the SHA-256 of the host key (above);
      (prefix ‖ label ‖ TPMS_ATTEST ‖ q),                  e what the exchange hands over: the kept SSH
      or the PQ key's own quote                            host key's public key; at a link attestation
                                                           the WireGuard public key; a log's verification
                                                           key or anchor the sealer hands over (§8)
    the event log; the firmware version's audit digest
    Certify(LAK, each usage key; q)                 ─►  s' = s: the LAK is in that EK's TPM
                                                         every TPMS_ATTEST read by atomos's own reader
                                                         (checks below); the LAK's signature over each
                                                         quote; the PQ key's signature over each quote,
                                                         by the PQ key the act names -- both required,
                                                         either missing or failing refuses; PCR 2, 4, 7
                                                         replayed from the event log (§1):
                                                         the project's Secure Boot configuration, the
                                                         machine's own firmware, then the project's boot
                                                         loader and a signed release's UKI; PCR 11 a signed
                                                         running phase not below the machine's minimum;
                                                         PCR 12 its value; PCR 0 against the act's
                                                         usage keys: qualified names under the SRK, exact
                                                         attributes, authPolicy computed by the verifier;
                                                         the TPM-held counts after the last seen (below)
 4                                                  ◄─  the boot approvals: this boot path, and the one
                                                         the pushed version will boot
 5  each usage key signs (prefix ‖ q), possible only now and only in the signed state;
    the kept host key signs (prefix ‖ q) through its own agent
                                                    ─►  each possession signature over (prefix ‖ q)
 6                                                  ◄─  the certificates (§5), with the version pushed
```

- **The same every time.** The first contact differs from every later one
  only in that the verifier has not yet recorded the act, and in that the
  device's usage keys could not sign before it (no boot approval yet -- and
  no certificate either). Activation is made and the approvals are sent at
  every contact, so nothing the verifier stored is trusted without being
  proven again. Between two WireGuard peers, which prove each other every
  two minutes, a renewal is a quote by the LAK recorded at their first
  proof and the PQ signature over it, without activation (§4). The verifier
  changes its record only after the whole
  exchange succeeded, so a presented act that fails its proof displaces
  nothing.
- **The reader's checks**, each with its own breaker, made by atomos's
  reader before anything else reads the structure: `magic` is
  `TPM_GENERATED_VALUE`; `type` is QUOTE or CERTIFY as expected;
  `extraData` is q; `qualifiedSigner` is the LAK's qualified name under the
  recorded SRK; a quote's `pcrSelect` is the selection asked for
  (CVE-2024-29039); a certify's `qualifiedName` is the key's under the SRK,
  so that a key loaded outside the storage hierarchy (`TPM2_LoadExternal`,
  the NULL hierarchy) or derived under a derivation parent is refused. A
  restricted key signs any digest the TPM hashed itself through a ticket;
  the magic check is what keeps a structure forged from another boot from
  passing.
- **Bound to the channel.** q holds the exporter of the verifier's own TLS
  session (RFC 9266), and on SSH the host key the command line demanded
  (above). A relay that terminates the verifier's session and
  opens its own to the device gets a quote over its own session's
  exporter, which the verifier refuses; a relay of the challenge to another
  TPM fails activation. Between two devices the session is the link
  attestation's TLS session (§4), and its exporter is the one labelled
  `EXPORTER-atomos-link-evidence`; the formula is the same.
- **No server's key is a TPM key.** In TLS 1.3 the server signs
  before it has judged the client, so a TPM-held server key would sign for
  every stranger -- a denial of service at about two signatures a second,
  and an ECDSA timing oracle (TPM-Fail). A device that serves a proof over
  TLS makes an ephemeral key per process; the proof that follows the
  client's authentication binds the session through the exporter. SSH
  cannot do this -- `sshd` signs the exchange before user authentication --
  and its host key is the kept one, no TPM key (§1), so an SSH stranger
  makes the TPM do nothing. Between two devices (§4) TLS has no key at
  all: both ends prove the project's contact key in TLS 1.3's external-PSK
  mode, and the identity is the exporter-bound evidence alone.
- **The clock.** The verifier keeps `(resetCount, restartCount, clock)` per
  LAK. The storage hierarchy adds a constant per key to the two counts, so
  their advance survives, compared as differences modulo 2^32; the clock is
  never offset (measured on the laptop: two LAKs' quotes and
  `TPM2_ReadClock` agree), and it orders only within one TPM -- the laptop's
  stood near 2^64 ms, set forward at some time. A later contact must
  come after the last: within one reset and restart count the clock never
  goes back; it may go back only across an advanced reset count, and by no
  more than the TPM's interval for saving its clock to NV (a power loss
  before the save; the specification's bound, about 70 minutes, taken for
  hardware). `safe` decides nothing: measured on swtpm, it reads YES again
  at the next save while the clock still stands below the value reported
  before the loss. Two incompatible histories for one LAK -- a clone of a vTPM state
  or of a whole disk with its TPM simulator -- quarantine the identity: both
  are refused and an administrator is told, rather than one being picked.
  Clone detection is a probability for vTPMs (a clone that never contacts
  is not seen) and `TPM2_ClockSet` needs the owner authorization (M4.64).
- **The TPM's firmware.** The storage-hierarchy LAK offsets the
  attestation's `firmwareVersion` too, so the verifier learns it
  authenticated another way: the device reads
  `TPM_PT_FIRMWARE_VERSION_1/2` by `TPM2_GetCapability` inside an audit
  session, and the LAK signs the session's audit digest over q
  (`TPM2_GetSessionAuditDigest`); the verifier recomputes it. The
  attestation library holds the refused classes as data, maintained like
  dbx: an RSA EK whose modulus has the ROCA fingerprint
  (CVE-2017-15361); the models and firmware ranges of TPM-Fail
  (CVE-2019-11090, CVE-2019-16863) and of the reference code's
  CVE-2023-1017/1018; firmware TPMs of the faulTPM class for physically
  exposed devices, by the risk analysis.
- **Format**: the TPM's own structures (`TPMS_ATTEST`, `TPMT_SIGNATURE`,
  `TPM2B_PUBLIC`) in one deterministic CBOR envelope, read by one fuzzed
  reader. The envelope carries the PQ signature beside each quote (or the
  PQ key's own quote, where the TPM made it); the act carries the PQ key's
  public half (§2). On the plane the same envelope travels at every contact, the
  first included, inside the ACME order as an extension named as atomos's
  (M18.5), q bound to the order's TLS session as everywhere. A LAK
  certificate (TCG DevID §6.6; EKU 2.23.133.8.3) may be issued for relying
  parties outside atomos that speak standard `device-attest-01`; atomos's
  own verifier never relies on it.
- **Without a network** (§4, a stick) there is no TLS session: the
  challenge file is signed by an administrator with the right `rollout`
  (0096: it carries a version already signed), and q is
  SHA-256(n ‖ SHA-256(the signed challenge file) ‖ SHA-256(e)) -- the
  signature takes the place of the channel binding, said so in the manual.
  The approvals of step 4 come back on the next medium with the
  certificates; the possession signatures follow at the stick's next
  round.

### 4. Where the proof is judged

One library, `atomos-attestation`, on both sides of one boundary:

- **Two devices of a link judge each other by a link attestation, and
  WireGuard follows it on the same port** (the owner, 2026-12-23: one open
  port, no hand work, the greatest comfort, no weakness in any case;
  2026-12-24 13:37: the transport, the silence and the TLS mode below).
  Before an end holds any WireGuard entry for a peer, the two run the
  exchange of §3 directly over the underlay -- the **link attestation**
  (each run of it, the first or a renewal, an *attestation*) -- and only an
  end whose own judgement of the other has passed makes the entry, with the
  key the attestation proved and a preshared key derived from it. Neither
  end needs anything of the other beforehand but what its signed
  configuration names: the other's name and, at one of the two ends, an
  address for it (the link's endpoint, as today: a fixed address or the
  project's domain, Q-019) -- or, where neither has one, a third site
  both are linked with. The act travels in the attestation and proves
  itself against what every image carries (the project's one root, to
  which the act's signer's credential chains, the makers' EK roots, the
  image approvals, the project's Secure Boot configuration) and, where the
  project has a plane, against the register every device keeps (§6; decision
  0379 item 7). So a link comes up once both ends exist, in every case, with
  no person, no push and no act known in advance -- two sites reinstalled
  together from separate media included -- and the first attestation after
  an installation, a restart, a reinstallation or a replacement is the same
  exchange as every renewal. A site reachable only through the link is
  reached through it afterwards, by the push and the plane too.
  - **One port, two protocols, told apart by the kernel.** The link's UDP
    port (51820, `links.port`) carries WireGuard and the link attestation,
    which speaks QUIC. Every QUIC packet a link attestation sends --
    Initial, Handshake, Retry and 1-RTT -- has the fixed bit, 0x40 of its
    first byte, set (RFC 9000 §17); every WireGuard message begins with its
    type, 1 to 4, so never with that bit (the split of RFC 9443, by which
    QUIC shares a port with other protocols by its first byte). No end ever
    advertises `grease_quic_bit` (RFC 9287), which would let a peer clear
    the bit: the transport's parameters are fixed, and a test holds them. In
    the firewall's `early` chain (prerouting, priority raw), where the
    link's port is already `notrack`, rules that look only at datagrams to
    the device itself (`fib daddr type local`, so that a device behind an
    atomos router keeps its own link on the same port) do three things: a
    datagram with the fixed bit set is marked and its destination port
    rewritten to a local port of the link attestation service -- the
    **proven class**'s where its source address and port are in the set
    `steer`, else the **open class**'s; a WireGuard **initiation** (type 1)
    is dropped unless its source address and port are in the set `attested`;
    the rest goes to WireGuard untouched. `attested` holds the address and
    port of every peer whose attestation made an entry; `steer` holds a
    peer's only once that attestation's QUIC connection has closed, so no
    connection ever changes class, or listener, while it runs, and a renewal
    is started from the proven class's port exactly when the peer is in
    `steer`. Both sets are filled and emptied by requests of the link agent
    to `atomos-firewall`, the packet filter's one owner (A-9, M21.19), never
    written by the agent itself. A datagram without the fixed bit --
    WireGuard's, or a stranger's QUIC Version Negotiation that leaves it
    clear, as OpenSSL's does (first byte 0x80, measured) -- reaches
    WireGuard, which drops what is not its own silently (`wg_receive`); one
    that sets it meets the pre-filter. The two classes are two confined
    processes of the service, each with its own budgets, so a stranger's
    load on the open class, or its crash, never delays or stops a peer's
    renewal on the proven class (measured with the earlier transport: every
    renewal through while a stranger flooded the open class; to be measured
    again on this one, roadmap rows of the link's acceptance tests). Each
    class's port is held by a systemd socket unit, so a class process that
    restarts never leaves its port unbound and the kernel never answers a
    steered datagram with ICMP port-unreachable; a test stops each class
    process and sees nothing answer. In `early_output` one rule rewrites
    each class's port back as the source of its replies. The rewrite is
    stateless (nothing in connection tracking, no NAT), nft corrects the UDP
    checksum itself (`NFT_PAYLOAD_CSUM_INET`), the service's local ports are
    fixed ports below 1024 that no unprivileged process can bind and the
    build refuses for any other listener, the input chain accepts it only
    for marked packets and only for the service's cgroup (`socket
    cgroupv2`), the mark is a bit of `atomos-firewall`'s own mark map
    (beside multi-WAN's), no ICMP error ever answers the port, and a reply
    leaves from the address the datagram came to. Masquerading on an atomos
    router never keeps the link's port as a source port (its range leaves it
    out), so a forwarded flow from an inner device cannot take the router's
    own port. The rules are `atomos-firewall`'s, the packet filter's one
    owner (A-9, M21.19), written with the link's opening, in IPv4 and IPv6
    alike; Q-494's matrix gains the link attestation as a flow. No program
    of atomos reads a WireGuard datagram, and WireGuard never sees a QUIC
    packet of the link attestation (it would drop one silently:
    `wg_receive`). Because the two share the port they share every NAT
    mapping: a link attestation leaves an end behind NAT through the mapping
    WireGuard uses, and reaches an end behind NAT wherever WireGuard's
    keepalive (every 25 seconds, by both ends) holds its mapping open.
  - **The transport: QUIC from the adopted `atomos-quic`, TLS 1.3 from OpenSSL.**
    The link attestation speaks QUIC (RFC 9000, 9001, 9002): TLS 1.3 needs a
    reliable, ordered stream, the evidence is 2 to 32 KiB each way, and UDP is
    the only transport (A3, D-20261224-0100-2); QUIC is the standard that
    gives TLS 1.3 exactly that, with loss recovery, address validation and the
    amplification limit, in datagrams of at most 1,200 bytes (path MTU
    discovery off in `atomos-quic`'s configuration) and no IP fragment. The
    work is split as nginx, HAProxy 3.2, curl with ngtcp2 and msquic split
    it: **the packets are read by `atomos-quic`**, quinn-proto adopted into
    atomos's repository (D-20261224-1338; decision 0149's way: a member
    under `crates/`, held to every rule, `unsafe` forbidden as in every
    crate), sans-I/O and driven by the service's own socket loop; **the TLS
    is OpenSSL's**, through the interface OpenSSL 3.5 made for QUIC stacks
    of others (`SSL_set_quic_tls_cbs` and its siblings), reached through
    `atomos-openssl` (decision 0261); and **the layer between them is
    atomos's**: RFC 9001's packet protection -- the packet keys from
    OpenSSL's TLS 1.3 key derivation, header protection, AEAD, key update,
    the Retry integrity tag and the Initial keys -- over OpenSSL's
    primitives, in `atomos-cryptography`, which every QUIC stack on OpenSSL
    writes for itself and which negotiates nothing (a departure from "never
    home-made" that the owner granted, D-20261224-1337; held to RFC 9001
    Appendix A's vectors whole and differentially to OpenSSL's own QUIC). No
    type of OpenSSL's leaves `atomos-cryptography` (decisions 0074, 0261).
    OpenSSL's built-in QUIC server is not used: no production deployment was
    found, httpd calls its integration experimental, curl removed OpenSSL's
    QUIC client in 8.19.0, and it had 16 advisories in 2026, three Moderate,
    one a double free on a first Initial (contactproof §2, §3).
  - **Silent to everyone without the project's contact key.** The link
    attestation speaks a QUIC version of the project's own: from the contact
    key (§1) HKDF in OpenSSL derives a 32-bit version number outside every
    pattern RFC 9000 §15 and the registry reserve, that version's Initial salt
    (20 bytes) and its Retry integrity key and nonce -- used exactly as RFC
    9001 §5.2 and §5.8 use version 1's public ones, with version 1's labels and
    AES-128-GCM, by the mechanism RFC 9369 uses to give a version its own salt
    -- and the TLS external PSK (below). Before `atomos-quic` sees a datagram the
    kernel steered to it, the service, in this order:
    0. hands a datagram whose destination connection ID names a live
       connection of this process -- in either role, the answering end's or
       the starter's (whose peer's packets carry the starter's own ID and are
       protected under keys from the starter's first destination ID or the
       Retry's) -- to that connection, whose packet protection decides;
    1. drops a long header whose version is not one of the project's, and
       sends no Version Negotiation (RFC 9000 §5.2.2 says SHOULD; this is the
       reason not to);
    2. drops an Initial of no live connection unless its payload opens: the
       Initial secret from the project's salt and the datagram's destination
       ID (HKDF-Extract, an HMAC keyed by the secret salt), header protection
       removed, the AEAD opened -- one HKDF, one AES block and one
       AES-128-GCM open, all OpenSSL's; a failed open gets no answer;
    3. answers a keyed Initial without a valid Retry token with a Retry and
       nothing else: stateless, 99 bytes against at least 1,200 received,
       no handshake work, always on; the token binds the client's address and
       lives a few seconds;
    4. drops every other long header of no live connection -- Handshake,
       0-RTT, a Retry no starter of this process awaits -- always;
    5. drops a short header of no live connection, always: the service's
       connection-ID check refuses every ID `atomos-quic` asks about, so no
       stateless reset is ever sent (RFC 9000 §10.3: MAY), and a peer that
       lost its state waits out the idle timeout of a renewal's short
       connection;
    6. holds the per-source and overall budgets; the source address is the
       socket's own, so nothing waits for OpenSSL 4.0's `SSL_get_peer_addr`.

    Only then does `atomos-quic` parse the packet, and only after that does
    OpenSSL see the ClientHello, whose PSK binder is the standard's own second
    keyed check. **What remains visible:** an Internet scanner, any probe, gets
    nothing -- no reply to junk, to QUIC version 1 or 2, to any version, to a
    forged Initial or to a short header, and no ICMP: the same as WireGuard on
    that port today. An observer on the path who copies a live connection's
    ID reaches that connection's packet protection, which drops the forgery.
    Someone who once captured a genuine Initial on the path
    gets, for its replay from any address, at most one Retry smaller than the
    datagram, and no further step: the next Initial must carry the token inside
    a packet built under the contact key. A passive observer on the path sees
    that WireGuard runs there (as with every WireGuard) and datagrams shaped
    like QUIC long headers with an unregistered version, which it cannot open;
    one project's sites share that version, so an observer of several can link
    them -- said. A copy of an image file learns nothing more than a stranger.
    **What is atomos's own, said plainly:** a secret Initial salt as an
    authentication gate runs nowhere else; the idea is WireGuard's mac1, the
    building blocks QUIC's and OpenSSL's. That the gate authenticates rests on
    HKDF-Extract being a pseudo-random function keyed by the salt and on
    AES-GCM's tag under the derived key, which RFC 9001 never meant Initial
    protection for; so it has a formal model of its own (below).
  - **TLS by the contact key, with a fresh hybrid exchange and no
    certificate.** TLS 1.3 runs in its external-PSK mode: the PSK is HKDF(the
    contact key, "atomos link tls psk"), bound to SHA-384, its identity a
    fixed label; the mode is `psk_dhe_ke` alone (`psk_ke` refused: RFC 9257
    §6, and BSI TR-02102-2 recommends only PSK modes with ephemeral keys); the
    group SecP384r1MLKEM1024 alone and the suite TLS_AES_256_GCM_SHA384 alone;
    no early data and no resumption tickets -- every attestation and every
    renewal is a fresh `psk_dhe_ke` handshake; no certificate, so no signature
    (RFC 8446 §2.2, §4.2.9). Group and suite form the **link profile**, a
    second named profile of `atomos-cryptography`'s policy beside
    `tls::GROUPS`, for this link between two atomos devices alone: BSI
    recommends the P-384 hybrid with ML-KEM-1024, CNSA 2.0 requires ML-KEM-1024
    and AES-256, P-384 is the one classical curve atomos chooses, and no
    foreign peer is served by it (a departure from CONTRIBUTING §4's one list
    that the owner granted, D-20261224-1337; decision 0066 named such a server
    "a decision of its own"). RFC 9257 says a PSK shared by more than two
    parties authenticates only membership, and that any member can then
    impersonate any other (§4.1, §8); both are true here, and neither carries
    identity, which is not the TLS layer's job here: the remedy RFC 9257 §6
    names -- identifiers exchanged over the connection after the handshake --
    is the exporter-bound evidence each end judges. A signature in TLS would
    authenticate nothing (no end would verify it); the mode removes it, its
    exception and its 12 kB.
  - **The evidence on one stream, bound by the exporter.** After the
    handshake one bidirectional QUIC stream carries, in this order: the
    starter's evidence (§3: the act, activation at a first proof, the quotes
    and their PQ signatures, the log digest first); the answering end's
    evidence and its confirmation tag; the starter's confirmation tag; the
    answering end's entry, then an acknowledgement on which the starter makes
    its own; then, after both proofs, the register's fields as §6 names them
    and the introductions (below: an end's request for the peers it has no
    address for, and the third site's answer). Three
    exporters of the TLS session (RFC 8446 §7.5), each by its own label:
    `EXPORTER-atomos-link-evidence` for q, `EXPORTER-atomos-link-psk` for the
    preshared key, `EXPORTER-atomos-link-confirm` for the confirmation. Each
    end's q = SHA-256(n ‖ the evidence exporter ‖ SHA-256(e)), n the judging
    end's fresh nonce, e what that end hands over -- its WireGuard public key,
    which the device signer reads from the kernel itself; the service hands
    the signer the exporter as it would a transcript, the same trust as
    before. The starter proves first, then the answer: the answering end --
    the one strangers reach -- shows nothing of itself, and its TPM does
    nothing, before the starter's act and quote verify in software (the order
    of Krawczyk's SIGMA-R). The starter's evidence is protected against
    passive observers by the session and shown to whoever holds the contact
    key and sits in the middle (below). **The starter accepts the answer only
    if its evidence names the peer it meant to reach** -- the configured name,
    or the act it was introduced with -- so a keyholder cannot reroute a
    starter to another device of the project (RFC 9257 §4.1); and an end
    refuses evidence of its own identity (the selfie of a PSK group). The
    envelope is read by `atomos-attestation`'s one fuzzed reader, behind the
    stream's bounds (at most 32 KiB an attestation each way); the event log
    travels digest first, as measured (1,596 bytes of the test laptop's 38,963,
    1,035 compressed); a renewal whose quote shows the same PCR values as the
    last carries no log; a renewal carries the act by its hash and no
    activation, its evidence within 8 KiB each way -- of it 4,627 bytes the
    PQ signature (§1).
  - **The judgement** (the earlier transport's rules, kept; contactproof
    §1: "every rule of draft 0291 §4 that contactway kept"). The answering end's software work
    after the Retry is bounded per source address, which the Retry token
    proved, and overall (a few milliseconds an act; the per-address bound
    sized for an office of hundreds behind one NAT); its TPM does nothing
    before the starter's act and quote verify in software, and then within a
    token bucket per proven identity and one overall. Each end judges the
    other as a verifier does: the act (signature, right, scope, revocation,
    supersession, §6), activation, the quote and its PQ signature, PCR 2, 4
    and 7 replayed from the digests -- PCR 7 judged **by rule**: Secure Boot
    on, the project's PK and KEK, the boot loader verified by an authority in
    the project's db, a dbx not older than the floor the image names (the
    oldest the project still accepts, raised only once the wave that brought
    a dbx update has finished, so linked sites in different waves never
    refuse each other; an unknown dbx is taken and reported, since only the
    project's own KEK can write one while Secure Boot is on); PCR 4 ending in
    the project's boot loader and the UKI its image approval names, with no
    other boot application before them than the project's loader itself (a
    retried attempt) -- one run from a firmware menu costs a reboot, reported
    -- PCR 11 and 12 those of an image approval the identity approval key
    signed, the version not below the minimum this end's image carries nor
    below the version this peer last proved **marked good** (0094's record,
    shown by the LAK's `TPM2_NV_Certify` of it in the attestation, never the
    highest it merely ran, so a rollback to the A/B slot's other version
    stays linked; a new act an administrator signed for a reinstallation sets
    it anew). An end below either -- an old stick, a dbx update not yet taken
    -- gets an entry for the push service alone, so its update arrives through
    the link. No usage key signs, so no boot approval and no certificate is
    needed. A refusal tells an end whose act verified the reason's class
    ("name held: carry the old TPM's revocation", "below the minimum",
    "revoked", "not a configured peer") and a stranger only "refused"; the
    full reason is in the refusing end's log and reported.
  - **Then WireGuard, post-quantum from its first packet.** An end makes
    the peer's entry only once its own judgement has passed: the
    WireGuard key the attestation proved, the preshared key both ends
    derive as HKDF(the exporter `EXPORTER-atomos-link-psk`, the
    static-static X25519 of the two ends' WireGuard keys) -- computed by
    the link agent, which holds the WireGuard key for the kernel, never by
    the service that parses the network's datagrams -- and confirm before
    either makes its entry: each end sends a tag
    HKDF(`EXPORTER-atomos-link-confirm`, the same static-static; "atomos
    link confirm" and its role), a key confirmation (NIST SP 800-56A rev. 3
    §5.9), and makes the entry only once the other's tag verified, so an
    end that does not hold its WireGuard private key fails here; the key is
    post-quantum from WireGuard's first packet, the exporter resting on the
    hybrid secret (0066 R-50's purpose, M4.22's for links between atomos
    devices), AllowedIPs the networks the configuration names for that peer
    (its check refuses networks that cover another peer's tunnel address),
    the configured endpoint or the address and port the attestation itself
    used -- never one WireGuard learned -- and the keepalive. The answering
    end proves the source, then makes its entry, before its last message
    leaves; the starting end on that message's arrival; so the first
    handshake finds the preshared key and the admitted address at both.
    Nothing of a peer exists before its proof, so nothing needs a
    quarantine.
  - **Keys made at every start.** The link agent makes a new WireGuard key
    whenever it starts -- at every boot and every restart of the service
    -- and keeps it in its own memory and the kernel's alone: never on a
    disk, in a vault, in the act or on a medium. Peers learn it from the
    attestation, bound to the TPM by the quote. Nothing about a link
    survives a restart but the register's record (§6) and the address and
    port each peer last used, so the first attestation after a start is
    like every other.
  - **Who starts.** The end that has an address for the other starts the
    attestations, the first and every renewal; where both have one, the
    build, which sees every link of the project, names the end with fewer
    links (a tie: the lower name), so a hub answers and batches. An end
    without one reaches a peer behind NAT at the address and port it last
    used -- which the shared port keeps reachable -- only to come back from
    its own restart or from trouble, never to renew: a site that only
    answers comes back from its own restart by itself, without waiting for
    its peers. Attestations that cross are settled before either makes an
    entry: an end whose own attestation to the same peer is running and
    whose name sorts lower refuses the other's ("crossed"), the other
    yields, and so both ends always hold the preshared key of one
    attestation.
  - **Renewal every two minutes, as WireGuard's own rekey** (its
    `REKEY_AFTER_TIME`): a new attestation, and both ends set the new
    preshared key and the attestation's address on the live entry, so the
    running session goes on undisturbed and WireGuard's next handshake --
    within two minutes, its own rekey -- uses the new key (measured: no
    packet lost at 20 a second across three renewals; under 5 % loss each
    way and 200 ms round trips every renewal came through and the pings
    lost no more than the network's own loss) (the earlier transport's
    figures; the link's acceptance tests measure them again on QUIC). An
    entry is **replaced** (the old removed, the new added, in one netlink
    message, which ends every session of the old one and WireGuard's
    replay stamp) only when the peer has a new WireGuard key or after
    trouble -- never at a routine renewal, since a replacement drops the
    packets of a busy link beyond WireGuard's queue of 128 per peer
    (`MAX_STAGED_PACKETS`) for the round trip the new handshake takes.
    Between peers whose LAKs are recorded the renewal skips activation,
    and an end puts its quotes of ten seconds -- the attestations it
    answers and those it starts -- under one quote over a hash tree of
    their q values, with one PQ signature over that quote (§3; on swtpm
    46-58 ms a quote for 1, 10 or 50 peers), so a hub's TPM spends at most
    one quote every ten seconds whatever the number of its peers, and
    each end's TPM one at a time (the device signer serializes them);
    after a hub's start its spokes wait a random part of ten seconds
    before they attest to it. A reinstalled hub's new LAK needs one
    activation per peer (0.3 to 1 s each on a real TPM), so a hub with a
    thousand spokes is back with all of them within five to fifteen
    minutes, said: with one register (§6) there is no verifier's record
    statement beside the logged admission that could spare the peers their
    activation. A first attestation -- the TLS handshake (the ClientHello
    of 1,904 bytes in two Initials of 1,200, the Retry, the ServerHello of
    1,761 bytes), the act with the PQ key's 2,592 bytes, the log digest
    first, activation, and each end's quote with its PQ signature of 4,627
    bytes -- is about 25 to 30 kB both ways together; a renewal -- a fresh
    handshake, the act by its hash, no log, no activation, each end's quote
    and PQ signature, the evidence within 8 KiB each way, a test of the
    brief -- about 15 to 20 kB; so a link spends about 11 to 14 MB a day on
    renewals and 0.4 MB on keepalives -- estimated from the sizes above,
    measured by the link's acceptance tests, and said for metered uplinks.
    Nothing in the link attestation needs the date: a site whose time
    servers are reached only through the link comes up on the clock it
    kept (the RTC, never earlier than the image's own build time).
  - **Trouble.** Each end hears its peer's keepalive at least every 25
    seconds. When it hears nothing for three of them, when no handshake
    follows a new or replaced entry within fifteen seconds (three of
    WireGuard's `REKEY_TIMEOUT`, so a lost initiation it retries itself
    is no trouble), or when WireGuard's own rekey has not come for two
    minutes and fifteen seconds, it reports and starts an attestation
    that replaces the entry, resolving the peer's name again -- and, for a
    peer reached through an introduction, asking the third site afresh; an
    attestation that fails is retried after 2, 4, 8 ... seconds, up to one
    minute (a keyed Initial a minute costs nothing), reported once per
    change. Only when attestations with the same peer succeed and
    WireGuard fails after each of three in a row -- what WireGuard's replay
    timestamp, set ahead by a copied key, looks like (A4), or a filter that
    passes the attestation and blocks WireGuard -- does an end make a new
    WireGuard key; both ends count, whichever started the attestations, so
    the end whose key was copied makes a new one too; at most once a day
    on each peer's account, reported with that peer's name; a new key
    costs each of its links one attestation. WireGuard gives no event for
    a handshake or silence (no netlink notification in 6.12 nor in
    mainline), so the agent reads the counters on its own timer, and
    compares WireGuard's wall-clock handshake stamp only with its own
    earlier value; every timer counts `CLOCK_BOOTTIME`, unmoved by a clock
    step and counting through sleep.
  - **Narrowing and removal.** Where a renewal is due and has not come
    within thirty seconds, an end that can reach the peer starts the
    attestation itself; an entry that no attestation renewed within a
    further thirty seconds is **narrowed** to the push service and SSH --
    each of which authenticates on its own, by the device's certificate --
    and reported, so that an end whose TPM, signer or link attestation
    service failed stays reachable for the administrator who repairs it,
    and a copier's session reaches nothing that the copy alone opens; it
    is removed after a day, or at once on a refusal, and the peer comes
    back by its own attestation. A revoke that arrives -- on the
    register's stream, in an attestation, from any party that has proven
    itself (§6) -- removes the revoked peer's entry at once (measured:
    within a second of the act's arrival) and refuses its attestations. A
    restart of the link agent (its update) makes a new key and costs each
    link one attestation, about a second.
  - **Revocation.** A device's revocation holds for all of atomos (A1,
    D-20261224-0115). How it is kept and asked is §6's: decision 0379's
    admission register (D-20261225-1325, the coordinator's ruling on the
    study revocationway, made under the owner's D-20261224-0123). What §4
    fixes is the place: the register's newest certified checkpoint and the
    logged entries the other end lacks travel on the attestation's stream
    both ways, only after both proofs passed; a revoke that arrives
    removes the revoked peer's entry at once and refuses its attestations,
    and a lock filters it to the certificate authority's address (0379
    item 9); the contact key's re-key (below) rides the same place. The
    accumulated sets, the plane's daily list and its seven-day bound of the
    earlier text are gone: staleness is the register's, reported and never
    enforced (0379 items 7 and 8). What no design can do, said with its
    reason: an end that is the only path between a site and everything
    else decides everything that site receives, so a revocation of that
    end reaches the site only by another path (a second link, the plane
    reached another way, a person); the site reports the staleness all the
    while.
  - **Both ends behind NAT.** A link needs one end that the other can
    reach, or a third site of the project that both reach -- the plane's
    host, which every project with a site link has (Q-511, Q-621), or any
    other site linked with both. Each end names on the stream, after both
    proofs, the peers it has no address for; the third site answers with
    the address and port it saw for the other -- only for a link the
    configuration holds -- and starts an attestation to the other at once
    with the same news; both then attest to each other from the one port,
    which opens every NAT whose mapping does not depend on the destination
    (RFC 4787 REQ-1 and REQ-8, the hole punching of RFC 8445; measured: two
    sites behind two NATs that drop every unsolicited datagram, linked
    directly about three seconds after they started (1.8 s in two earlier
    runs); the introduction travels only on the stream, after both
    proofs). Where both have IPv6 they use it, punching the same way
    through the routers' stateful filters. An introduced end whose
    attestations to the other's last address fail asks the third site
    afresh. Behind a NAT that maps per destination, the two ends' WireGuard
    runs inside the third site's tunnels -- an entry each with the third
    site's tunnel address as its endpoint, which the third site forwards --
    so the third site carries only ciphertext of theirs, as a relay does
    (Tailscale's DERP is the same shape); that path is designed, not yet
    measured. Where neither end is reachable and no third site exists, no
    packet of either can reach the other -- neither NAT forwards an
    unsolicited datagram, and neither end can learn the other's mapping
    (RFC 4787 §4, RFC 8445 §2) -- so no design links them; the
    configuration's check refuses such a link at the build and names the
    cause, and the end reports at run time a configured reachable end it
    cannot reach.
  - **Roaming devices.** An atomos laptop's access to its site is the same
    link attestation with the site's router as the end that answers (its
    access peers, `networks[].wireguard.peers`, lose their build-made keys
    as §8 says, and gain this). An end that moves (a new network, a new
    address) starts an attestation at once on the kernel's address event.
    A network that blocks UDP towards the site's port passes neither
    WireGuard nor the link attestation; a link over TCP would need a
    protocol A-4 does not allow, so that case is reported, not served: the
    owner, A3 (D-20261224-0100-2).
  - **A router pair** (Q-378) is two link ends under one name pair: each
    member proves itself with its own TPM and key, the peer holds a
    proven entry for each, and AllowedIPs follow the master -- the
    standby's entry holds none until its attestation after a failover,
    which carries the pair's VRRP state signed by the member, moves them
    (the newer claim wins; one attestation, a few seconds with a real
    TPM); Q-378's one key shared by both members goes, since no key leaves
    a device.
  - **Where an update changes the link attestation.** Updates go in waves
    (Q-385), so linked ends run different versions for a while, and a site
    behind a link receives its update through that link. The link
    attestation therefore carries named fields in one deterministic CBOR
    map, never a format number (D-20261223-0809), the QUIC version is the
    project's keyed one and the TLS profile is fixed, so a change to the
    version's derivation or to the profile raises the minimum at once (the
    version itself changes at every re-key of the contact key, by design,
    through the transition), and a version changes it only so that every
    version at or above the minimum the newest image carries still
    completes an attestation with it: a new field is ignored by an end that
    does not know it, and a field goes only once no version at or above
    that minimum needs it. CI holds it: every build runs the link
    attestation against each release at or above the minimum (a hard
    check). Where an older end's version is below the minimum the newer
    end's image carries, the newer end makes its entry with AllowedIPs and
    firewall reach limited to the older end's push service (decision
    0098), both ways, so that the version that admits both arrives through
    the link; that limited attestation is a frozen subset no version
    changes. A security fix that must change the link attestation raises
    the minimum at once; otherwise the minimum rises only with the last
    wave.
  - **What a peer judges an act by.** A peer accepts an act whose
    signer's credential chains to the project's one root, valid and not
    revoked, with the right `enrol` (D-20261230-0023) -- and, where the
    project has a plane, an act the register has logged (0379 items 4, 6
    and 7); there is no record statement and no
    record key beside the register (one register, D-20261224-0115; 0379
    item 1). So a technician's removal never cuts the links of devices
    whose admission the register logged while the grant held, and the
    count of an entry is the register's writer's to hold when it logs an
    act (0379 item 4).
  - **The contact key changes without hand work.** An administrator's
    re-key act makes a new one in the project's vault; it is carried in
    pushes and as a field of the attested stream between linked peers,
    after both proofs; both keys -- each with its own version number, the
    one that the keyed version derives -- are valid through a transition,
    and an end answers either; a device that missed the whole transition is
    reached by a push or a medium, as a device that missed a version is.
    This is key rollover, not compatibility (0082). The re-key is due when
    a device holding the key is lost, stolen or revoked, and on the
    cryptography standard's schedule.
  - **What a holder of the contact key gains, said exactly.** Every device
    of the project, an administrator, a thief of a running device and a
    compromised link attestation service hold it. It gives **no
    identity**: identity is the TPM's quote and the act, bound to this
    session's exporter. It does give: the reading of every Initial of the
    project (ClientHellos: nothing secret; `psk_dhe_ke` keeps the session
    keys from it); the reach of `atomos-quic`'s and OpenSSL's code before a
    proof, so the class of pre-handshake defects (CVE-2026-31812 was a
    panic on bad transport parameters); one hybrid key agreement per
    handshake within the budgets; a place in the middle at the TLS layer,
    where the exporter binding and the preshared key's static-static term
    stop a relay, but where the starter's evidence -- identity, firmware,
    state -- is shown to it; and the end of silence towards it until the
    next re-key.
  - **A copied WireGuard key, said exactly.** The key lives in memory
    because the kernel needs it for every handshake and no PC TPM can hold
    it (the PC Client TPM profile 1.07, Table 4: P-256 and P-384, no
    Curve25519). Only root, or the link agent itself, can copy it -- from
    memory, a core dump, a hibernation image or by DMA, which the image's
    own rules close (no core dumps of the agent, encrypted swap, the
    IOMMU on); a copy is the same whatever the route. While the copier
    holds root, the device is the copier's -- the TPM signs for whoever
    runs it -- and only revocation answers that. After root is lost:
    from any address and port that no attestation proved, the copy reaches
    nothing -- the kernel drops its initiations before WireGuard
    (measured: 199 of 199 forged initiations dropped, the peer's endpoint
    unmoved, every packet delivered). From an address and port an
    attestation did prove -- the device's own, by forging the source, or
    another proven peer's, which takes a second device of the project,
    since the kernel cannot tell from an initiation whose key it carries
    (Noise IK encrypts the initiator's static key) -- the key alone can
    stamp the peer with a future time so that the device's own initiations
    read as replays; both ends see good attestations each followed by no
    handshake, and after three the end whose key was copied makes a new
    one, after which the copy names no entry anywhere (measured with the
    end that does not start the renewals copied). With the preshared key
    copied too and the device's network under the copier's control (it
    must also receive the replies), a session as the device until the next
    renewal changes the preshared key, plus the life of a session made
    just before it -- WireGuard ends every session at 180 seconds
    (`REJECT_AFTER_TIME`) -- so at most five minutes (the owner, A4,
    D-20261224-0107: kept as it is, nothing bent to shorten it), and when
    the device's attestations are blocked too, the entry is narrowed to
    services that authenticate on their own a minute after the missed
    renewal. A shorter bound would replace the entry at every renewal and
    drop a busy link's packets every two minutes; the comfort was chosen,
    said. After a restart, or once the device is gone, nothing beyond the
    narrowed entry, removed after a day: the key was never stored. That
    nothing at all is left is impossible: the kernel must hold the key to
    do WireGuard, and whoever holds root reads the kernel.
  - **What reads a stranger's bytes, bounded.** Without the contact key, only
    the pre-filter's fixed fields, header protection and one AEAD open (a
    project Initial's, or a live connection's for a copied connection ID); with
    it, `atomos-quic` (Rust) and OpenSSL's ClientHello parser (the one every atomos
    TLS server exposes); after the handshake, `atomos-attestation`'s envelope
    reader. Each has fuzz targets of its own: the pre-filter, the provider's
    open, the transport parameters (the QUIC provider's block), and the
    evidence envelope. The service is confined, holds no key but the contact
    key's derivations and the ephemeral ones of a handshake in progress, and
    calls the device signer for the quote, the PQ signature and the
    activation, and the link agent for the static-static X25519 only. A TPM
    that was cleared (a firmware menu, an fTPM reset after a board swap)
    proves nothing; the signer says so at its start, locally and on the
    console: reinstall.
  - **What is proven before it ships.** Three formal models, in the
    repository and run by the CI: the composition, with an abstract TLS 1.3 in
    `psk_dhe_ke` whose PSK the attacker is given, two TPMs, the act and
    activation, quotes over the evidence exporter, the order, the preshared key
    and its confirmation, a relaying and a rerouting attacker, a compromised
    service as a quote oracle and a copied WireGuard key -- that identity,
    agreement on the preshared key and its secrecy hold without the contact
    key; the keyed Initial -- that without the key no datagram the service
    accepts can be made, and a replay gains one Retry; and the dual signature
    -- that an identity forged needs both the TPM's key and the PQ key, and
    that a replaced PQ key is accepted only through its chain from the act's. The
    network's cases run in the test world (both ends behind NAT, the hub
    restarted through the NAT's mapping, both ends reinstalled together, a
    flood of junk and of completed handshakes, 5 % loss, a rerouted
    attestation refused), with every silence and replay breaker of the
    pre-filter. An outside review of the composition before 1.0 is the
    owner's to commission.
- **`atomos publish`**, the administrator's command line, judges it at
  every push, before a byte of a version: image projects and single
  machines (Q-471), over SSH since D-20261230-0028, q bound there to the
  host key it demanded (§3). It reads the register before every push (0379
  item 15) and judges the act against it -- the act's logged entry, never
  the YAML (Q-450, Q-486) -- with the EK, the SRK, the LAK, the usage keys
  and the kept host key the proof showed, and keeps the
  TPM's last counts as an observation beside it. The register's entry is
  what revocation names and what supersession compares; it is not a
  directory and decides nothing a device needs to boot.
- **The plane's CA** judges it at every renewal and on the enrolment
  network (Q-485, M18.7, M18.9, M18.10, M18.36).
- **A stick** carries the same exchange where no network reaches: the CLI
  writes the signed challenges for the class's recorded devices onto the
  medium; the installed system's running phase -- not Setup, which may use
  no usage key -- answers them through the device signer when the medium
  is inserted; the certificates follow on the next medium.
- **802.1X inside a site** (the owner asked whether it could serve): it
  admits a device at a switch's port or a site's Wi-Fi, at layer 2,
  before the device has an address (IEEE 802.1X-2020; RFC 3748 §1.3); its
  frames never cross a bridge, so it cannot join two sites over the
  internet, where the analogue would be IKEv2 with EAP (RFC 7296 §2.16),
  which atomos does not use (A-4: a VPN is WireGuard). Inside a site it
  serves, from the same identity: the device's LDevID, a usage key of §1
  certified by the plane's CA from a proof (§5), is its EAP-TLS
  credential (47-dot1x), and a device that has none yet -- the first
  start, a lapsed boot approval -- proves itself on the enrolment
  network (M18.36), never by MAB. Every project with a network to guard
  has a plane and so the CA (Q-511, Q-621). One identity, two uses: the
  TPM with its act roots both the port's admission and the site link's.

### 5. What is derived from a proof

| Credential | Issuer | When | Where it goes |
| --- | --- | --- | --- |
| an issuing CA's intermediate (04-caroot), a machine's own included (M4.207) | the offline root, in its ceremony | for an issuing key proven as a usage key | with the push |
| SSH host certificate for the kept SSH host key the proof bound (§1) | the project's SSH host authority (0268), opened where an owner's key opens the vault | at every push it is due (0268: 365 days, renewed in the last 60); a stolen device is answered by its revoke, applied at once wherever it arrives (§6), not by a shorter validity | with the push, per device, never in a class's shared image |
| the push's authentication of the machine | none beyond the proof: the command line holds its session to the identity it just proved (on SSH since D-20261230-0028, q bound to the host key it demanded, §3) | every push | -- |
| LAK certificate (TCG DevID §6.6), for relying parties outside atomos | the plane's issuing CA (Q-485, M18.7) | at a proof, where the project names such a party; atomos never relies on it | over ACME |
| LDevID (X.509) for 802.1X, Wi-Fi and the plane | the plane's issuing CA | at every renewal, by the one envelope (§3) | over ACME |
| WireGuard peers | each end: an entry made only after the other's proof in a link attestation on the link's one port, with the preshared key derived from the attestation's exporter and the static-static X25519 of the two WireGuard keys, confirmed by both (§4) | at every start and every two minutes, and again on trouble | on the link's port, before any entry exists |
| a service certificate for a service with many TLS handshakes (RADIUS/TLS, an HTTPS service) | the plane's issuing CA | for a service key of a proven device, never the identity key: a TLS server signs before it judges the client (§3) | over ACME |

A machine's own lower-layer services (NTS, DNS over TLS) take their server
certificates from that machine's own issuing intermediate, whose key is
born in its TPM and which the offline root certifies against its proof with
the push (this table's first row; M4.207), never from the plane's issuing
CA, since the lower layer never depends on the upper (Q-623; the
coordinator, 2026-12-28 02:14).

Image projects have no plane and so no plane's issuing CA (Q-511, Q-621);
their devices hold SSH host certificates and their proof, and a machine's
own intermediate where its lower-layer services need one (above), and
nothing in them needs more.

**No machine has a start PIN** (the owner, 2026-12-30 00:09,
D-20261230-0009, which replaces A2, D-20261224-0100, and every way a PIN
was switched on): a machine's start never asks for one, and no setting
turns one on. So the device signer answers proofs from the start, a site
link comes up after a power cut by itself, and nothing waits for a person
at the machine; a person's data stays closed without that person's sign-in
(D-20261230-0009). The WireGuard key needs no vault (§1); the contact key
is the vault's, so where the vault does not open the link stays off, as
Q-499 says of WireGuard. What a stolen device can do
until its revoke reaches its peers is said in §7 and in the threat model.

### 6. Revocation and supersession

A device's acts -- its admission (§2), supersession, lock, unlock, revoke,
lift and wipe -- are acts of the admission register of
[decision 0379](0379-one-admission-register-of-signed-acts-certified-by-the-majority.md),
which this record builds on and does not restate: each counts only once the
register has logged it with the majority of the sites -- in a project
without a plane, once the command line has written it into the project
store (0379 item 15) -- none travels in images or pushes, and none is
applied before it is logged (0379 items 4 and 7). The register's certified
checkpoint and its logged entries are what a link attestation carries after
both proofs (§4), in place of the accumulated revocation sets, the plane's
daily list and its seven-day report of the earlier text; staleness is
reported, never enforced (0379 item 8). One exception came after: **a lock
acts at once wherever it arrives**, even where most sites cannot be reached,
and the revoke of one device's key is a lock; it is entered in the register
later and shown as not yet entered until then, while a wipe and every
lifting of a lock still wait for the majority (the owner, 2026-12-30 00:15,
D-20261230-0015-4, and the coordinator's reading of it, D-20261230-0015-8;
written into 0379 by the coldstart briefs, not by this record).

- **Revoke**: `atomos device revoke <machine>` is a register act signed by
  an administrator with `full` on their own computer, by that one
  administrator's permission alone (the owner, 2026-12-27 19:12,
  D-20261227-1912: no act of atomos needs a second administrator's
  approval; 0379 item 3 names four eyes for an infrastructure machine's
  revoke and for every lift until 00-onepermrecord amends it); it names the
  machine and the EK and keys its record holds. A revoked EK stays revoked
  whatever acts follow -- an `enrol` signature, harvested or genuine,
  never brings it back; only a logged **lift** signed under `full`, by one
  administrator as the revoke is (D-20261227-1912), naming the EK and the
  revoke it ends, does; and a lift restores no credential bound before the
  revoke: the device proves itself afresh, and what it holds is derived
  again from that proof (§5). A held name is freed only by a logged
  revoke. For a replaced device the old TPM's revoke is logged first;
  Setup's bundle carries the register's newest certified checkpoint (0379
  item 16), and the new device hands the logged revoke over after both
  proofs, so that its peers free the name by themselves.
- **Supersession is never implicit, and never ordered by a clock that
  can be set.**
  - An act for a name its record holds **with the same EK** is a
    reinstallation. Under the same SRK it supersedes the record when its
    Setup quote's TPM clock is later than the recorded act's, and an older
    one is refused (orderly shutdowns save the clock; a reinstallation
    comes long after an NV save). Under another SRK -- the TPM's owner seed
    was changed by a clear, which also resets its clock (measured on
    swtpm) -- every earlier LAK can no longer load, so no earlier act can be
    proven again, and the act under the new SRK supersedes.
  - An act for a name recorded **with another EK** is refused, named
    ("name held by another device"), until a logged revoke, signed on an
    administrator's own computer, frees the name -- the replaced mainboard,
    a class name's collision. A signature harvested in Setup therefore
    cannot take a device's name.
  - A class's names carry 32 bits of SHA-256 of the EK's public area
    (Q-273 as amended by the coordinator for the owner, 2026-12-22): a
    name is the TPM's, kept across reinstallations, new with a new
    mainboard. A collision is refused, never resolved by supersession --
    at a thousand devices about one in eight thousand, at ten thousand
    about one in eighty; the colliding device is named by its EK's next
    32 bits, which the act records.
  - **One EK, one record**: a newer act of a TPM (a later Setup clock)
    supersedes every earlier record of that EK, whatever its name, so that
    a device reinstalled under a new name cannot prove its old admission
    under the old one; a revocation names the TPM, and with it its one
    current name.
  - **A name before its first record**: a class's name is its EK's, so no
    other TPM can claim it. A single machine's configured name can be
    claimed first by another TPM only with an `enrol` signature harvested
    for that name; two first records for one name -- also two concurrent
    exchanges, judged again when the record is written -- quarantine both,
    and an administrator is told. Quarantine ends by the same acts as
    everything else, never by a person comparing values: a logged revoke
    of the TPM that is not the device, and, where the genuine one was caught
    up in it, a new act at its Setup. The residual is said: until the
    genuine machine's first contact, such a claimant holds the name.
  - Class names are taken from SHA-256 of the project's name (its UTF-8
    bytes, length-prefixed) and the EK's public area, so that one TPM is
    not linked across projects; an EK admitted unverified under Q-484's
    acknowledgement takes its name in a namespace of its own with 64 bits
    (`<class>-u<16 hex>`), since a software TPM can grind its EK to any
    32 bits and would take a verified device's name in a shared one.
- **A leaver**: acts the register logged while they held the right stay
  valid; a technician's acts count under the grant logged for them, up to
  its count, whenever they are first logged before its expiry; an act a
  removed key signed that the register did not log before the removal is
  refused at its first contact and named, and the device is admitted
  again by Setup. A removed signer's branch stays in the keys' policies
  until the next re-key (§1), which the removal starts. `atomos
  device revoke --admitted-by <administrator>` revokes every device one
  person admitted, where that is wanted.

### 7. The cases

| Case | What happens |
| --- | --- |
| A new device | Setup: Secure Boot under the project's keys, the SRK persisted, the keys made (D-20261227-1526-11) -- the usage keys and the kept SSH host key, sealed, which Setup hands back -- and the act; first push or renewal: the proof, the certificates |
| A class of a thousand from one image | a thousand acts, one per installation, each by a person with the right (a technician's list entry: `enrol` for the class, its count a thousand); each device its own EK, LAK, keys, PCR 7 approval and certificates; nothing per device in the image |
| A reinstallation | Setup again: a new act and LAK supersede the old ones by the TPM's clock; same EK, same SRK |
| A replaced mainboard (a new TPM) | a new device: the old TPM's revoke logged from an administrator's computer, then a new act for the name; its data opens by the recovery key (M18.28) |
| Lost or stolen | revoked: a revoke acts as a lock, at once wherever it arrives, and is logged after (§6); with no start PIN (D-20261230-0009) the device proves itself until the revoke reaches its peers, and a person's data on it stays closed without that person's sign-in |
| An administrator leaves | §6 |
| A site link | both ends installed, each from its own medium: the end with an address for the other starts a link attestation on the link's one port, both prove themselves to each other by the exchange of §3, and each makes the other's WireGuard entry with the preshared key the attestation derived -- no person, no push, nothing known beforehand but the configuration's name and address (where the project has a plane, the act counts once logged, §6); renewed every two minutes; a restarted, reinstalled or replaced end comes back by the same attestation (a replaced one once the old TPM's revoke is logged, which it hands over); a site behind the link is reached through it afterwards. Both ends behind NAT: introduced by a third site of the project both reach, then linked directly (behind per-destination NATs, through it); neither reachable and no third site: refused at the build (§4) |
| A relayed quote | another TPM: activation fails; a relay to the genuine device: the channel term in q differs (the exporter; on SSH the host key, §3) |
| An atomos guest | §2: identity derived from its node's proof, admission by the signed configuration; certificates after each start (the plane at the start, else the next push); live migration within the nodes the configuration names |
| A guest of a foreign hypervisor | Setup in the guest, a person with the key; the vTPM's EK certificate verified against the hypervisor's CA the project names, or the EK admitted unverified under Q-484's acknowledgement -- a field of the signed act, visible in every certificate derived from it |
| A firmware TPM | its EK certificate may have to be fetched from its maker on first use (Intel's EK service, AMD's `ftpm.amd.com`), which tells the maker that EK; the verifier fetches it once and keeps it. The faulTPM class is refused where the risk analysis says the device is physically exposed |
| A discrete TPM | its EK certificate in NV, its chain via AIA (the test laptop's: Nuvoton, measured); its bus is open to an interposer, so sessions carrying secrets are salted and encrypted (M8.21) |
| A machine without a TPM | not an atomos device (Q-343): no identity, no admission, no sealed vault, no certificate. Setup refuses it (M8.12) |
| The offline root (Q-485) | never online: it signs issuing CAs' intermediates in a ceremony, each for a key proven as a usage key; devices' certificates come from those issuers |
| A site with no internet | the proof needs no network beyond verifier and device; a stick where not even that exists (§4); only a firmware TPM's first EK fetch needs the internet, done once where it is online, or the device admitted unverified under acknowledgement |
| An image project (no plane) | the CLI is the verifier at every push; SSH host certificates and the proof are all it needs |
| The test laptop as the first device | measured: its TPM does every step (§ Measured), and its PCR 7 replays from its event log. It cannot be admitted until it runs Secure Boot under the project's keys (today: Secure Boot off, HP's PK) and Setup exists; its TPM is shared with Windows, whose lockout authorization is set -- the one machine where atomos runs beside Windows, for tests alone (D-20261227-1526-34) -- and its test release key ends first (answered item 1) |

### 8. What goes

- `atomos ssh admit --fingerprint` and the project file's `host_keys`, with
  every message, test and page that names reading a fingerprint on a
  console (0268), and the class's departure (M18.48 as written): they go
  now, by the block 02-fingerprintout (the owner, 2026-12-22 20:38: no
  interim, no person comparing numbers). The project
  file's `revoked_host_keys` and `atomos ssh revoke` stay until the block
  47-registeranswer builds the register's answers (decision 0379, which
  supersedes 0268's revocation part; revocation is §6's act).
- The vault's `receiver_<machine>` key, the client's pin of it, and
  `unbuilt-receiver` (0098, M18.32 as written); the listening receiver
  itself goes by D-20261230-0028 (no machine listens for updates;
  00-updatepathrecord).
- Not the Ed25519 host key (§1, D-20261230-0055): it stays, with its seal
  on the ESP (`EFI/atomos/ssh/host.tpm`), its copy in the project's vault,
  the agent that serves it and M8.20's part that seals it anew. What goes
  of it is a key made anew by a start where one was ever kept
  (02-hostidentitykept).
- The journal's escrow held to the SHA-256 the machine's console said,
  retyped by a person (decision 0093): it is removed already, with
  journald's sealing, by the block 00-sealoff (the owner, 2026-12-22 21:54).
  The requirement moves to atomos's own sealer (the owner, 21:53; the block
  03-sealer): a log's verification key or anchor is accepted only from an
  identity just proven -- handed over within a proof, its hash folded into
  q (§3) and so covered by the LAK's quote.
- The backup's SSH keys made in the vault (Q-454, `derived.rs`): each
  backup endpoint's host key is that machine's kept SSH host key with its
  certificate; the key a hub pulls with and the key a machine fetches its
  backups back with are made on that machine, kept and sealed like the
  host key -- no TPM keys -- their public halves bound by the proof and
  named in the admission act (the coordinator, 2026-12-30 02:25,
  D-20261230-0225; 04-pushproof2).
- The 802.1X client's choice between OpenSSL's provider interface and the
  device signer (47-dot1x): the client certificate is the LDevID, and its
  key's use goes through `atomos-device-signer`.
- The command line's build-time client certificates over vault-made keys
  for a machine's identity (`derived.rs`'s telemetry clients): with a
  plane, the device's LDevID; without one, no telemetry exists (Q-511).

## Threat model

**Assets**: a device's identity (EK, SRK, LAK, PQ key, usage keys, the
kept SSH host key bound beside them); the
certificates derived from it; the right to admit; the register's entries;
the project's contact key.
**Adversaries**: a network attacker; a holder of the contact key; whoever
holds a stolen device; an administrator who left; an attacker with root on
one device; a malicious installation medium and an evil maid; a malicious
or cloned hypervisor or node; a person with physical access to the TPM; an
adversary with a quantum computer.

"Held by" names the prototype's breaker where one exists today
(research folder `device-identity-spikes/prototype.sh`), and otherwise the
build brief whose tests must hold it.

| Threat | Answer | Residual | Held by |
| --- | --- | --- | --- |
| A device impersonated by another TPM | activation against the act's EK at every contact | none known | B1 |
| A relay to the genuine device | q holds the verifier's own exporter; on SSH the host key the command line demanded (§3) | on SSH the binding is to the host's key, not to the one session: whoever holds the host key is the device for SSH anyway | B1b |
| A forged or altered act | SSHSIG by a key with the right and scope; the act's own binding of Setup's quote | a stolen administrator's key admits new devices until it is removed | B2, B3 |
| A stale quote replayed | q from a fresh nonce | none | B4 |
| A revoked EK | the register's revoke, which every relying party applies at once as a lock, keeps, and sees logged after (§6; 0379); an `enrol` act never readmits it, only a logged lift under `full` | none | B5, B5b |
| An act from a medium booted without Secure Boot, under other keys, or by a Setup the project did not publish | Setup's quote: PCR 7 replayed with its authority events, PCR 11 a signed Setup, PCR 12 its value | firmware that lies in PCR 7; a dTPM bus interposer | B7, B10 |
| A device that only pretends to be Setup, harvesting the key plugged in (evil maid, malicious medium) | Setup takes only keys with `enrol` alone: a full administrator's separate enrolment credential on the token, or a technician's entry; no act signed in Setup takes a held name | a signature per touch, or a technician's file up to its count: new devices admitted, never a held name taken; the bundle's secret, which Q-484 opens there | B10, B14 |
| A name taken by an act for another TPM | a held name is freed only by a logged revoke, signed on an administrator's computer | none | B14 |
| An old act or LAK of the same TPM brought back | ordered by the TPM's clock in Setup's quote; across a clear the old LAK cannot load | a clock regression after an unorderly power loss in Setup, within the NV interval | B14c |
| A key made outside the policy, exportable, or outside the storage hierarchy | exact attributes; qualified name under the SRK; authPolicy computed by the verifier | none known | B6, B6b, B6c |
| A structure forged through a restricted key's hash ticket | the reader's magic and type checks | none | B12a, B12b |
| A quote by a key that is not an attestation key | LAK restricted, checked in its public area | none | B9 |
| The keys used from another boot (live medium, other db) | the policy: PCR 2, 4, 7 approved per device after the event log's replay, PCR 11, 12 by the identity approval key | a dTPM bus interposer can feed PCR values: out of reach of any TPM design | B8a, B8b |
| A loader Microsoft signed, booted where its CA stays in db, forging PCR 11 and 12 | PCR 4 in the boot approval: a foreign loader's hash shows in the replayed log, and the verifier approves no such path; peers judge PCR 4 the same way | none for the identity; the same gap in 0065's vault is closed by its own addendum (06-setupseals) | B18a |
| The identity approval key stolen | a key of the project's vault opened only by the image build, as 0065's; a re-key act replaces it | it is the chain's root: alone it approves a policy without the boot step, opening every device's keys to whoever holds the device -- as 0065's key opens the vault; said, not hidden | B18b (residual shown) |
| The boot approval key stolen | held by the verifier (`publish`'s computer from the vault, or the plane's signer); a re-key act replaces it | alone, with a loader that forges PCR 11 and 12, a device's keys used on that device while a thief boots it so, until its next contact shows the loader | B18c (residual shown) |
| A running-phase approval opening the vault | separate approval keys for the vault (0065) and the identity | none | B11 |
| An older signed image using the keys | the verifier's minimum at every contact; a re-key where a release closes a hole the keys could be used through | until the re-key, an older signed image booted at the machine can sign with the keys, with no new certificate | B13b |
| An NV counter run ahead taking the identity away | no NV counter in the keys' policy | none | B13c |
| A front-run name before its first record | a class's name is its EK's; for a single machine, two first records quarantine both and the genuine device's refusal names the holder | for a single machine, until its first contact, a claimant with a harvested `enrol` signature for that name | B14 |
| A stranger probing or flooding the link's port | one port; WireGuard answers no key it does not hold, and the kernel drops a WireGuard initiation from an address no attestation proved; a datagram of the link attestation without the project's contact key gets nothing -- no Version Negotiation, no stateless reset, no ICMP (§4); a keyed Initial gets a stateless Retry smaller than the datagram, nothing kept before it; no TPM work before an act and a quote verify in software, then token buckets per proven identity and overall; the proven class a process of its own, so a stranger's load never delays a renewal | bounded software work per datagram: one set lookup for an initiation; one HKDF, one AES block and one AES-128-GCM open before the gate passes; then one Retry | contactway lab, runs 4 and 5 (the flood); 05-linkacceptance; 02-linkmodels (the keyed Initial) |
| A holder of the project's contact key -- every device, an administrator, a thief of a running device, a compromised link attestation service | it gives no identity: identity is the TPM's quote and the act, bound to the session's exporter; the starter accepts an answer only from the peer it meant, and an end refuses evidence of its own identity; the key re-keyed when a device holding it is lost, stolen or revoked (§4) | it reads every Initial (nothing secret); it reaches `atomos-quic`'s and OpenSSL's code before a proof; one hybrid key agreement per handshake within the budgets; a place in the middle at the TLS layer, where the starter's evidence is shown to it; the end of silence towards it until the next re-key | 02-linkmodels (the composition with the PSK given to the attacker); 05-linkacceptance |
| A passive observer on the path | sees that WireGuard runs there and datagrams shaped like QUIC long headers of an unregistered version, which it cannot open | one project's sites share that version, so an observer of several sites links them -- said | -- |
| A WireGuard entry for a key nobody proved | none exists: an end makes a peer's entry only after its own judgement of the attestation and the other's key confirmation | none | contact lab: case 1, "before"; contactway lab, case 1 |
| A copied WireGuard key, the copier still root on the device | the device is the copier's while it holds it: the TPM signs for whoever runs the device | answered only by revocation (§6), which removes the device's entries at every peer at once | -- (no design can: the kernel needs the key, PTP 1.07 Table 4) |
| A copied WireGuard key and preshared key, root lost | from any address no attestation proved the kernel drops the copier's initiations; on the device's own network, the next renewal (two minutes) sets a preshared key derived from an attestation the copy cannot make (the quote), and WireGuard ends any session at 180 s | a session as the device until that renewal plus the life of a session made just before it -- at most five minutes -- only for one who also controls the device's network (A4, D-20261224-0107: kept as it is); a shorter bound would drop a busy link's packets at every renewal | contact lab: COPIED KEYS, X on A's path |
| A copied WireGuard key alone, root lost | no session: WireGuard mixes the preshared key from its second message on; the kernel drops initiations from any address and port no attestation proved, so the copy can neither move the device's endpoint nor stamp it from elsewhere | from a proven address and port (the device's own by a forged source, or a second compromised device of the project), a stamp that makes the device's initiations read as replays; both ends count good attestations followed by no handshake, and after three the copied end makes a new key, once a day on each peer's account | contact lab: FORGED INITIATIONS, STAMPED (the copied end the one that does not start) |
| A copied WireGuard key after the device restarted, or went away | the key was never stored; an entry no attestation renewed for a renewal and a minute is narrowed to services that authenticate on their own, and removed after a day | none | contact lab: RESTART, OFFLINE (the lab removes) |
| A captured WireGuard first message replayed after an entry's replacement | from another address the kernel drops it; from the device's own, the replacement resets WireGuard's replay stamp, but the device's own handshake follows within a round trip and an older stamp is refused after it | a handshake attempt that fails, by one who saw an earlier handshake, sends from the device's address and wins that round trip; no session, no endpoint moved | brief test (04-hostkeytpm) |
| An image file's holder starting attestations | the contact key is in the device's runtime vault, never in the image's readable part, so the holder gets silence; with the contact key, its act is judged in software at the attestation, and one it is not admits nothing | the reader behind the gate (bounded, fuzzed) | contact lab: FLOOD; 05-linkacceptance |
| A thief reinstalling a stolen device to be taken back by its peers | a reinstallation needs a new act signed by a key with `enrol`, judged at the attestation | none beyond a stolen `enrol` key | peering v4 T2d |
| A revoked peer withholding its revocation from a site it alone reaches | the register's entries travel on every attestation's stream and from every party that has proven itself, applied at once (0379 item 6); a relying party with no fresh checkpoint for fifteen minutes says so (0379 items 7 and 8) | an end that is a site's only path decides all that site receives; the revocation reaches it only by another path -- a property of the network, not of the design; the site reports the staleness. As 0379 words it: a relying party that hears from nobody learns nothing until it does; at a site cut off from the majority "no device is admitted and nothing is locked, unlocked, revoked or wiped until the link returns" (D-20261225-0437; with D-20261230-0015-4's change a lock and a device's revoke act there at once), and "a device locked elsewhere keeps its port" there meanwhile | peering v4, contact lab: REVOCATION; 47-registerstream |
| A recorded tunnel decrypted later by a quantum computer | the link attestation's TLS 1.3 in `psk_dhe_ke` with SecP384r1MLKEM1024 alone, the act and the evidence inside it; WireGuard's first handshake already under the preshared key derived from its exporter, renewed every two minutes | none known: the ClientHello, readable to a holder of the contact key, carries nothing secret | contactproof's loopback check; 05-linkacceptance |
| Two ends that cannot reach each other | a third site of the project both reach introduces them, and both attest at once; IPv6 where both have it; behind per-destination NATs, their WireGuard inside the third site's tunnels | where no third site exists, no packet can pass (RFC 4787 §4, RFC 8445 §2); the build refuses the link and says why | contact lab: BOTH BEHIND NAT (the relayed path designed, not measured) |
| A hostile admitted peer making its peers cut their links | a new interface key only after three good attestations each followed by no handshake with the same peer, at most once a day on that peer's account, reported with its name; never on silence alone | one end's links stall for one attestation once a day, attributed | contact lab: STAMPED |
| An update or a machine's own firmware state stranding the keys | PCR 2, 4, 7 approved per device by the verifier after replaying its event log, the path after the pushed update approved in advance | a firmware change nobody announced, until the next contact | the dbx and UKI-update positive cases |
| A cloned vTPM or disk | the TPM's counts per LAK; incompatible histories quarantine | a clone that never contacts is not seen; for vTPMs a probability | B15 |
| A stolen device | a revoke, which acts as a lock at once wherever it arrives, is logged after and is carried by every proven party (§6); certificates by 0268's validity, revoked with it | with no start PIN (D-20261230-0009) it proves itself until its revoke reaches its peers; a person's data on it stays closed without that person's sign-in | 04-hostkeytpm |
| Root on a device | uses its TPM keys while it holds the device, never copies them (`fixedTPM`); no general signing oracle in the device signer, and the host key's agent signs only exchange-hash lengths and its possession message | the WireGuard key, in kernel memory, can be copied; so can the kept SSH host key, whose copy is in the vault by design (§1), answered by revocation | 04-hostkeytpm, 02-hostidentitykept, sshd-e2e.sh |
| Unauthenticated peers making the TPM work | a TLS server's key ephemeral; the proof only to an authenticated verifier; SSH's host key no TPM key (§1) | none for the TPM | 04-hostkeytpm |
| A hostile verifier or relay feeding the TPM crafted input | authenticated verifier first; the device signer validates blobs before the TPM | measured: libtpms 0.9.2 answers `TPM_RC_FAILURE` to an RSA credential made for another EK (to report upstream) | repro-da.sh |
| A dictionary-attack lockout taking the identity away | `noDA` on the identity keys and their parent | none | repro-da.sh |
| A broken TPM class (ROCA, TPM-Fail, reference-code CVEs, faulTPM) | the refused classes as data; the firmware version authenticated through an audit digest; the ECC EK preferred | a class not yet known; firmware TPMs against physical attack | 03-attestation1 |
| A node minting guest identities | a node's CA certifies only the guests the signed configuration places on it; a node's guests revoked with it | while root on a node, its guests are its own | 47-vmidentity |
| A physical attack on the TPM (fault injection on firmware TPMs, bus sniffing on discrete ones) | encrypted sessions; short validity; revocation | beyond any software design | -- |
| A quantum computer forging ECDSA | the dual signature: every quote also signed by the PQ key, ML-DSA-87, and every judge requiring both (§1, §3); a replaced PQ key accepted only through its chain from the act's | where the PQ key is a software key, root on a running device can copy it once unsealed -- a device compromise, which revocation answers; until admissions are signed by the composite (M4.20 on M4.16), a forger of the act's signature names a PQ key of its own, so the PQ half protects against a forger of the quote alone | 06-pqattestation; 02-linkmodels (the dual signature's model) |

**Privacy.** The EK certificate is a permanent, global identifier of the
hardware. The verifier's record keeps the EK by hash where it does not
need the certificate; acts on the ESP are readable by root alone. One LAK
serves every purpose of a device, against TCG DevID §11's recommendation
of one per application -- a recommendation of pseudonymity, which an owned
fleet's devices do not seek from their own owner.

## Measured (2026-12-22 to 2026-12-24)

Kept with the research block in the coordinator's research folder
(`device-identity-spikes/`): the scripts, their full output and the
review's attack scripts.

- **swtpm 0.7.1 (libtpms 0.9.2), simulated devices** (`prototype.sh`,
  with `verifier.py`, a verifier that reads the TPM's structures itself;
  the fourth round, after the third review, two runs from a clean state,
  63 of 63 each and two residuals shown, `run-v4a.out`, `run-v4b.out`):
  the design's own objects -- the TCG RSA-2048 SRK persisted at
  `0x81000001`, the certified P-384 EK (activation by the empty password),
  the P-384 LAK, a usage key under the chained policy as §1 orders it --
  and the whole flow: Setup's act, the first start's keys, the proof bound
  to a real TLS 1.3 session's exporter (OpenSSL's `-keymatexport`) and to
  the escrow handed over, the verifier's boot approvals after replaying
  the device's (simulated) event log, an
  `ecdsa-sha2-nistp384-cert-v01@openssh.com` host certificate signed by an
  Ed25519 authority. Positive cases: the image's approval is the same
  bytes on two devices whose PCR 7 differ; the verifier's own digest of
  the boot step (`PolicyPCR(2, 4, 7)`) equals the TPM's trial session's; a
  power loss between contacts; a UKI and dbx update after which the same
  key signs at once, by the boot approval predicted at the contact before;
  a graphics card added and a UKI published after the last contact (paths
  nobody predicted): the key stops until the next contact, which approves
  the new path in the same exchange; a reinstallation superseding by the
  TPM's clock; a replaced mainboard after the old name's revocation; an
  NV counter pushed far ahead leaving the keys signing (B13c). Breakers,
  each refused for its own named reason: B1 another TPM (the device's TPM
  answers 0x1DF, an integrity failure), B1b a relay over two TLS sessions,
  B2 a stranger's signature, B3 an act its Setup quote does not cover, B4
  a replayed quote, B5 a revoked EK, B5b-d a revoked EK not readmitted by
  an `enrol` act nor by a lift an `enrol` key signed, readmitted by a lift
  under `full`, B6 `userWithAuth`, B6b a key loaded by `TPM2_LoadExternal`
  and B6c one imported under the SRK, both certified by the genuine LAK,
  B7 Secure Boot off in Setup, B8a/B8b a key used and a contact made from
  another boot, B9 an unrestricted LAK, B10 an unpublished Setup,
  B11/B11b the vault's and the identity's approvals apart, B12a/B12b a
  CERTIFY and a QUOTE forged through the genuine LAK's hash ticket, B13b
  a running phase below the machine's minimum, B14/B14b/B14c a held name,
  a scope, a superseded act, B15/B15b a cloned TPM state quarantined,
  B16a-c the chained approvals (another release's PCR 11, the boot key in
  the image key's place, the image's approval alone -- each refused by the
  TPM), B17 an escrow swapped after the quote, B18a a foreign loader that
  forges PCR 11 and 12 to the release's values (no boot approval exists
  for its PCR 4; with another state's approval the TPM refuses; the
  verifier approves nothing for it). The residuals shown, as §1 states
  them: B18b the image's key alone is the chain's root and opens the key
  on any path; B18c the boot key alone, with the forging loader, opens it
  until the next contact, which refuses (B18c'); and an older signed
  release still signs locally (B13b refuses its contact). One contact,
  verifier and device, the TLS handshake not counted, median of five:
  0.80-0.82 s (0.51-0.53 s the device's side, with tool start-ups; the
  replay of the boot path adds to the earlier rounds' 0.56 s). Not
  prototyped, left to the briefs' tests: a real firmware's event log with
  authority events (the laptop's is replayed below, Secure Boot off),
  `TPM2_ClockSet` under an owner authorization, the firmware version's
  audit digest, certify with qualifying data (tpm2-tools 5.7 cannot pass
  it; the possession signature over (prefix ‖ q) carries the freshness),
  more than one usage key per device. Also measured: `TPM2_Import` cannot
  set `fixedTPM` or `fixedParent` (0x2C2); a quote's PCR digest is made
  with the signing scheme's hash, not the bank's; and an earlier round
  showed `TPM2_PolicyNV` on a counter refusing an older release in the
  TPM -- rejected for the kill switch.
- **End to end with Debian's OpenSSH 10.0**: `sshd` served the TPM-held
  key through `HostKeyAgent` (an SSH agent that signs with the TPM under
  the approval policy, as the device signer's front would) with the
  certificate the proof earned; a client trusting nothing but the
  authority (`@cert-authority`, `StrictHostKeyChecking yes`) took the
  host, the TPM signing the exchange, and refused the same key once the
  certificate was set aside; the agent refused to sign the proof's
  66-byte possession message (`sshd-e2e.sh`, 4 of 4 in the third and the
  fourth round, `run-v3e2e.out`, `run-v4e2e.out`). A TPM-held host key is
  not the form decided since D-20261230-0055 (§1); the agent's refusal of
  the possession message holds for the kept key's agent the same.
- **The own handshake before WireGuard, on WireGuard's one port -- the
  transport as measured on 2026-12-23, replaced by QUIC on 2026-12-24 (§4);
  its WireGuard side stands, since that side did not change** (research
  block admissionredesign, 2026-12-23: `contact.sh` with `contact.py`,
  which puts the exchange of `peer.py` -- the two-port handshake of
  2026-12-22 -- behind the kernel's demultiplexer; real WireGuard and
  nftables in unprivileged user and network namespaces on an Azure build
  VM, swtpm devices, two NATs that drop every unsolicited datagram; the
  lab's timers: renewal 20 s, keepalive 1 s, the removal's grace 10 s,
  trouble after 15 s, a new key at most once a minute; run 14: 48 of 48,
  exit 0, contact.sh `dc4fc2bf`, contact.py `ede0a539`, peer.py
  `20834805`, verifier.py `030602e0` by SHA-256; run 15 repeats the
  timer-bound cases at the design's timers: 21 of 21, exit 0 -- case 1 0.5
  s, both reinstalled 1.3 s, three renewals in place with no packet lost
  under a ping every 50 ms across WireGuard's own rekeys, under 5 % loss
  four renewals and the pings losing 9.9 % against the network's 9.75 %, two
  sites behind NATs linked directly after 18.9 s, the hub 2.9 s, restarted
  3.1 s, reinstalled 88.7 s (the peer's quiet timer of three keepalives)).
  Two sites installed from separate media, neither holding anything of the
  other: the link came up by itself 1.3 s after both agents started, both
  entries with the same preshared key from the hybrid exchange; both
  reinstalled together, every record wiped: 1.3 s. Renewal by a new contact
  that sets the preshared key on the live entry: three renewals under a ping
  every 50 ms, no packet lost. Under 5 % loss each way and 200 ms round
  trips (netem): four renewals, no contact failed, the link never removed,
  the pings losing 8.8 % where the network alone loses about 9.75 %. Two
  sites behind two NATs, no address for each other: introduced by a third
  site, linked directly 3.0 s after the three started (1.8 s in runs 11 and
  13). A hub that only answers, its peer behind NAT: linked 1.5 s after
  start; restarted under a new key, back 1.5 s later by its own contact
  through the peer's NAT mapping; reinstalled with its records wiped, back
  17.9 s after it started (the peer's renewal); replaced by a new TPM,
  refused ("name held") until the revocation of the old TPM came on its
  medium, then linked 4.2 s after it started. A copied WireGuard key and
  preshared key from the copier's own address: no handshake (the kernel
  dropped its initiations); the key alone: none; with the copier's address
  admitted as if it were on the device's path, its last new handshake 18.4 s
  after the copy, none after the renewal. 199 initiations forged with the
  copied key from the copier's address: all dropped before WireGuard, the
  peer's endpoint unmoved, 200 of 200 pings answered. The key of the end
  that does not start the renewals copied, and initiations dated ten years
  ahead sent every 10 ms from its own address by a forged source: that end
  made a new key 83.6 s into the spraying, after three good contacts each
  followed by no handshake, the link back 1.3 s later, 150 of 150 pings
  answered while the spraying went on. After the device's restart the copy
  with its preshared key: no handshake; the device gone for good: its entry
  removed 23.3 s later (the lab removes where this record narrows first).
  One port: junk, the marker with junk, a contact with a wrong `mac1` and a
  WireGuard initiation from an unknown key get no answer; a contact with a
  valid `mac1` a 63-byte cookie for its 152 bytes; the service's local port
  reached directly gets nothing; `nmap -sU` over 1,026 ports sees no answer
  anywhere. Twenty contacts to their end with a thief's act: all refused, no
  TPM operation at the responder (130 before, 130 after). A stranger sending
  10.8 million marker datagrams in 65 s: three renewals through, none
  failed, no ping lost. A revocation arriving at one end: the revoked peer
  removed 270 ms later, no tunnel afterwards. The NAT's outside address
  changed: the link back 10 ms after. A contact in the lab is about 27 kB
  both ways (the kernel's counters). The test laptop's real event log for
  PCR 2, 4 and 7, 38,963 bytes of event data, is 1,596 bytes digest-first
  (1,035 compressed; `eventlog-budget.py`). Earlier runs of the same day (3
  to 13) and their faults are in the block's report.
- **QUIC on OpenSSL's own server, the link attestation's transport in a
  lab** (the study contactway, 2026-12-24, its report §5: `linkpeer.c`,
  about 350 lines of C against OpenSSL 3.5.10, and `quicway.sh`, on a build
  VM with real WireGuard and nftables in unprivileged namespaces and two
  NATs that drop every new inbound flow; run 5: 19 of 19, exit 0, linkpeer.c
  `2022b42e2bf0857d`, quicway.sh `adc9569bab062956` by SHA-256; run 4, the
  independent review's changes, 19 of 19 before it). Two sites knowing
  nothing but name and address linked about 110 ms after the exchange
  started, the same preshared key at both ends (HKDF of the exporter and
  the static-static X25519, read back from `wg show`); both reinstalled
  together, about 110 ms; a restarted hub behind the peer's NAT back by its
  own exchange through the mapping WireGuard's keepalive holds, wholly on
  the peer's proven class; two ends behind NATs introduced by a third site,
  linked directly 1.2 s after both started; junk, an initiation from an
  unattested address and a version-0 long header answered by nothing; a
  long header of an unknown version answered by OpenSSL's 27-byte Version
  Negotiation, whose first byte 0x80 leaves the fixed bit clear, so it
  reaches WireGuard, which drops it; a flood of 5,280,064 datagrams with
  84 completed handshakes on the open class in 30 s, while 5 of 5 renewals
  came through on the proven class and the pings lost nothing; 5 % loss
  and 100 ms each way, 5 of 5 renewals through. What it shows: the port
  split by the fixed bit, the two classes and their sets, QUIC's handshake
  and the exporter's preshared key on the link's port. What it did not run:
  the built stack (`atomos-quic`, the packet protection of
  `atomos-cryptography`), the keyed version and the pre-filter, the
  external-PSK mode (the lab's TLS used ML-DSA-87 certificates and
  X25519MLKEM768), the key confirmation, the evidence layer, floods from
  many addresses, crossed attestations refused before entries, and IPv6 --
  the work of 00-quicprovider's spike and 05-linkacceptance's cases.
- **TLS by the contact key, on loopback** (the study contactproof,
  2026-12-24, its report §5.3; OpenSSL 3.5.10): `openssl s_server -tls1_3
  -nocert -psk ... -groups SecP384r1MLKEM1024` against `s_client` with the
  same PSK, group and exporter label: the client exited 0, the group
  SecP384r1MLKEM1024 negotiated, no peer certificate, the handshake's
  messages a ClientHello of 1,904 bytes, a ServerHello of 1,761, no
  Certificate and no CertificateVerify, and both ends' exporters equal.
  What it shows: the TLS mode §4 decides works in OpenSSL as shipped. What
  it did not run: QUIC around it, and the built stack.
- **WireGuard first, the proof inside the tunnel** -- the design of the
  morning of 2026-12-23, replaced by the contact of the same day (§4; itself
  replaced by the link attestation on 2026-12-24) and kept as the
  comparison's evidence (`onport.sh` with `onport.py`, real WireGuard and
  nftables in unprivileged user and network namespaces, swtpm devices; two
  runs from a clean state, 73 of 73 each, `onport-run1.out`,
  `onport-run2.out`; the renewal period shortened to six seconds and the
  stale bound to fifteen for the test): sites on one underlay, each with
  WireGuard's port alone. The link came up with nobody acting, each end
  holding the other's act from its image (T1, 1.5 s and 10.3 s after both
  agents started on swtpm, the second when both ends' start-up replacements
  raced), the quarantine lifted only after the proof and a handshake under
  the preshared key, set in two phases; a preshared key changed on a live
  entry was not used before WireGuard's next handshake (none in 25 s), the
  entry replaced with it gave a handshake and data after 21 ms -- hence §4's
  replacement; a crash after the answer and a lost answer each recovered by
  the unconfirmed key (7.4 s, 22.4 s). The scanner's view: `nmap -sU` shows
  the WireGuard port `open|filtered` and no other UDP or TCP port open, a
  random datagram and a correct initiation from a key without an act get no
  answer. Renewals carried traffic without loss and used no activation: one
  quote per round, 46-58 ms of swtpm time for 1, 10 or 50 peers (full
  proofs: 151-205 ms per peer). Re-quarantine ended a TCP flow and a
  forwarded flow within a second (connection tracking flushed). A newcomer
  came up through the doorbell (4.8 s), a reinstalled device's new key
  waited at its own address and replaced the proven entry only after its
  proof (11.4 s), a replacement was refused without the revoke act and taken
  with it (5.0 s), a reboot came back from the vault's preshared key (10.5
  s), a stale proof re-quarantined the peer (15.0 s), a peer below the
  minimum went into the update quarantine and came up after a push (1.3 s);
  two devices installed one after the other from one medium linked by
  themselves (4.8 s). Breakers: a thief's act and a flood at the doorbell
  refused in software (0 TPM operations); a copied key reached quarantine
  only (no host behind, no service, no ping) and failed its proof with no
  TPM work on the responder, could not handshake once the preshared key was
  set, and with a copied preshared key worked 2.6 s, until the next renewal;
  spoofed sources and IPv6 dropped by WireGuard, other ports and multicast
  by the firewall; an image holder ringing with a proven peer's act changed
  nothing; a forged reinstall act waited at its own address, failed its
  proof and was removed, the proven link untouched. Residuals measured: a
  copied key's future timestamp locks the device out until the next
  renewal's replacement; stamped every second it cost 82 % of the packets
  while it lasted, and the link was back 1.3 s after it stopped; with a
  copied key, message 1 forged as the peer was taken (key compromise
  impersonation), with no session after it; the four doorbell keys stamped
  once locked the doorbell for good without a reset, with a reset every five
  seconds a ring got through after 5.5 s, and stamped every second one ring
  in five got through in 35 s. The cases §4 names were shown waiting and
  then coming up: neither end holding the other's act (by a push, 5.1 s; by
  the next version, 10.3 s; by a third site, 3.0 s); two sites reinstalled
  together from separate media (by a push, 16.3 s); an answer-only hub
  replaced while its peer sits behind NAT (by a push of the new act with the
  revocation, 2.5 s). One departure of the lab from §4: it let every
  quarantined entry reach the push service (which takes signed objects
  only); §4 allows that only in the update quarantine.
- **WireGuard peered by the proof over a second port** -- the design of
  2026-12-22, replaced by one port (§4) and kept here as the comparison's
  evidence (`peering.sh` with `peer.py`, real
  WireGuard in unprivileged user and network namespaces, swtpm devices;
  the fourth round, two runs from a clean state, 59 of 59 each,
  `peering-v4-run1.out`, `peering-v4-run2.out`): two sites and a device
  behind one; no central verifier and no certificate; the handshake as
  §4 had it then (the first packet one datagram of 148 bytes with no name, a
  cookie always, the ML-KEM-768 key in the hello after it -- OpenSSL 3.5
  -- with the two X25519 exchanges, the rest encrypted). The link came up
  with nobody acting, the first ping 0.51 s after both agents started
  (T1), with a preshared key derived from the exchange, the same on both
  ends and new at every exchange; before it, no route to the tunnel's
  addresses (T3a); the device behind the far site reached through the
  link afterwards, ping and a stand-in verifier contact (T3); a
  reinstalled end retaken by itself, ping 0.52 s after its agent started
  (T2a); a replacement without a revocation refused, "name held" (T2c),
  and with the revoke act it carried on its Setup medium taken by itself,
  ping after 1.27 s, no list naming the old end held anywhere (T2b); a
  thief's reinstallation refused for its signature before any clock, and
  one signed by a revoked entry (T2d); a peer booted through a foreign
  loader with PCR 11 and 12 forged, refused by its PCR 4; a relay
  swapping both WireGuard keys for its own, refused by the channel
  binding; a relay passing the genuine keys on, and an end presenting
  another's public key, refused by the static-static exchange; a key pair
  already bound to another name refused; a technician's removed entry
  refused without a record statement (of the earlier text; gone, §4) and
  accepted with one; a rename
  superseding the old name (one EK, one record); two TPMs proving one
  unrecorded name at once, both quarantined; a revoked EK readmitted
  neither by an `enrol` act nor by an `enrol`-signed lift, and by a lift
  under `full`; a peer the configuration does not name refused; a hello
  replayed mid-exchange dropped. Silence: `nmap -sU` reports the port
  `open|filtered`, a random datagram and one with a wrong `mac1` get no
  answer and no ICMP (a closed port beside it answers ICMP unreachable); a
  flood of twenty first exchanges with a valid `mac1` and cookie but an
  invalid act, and one with a bad quote, caused no TPM operation on the
  responder. Before the cookie nothing is kept: 3,000 spoofed sources
  sent 811 MiB of fragments, the responder kept at most 4 MiB, 32 KiB and
  eight transactions per source, its heap 7.3-7.7 MiB above the start,
  and nothing after ten seconds; the cookie's secret rotates every two
  minutes. Lists: a newer one omitting a revocation leaves it revoked, a
  lower sequence, a date a year ahead and an altered list are refused,
  and the freshness key cannot revoke by itself. Revocation where the link
  is the only path: with the freshness statement's validity shortened to
  ten seconds for the test, the far end dropped the withholding peer by
  itself 7.6-12.5 s after the revocation; without a plane it kept the link
  (21 s observed), as the earlier text's §4 said. Not prototyped: the WireGuard key kept
  in the vault, a breaker exhausting the token bucket, the clock's start
  where NTS answers only through the link. (The first round, 27 of 27
  twice, had the hellos in clear, no static-static exchange and no
  preshared key; its T2b took the revocation from a list, not from a
  carried act.)
- **The test laptop's TPM** (HP EliteBook 650 G10; Nuvoton NPCT75x,
  firmware 7.2.3.1, spec 1.59; read and transient use only, nothing
  written). From the first probe (`laptop/summary.txt`, `ekchain/`):
  P-256 and P-384; RSA-2048 and P-384 EK certificates in NV (0x01C00002,
  0x01C00016), both chaining through "NPCTxxx ECC384 LeafCA 022111" (by
  AIA) to "NPCTxxx ECC521 RootCA"; owner and endorsement authorizations
  empty, lockout's set. From the second (`laptop/measure-v2.txt`), with
  the design's LAK, EK and a policy-only usage key -- under a transient
  ECC SRK and a policy of PCR 7 and 11 without the chain:
  `0x81000001` holds exactly the TCG RSA-2048 SRK (256-byte zero
  `unique`).
  The LAK (P-384, child of the SRK) activated against the P-384 EK with the
  empty password 7 of 7; quotes verified; the LAK's attestations offset
  `firmwareVersion`, `resetCount` and `restartCount` per key and leave the
  clock as `TPM2_ReadClock` reads it; a usage key without `userWithAuth`
  refused its password (0x12F) and signed under the approval policy.
  Medians of seven with tpm2-tools 5.7 (each call about 29 ms of process
  start): activation 0.94 s, quote 0.64 s, certify 1.15 s, one signature
  under the policy session 1.14 s (of which the signature 0.60 s), so one
  contact with one usage key 3.9 s, about 2.3 s more per further key,
  the audit digest not counted; once per boot before it 1.75 s (of which
  0.38 s the SRK's creation, which the persisted SRK saves).
- **The laptop's event log** (read from sysfs, no TPM command;
  `laptop/eventlog.bin`, `laptop/pcr7-analysis.txt`): replayed, it gives
  the live PCR 7 exactly; PCR 7 holds SecureBoot (off), PK (HP's), KEK
  (HP's and Microsoft's 2011 and 2023), db (HP's and five of Microsoft's)
  and a dbx of 486 entries, then the separator; no authority events
  (Secure Boot off), no option ROMs, no vendor events. The variables are
  the firmware's own, so no image could foresee this PCR 7 -- the reason
  the verifier approves PCR 7 per device.

- **A test credential on the test laptop** (read only, its header alone,
  2026-12-22) is sealed to **PCR 7 alone, by value** -- systemd 257's
  default for `systemd-creds --with-key=tpm2` -- so it opens only while
  every Secure Boot variable stays byte for byte as it is. It is the test
  release key (the owner, 2026-12-22 22:02: in the laptop's TPM through
  December, for tests; real releases signed by a new key on a hardware
  token he owns), serves tests only and ends before the laptop's Secure
  Boot keys change. No recovery copy and no weaker second seal of it is
  made: the enrolment comes after its written retirement, or earlier only
  with the owner's word (the coordinator, 23:00, from 22:02) -- a word
  since given: the test key's end is the coordinator's, it signs only this
  laptop, never a release, and ends with the Secure Boot day or on
  2027-01-02 (the owner, 2026-12-29 02:41, D-20261229-0241); a new release
  key may simply be made (the owner, 23:01). The real release key is never
  bound to PCR 7 by value alone (the coordinator, 23:00, D-20261222-2300;
  00-releasedeploy, 02-compareandsign).

**The lesson, as a rule of this decision: nothing that must survive is
sealed to PCR 7 by value** -- with one exception since 2026-12-30, the SSH
host key, which has two ways back (below). A value-bound PCR 7 dies with any dbx update
-- which firmware and Windows apply by themselves -- and with every change
of the firmware's own variables, which no image foresees (the laptop's
event log above). PCR 7 is bound by signature, as §1 does for the
identity, or through a policy the project authorizes (M8.20). atomos's own
bindings of PCR 7 by value today, each with its fate:
- the SSH host key's seal (`EFI/atomos/ssh/host.tpm`; `atomos-modules`
  `ssh.rs`, `--tpm2-pcrs=7+12`): it stays (§1, D-20261230-0055). A change
  atomos itself makes to db or dbx seals it anew before it
  (D-20261230-0055-8; M8.20's SSH part); a change atomos does not make
  leaves the seal closed until it opens again or the key's copy is brought
  back from the project's vault, and never gives a new key by itself
  (02-hostidentitykept) -- where `docs/modules/ssh.md` still says a dbx
  update gives a new host key, that block changes it;
- the write policy of the record of the last version proven and marked
  good (NV `0x01A70002`, `atomos-image` `floor/proven.rs`, decision 0094):
  not a secret; after a PCR 7 change it no longer reads as atomos's and is
  defined anew at the next raise -- its content lapses by design, and a
  version is held meanwhile by the signed manifest (0094);
- designed, not yet built: 0065's seals of the vault and the early key
  (PCR 7 and 12 by value beside the signed PCR 11). M8.20 binds their
  PCR 7 instead through an authorized, replaceable policy
  (`TPM2_PolicyAuthorizeNV`), written only under the project's signature
  or an administrator's act, never by value -- the form (b) the
  coordinator decided on 2026-12-23 (archreview-r21 R21-1), which neither
  seals again to a predicted PCR 7 nor binds through `systemd-pcrlock`.
  What holds of `systemd-pcrlock`, in one wording: no version rule
  excludes it any more -- the owner's systemd-257-only rule, which
  05-dbxappend's note names, was replaced by the newest stable systemd
  (D-20261223-0720) -- and it is not the form chosen. M8.20's carriers are
  06-setupseals (the one seal, under that form from its first) and
  05-dbxappend (the form, and the delivery of db and dbx changes); they
  build it together with the seals, never after them. 45-pcrkeyrotate,
  which the first draft named, was withdrawn (archreview-r61): under (b)
  nothing is sealed again.

## Alternatives

| | Why not |
| --- | --- |
| The administrator's key issues the device's certificates in Setup (the coordinator's candidate) | it needs an issuer's key in Setup -- the SSH authority or a CA key in the secret bundle, against 0268 and Q-485 -- or makes every administrator's key an authority SSH cannot scope; the first certificate would come another way than every renewal, which the owner ruled out; and it would certify keys no verifier proved to be TPM-resident and in policy. In both designs a personal key names the TPM; the difference is that here a certificate follows only from a fresh proof against the verifier's record |
| The EK alone (Autopilot) or a manufacturer's voucher (BRSKI) | a genuine chip proves its maker, not the owner (RFC 9334 §8.2); atomos has no sales channel that registers hardware |
| A pending device confirmed by an administrator | a person comparing something: ruled out |
| The console's fingerprint (0268) | the same, and a second way |
| A software key sealed to the TPM as the device's identity | it lives in memory while used; whoever can seal can plant one (ssh.md). It stays for the SSH host key alone, bound beside the identity by its proof (D-20261230-0055, §1) |
| One key for SSH, 802.1X and issuing | one purpose per key (NIST SP 800-57 §5.2) |
| The LAK in the endorsement hierarchy (`tpm2_createak`) | survives a next owner's clear, against TCG DevID §3.7; its gain -- counts and firmware version unobfuscated -- is had by the audit digest (§3) and the counts' preserved order |
| The usage keys under 0065's PCR-policy key | an approval for the running phase would open the vault seals |
| The usage keys bound to PCR 7 by value | one dbx update would strand every device's usage keys until a new proof |
| Boot-path approvals carried by the image alone (PCR 7, or PCR 4 in the image's approval) | a PC's PCR 7 holds its own firmware's variables and the authorities of the option ROMs it loads, and its PCR 4 its own firmware applications (measured on the laptop: a dbx of 486 entries, five of HP's firmware-volume applications before the boot loader); no image can foresee them |
| `TPM2_PolicyNV` on 0078's counter in the keys' policy (measured to work: an older release's approval refused by the TPM) | the counter can run ahead of every release (0078), which would end the identity for good -- a kill switch for root |
| A separate delegation statement for technicians | a second way to grant a right beside the register's grants (Q-482); an `enrol` grant's entry with a count and an expiry does it |
| A full administrator's own signing key in Setup | a token signs whatever the computer sends: one touch on a false Setup would give a full signature over anything |
| The receiver's TLS key in the TPM | the TPM signs before the client is judged: a denial of service and a timing oracle |
| Supersession by name and the act's time | a scoped key could take a held name; SSHSIG carries no time; Setup's clock is settable |
| Continuous attestation (Keylime) | needs an always-online verifier; the plane renews daily, which is the same at its rhythm |
| A second UDP port beside WireGuard's for the proof (this record's draft of 2026-12-22) | one port is what the owner decided (D-20261223-0809-9): a second port to open at every site and on every middlebox is what the owner ruled out |
| WireGuard first, the proof inside the tunnel, a quarantine and a doorbell (this record's text of the morning of 2026-12-23, after the owner's preference of 05:30) | WireGuard must know a peer's key before its first packet, so every case where an end lacked the other's current act waited for a push, a version or a medium; a copied key stamped a device's entries shut; any image holder could keep the doorbell shut -- the three weaknesses the owner refused. The link attestation removes their common cause and stays on the one port |
| A demultiplexer in user space in front of WireGuard (as Tailscale's magicsock, with wireguard-go) | own code parsing every datagram before WireGuard's, and the kernel's WireGuard given up; the kernel's nftables tell the two apart by QUIC's fixed bit instead |
| eBPF in place of the two nftables rules: `sk_lookup`, `SO_REUSEPORT` programs, tc or XDP | `sk_lookup` sees no payload; a reuseport group cannot hold WireGuard's kernel socket; a tc or XDP program would do what two nftables rules do, as a second mechanism -- and XDP in atomos only ever drops (0086, "never a bypass") |
| WireGuard keys rotated on a schedule under a TPM quote, the interface's key replaced every renewal, or whenever one peer's tunnel goes quiet (this record's draft of the same day) | an interface has one private key for all its peers, and replacing it stops sending to every peer at once (`wg_noise_expire_current_peer_keypairs`): a hub would cut every link at every period, and one quiet spoke -- or a filter, or a hostile peer -- would cut a hub's links. Initiations only from proven addresses take the copy's reach away instead; a new key only after three good attestations each followed by no handshake, at most once a day |
| The entry replaced at every renewal (this record's draft of the same morning) | it ends a copier's session at once, but drops a busy link's packets beyond WireGuard's queue of 128 per peer for the round trip of the new handshake, every two minutes on every link, and stalls five seconds whenever a handshake message is lost (measured under 5 % loss: about 0.8 s of outage per renewal); the new preshared key is set on the live entry instead, and a replacement is kept for a new key and for trouble |
| Failing closed when the plane's revocation list is older than seven days (this record's earlier text) | it makes a site link depend on the plane, against Q-511 F11; the staleness is reported instead (the owner, 2026-12-23 04:23: detect and warn) |
| 802.1X between two sites | it admits at a layer-2 port; over the internet its analogue is IKEv2 with EAP, and a VPN is WireGuard (A-4). Inside a site it serves, with the LDevID (§4, §5) |
| Short-lived certificates from an online CA for WireGuard keys (Nebula's model) or a coordination server that hands keys out (Tailscale's) | an image project has no online CA (Q-511, Q-621); in both a key is good for its certificate's or the node key's life (a year, 180 days by default), where here it is good until the next renewal |
| UPnP or PCP to open the port on a foreign router | lets any host behind that router open ports; nothing decided permits it; a third site of the project serves the case without it |
| The peers' proof over the public plane | not every link may depend on the plane (Q-511 F11), and a link would then wait for it |
| A person entering or approving WireGuard keys | the owner's condition of 2026-12-22 |
| The endpoint WireGuard learned taken as a peer's address, and an initiation let in from anywhere (WireGuard's own roaming) | a first message forged with a copied key moves the endpoint and stamps the entry from anywhere on the internet (measured on 2026-12-23: a third of the peer's packets went astray for as long as the copier sent); the link attestation's own address and port, and the kernel's set of proven ones, take that away, while data still roams |
| The own handshake of 2026-12-22 and 2026-12-23 on the link's port (this record's earlier text: a first datagram keyed by `mac1`, a cookie, hellos under X25519 and ML-KEM-768) | measured and working, but home-made cryptography against CONTRIBUTING §4 and R-14, and refused by the owner's 2026-12-24 05:57 and 13:37 (D-20261224-0557-4, D-20261224-1337): the best proven way, by the real norms |
| OpenSSL's built-in QUIC server, one port (contactway's lab) | no production deployment found, httpd calls its integration experimental, curl removed OpenSSL's QUIC client in 8.19.0, 16 advisories in 2026, one a double free on a first Initial; it answers anyone with a Retry and a Version Negotiation (contactproof §2, §3) |
| ngtcp2 with `crypto_ossl` (the runner-up) | C parsing the keyholders' bytes, a new exception for its interface to foreign code, and an OpenSSL backend its makers call experimental |
| A second TLS stack (quiche, s2n-quic) | against Q-204 and decision 0261: OpenSSL is the one TLS of atomos |
| TLS 1.3 over TCP | it cannot share WireGuard's UDP mapping, and TCP's hole punching works on fewer NATs; A3 (D-20261224-0100-2) admits UDP alone |
| DTLS 1.3 | OpenSSL 4.1's is young (no connection IDs, open defects), and its application data is unreliable, so the evidence would need a reliability layer of atomos's own |
| The exchange inside WireGuard's handshake, or a first tunnel that reaches only the proof | WireGuard must hold the peer's key before its first packet -- the doorbell and the waiting cases the owner refused (D-20261223-0822-3); WireGuard has no field to carry anything |
| Noise with a hybrid KEM (PQNoise, Noise HFS, Tailscale's IKhfs) | no IETF or CFRG standard and no OpenSSL implementation: home-made by CONTRIBUTING §4 |
| IKEv2 with RFC 9370 and ML-KEM (strongSwan) | not silent (it answers every IKE_SA_INIT), a second VPN protocol (A-4), and no exporter for a WireGuard key |
| Rosenpass | needs the peer's 524 KB McEliece key beforehand, a second cryptography library and a port of its own |

## Against the earlier decisions

- **Q-128** ("SSH host keys Ed25519 alone") and **Q-087** ("ECDSA ...
  stay out"): unchanged. This record's text of 2026-12-24 amended both for
  a host key in the TPM, ECDSA P-384; that amendment is void since the
  owner's D-20261230-0055 and the coordinator's ruling of 2026-12-30 01:21
  (§1): the host key stays the kept Ed25519 key.
- **0268**: the fingerprint and `host_keys` go now (02-fingerprintout,
  the owner's 20:38), and M18.48's class departure with them; its
  revocation part -- `revoked_host_keys`, the key revocation list, the
  `@revoked` lines -- is superseded by decision 0379 and goes with
  47-registeranswer; the authority, its vault, its validity and
  `atomos ssh trust` stay; the host key it certifies is the kept one the
  proof bound (§1). For a guest, which has new
  TPM keys after every start, the certificate follows at the next push or from
  the plane at the start -- never from a machine. Q-485's amendment of
  2026-12-22, items 1 and 2, is reverted; item 3 stays.
- **0098, M18.32 and CONTRIBUTING §12f**: the receiver's vault key and its
  pin go, the machine judged by its proof; no machine listens for updates
  since D-20261230-0028, so the push reaches it over SSH, where q is bound
  to the host key the command line demanded (§3). Written before that ruling: the receiver's
  TLS key becomes an ephemeral key per process, the receiver judged by the
  proof bound to the session instead of a pin or a CA certificate -- which
  an image project could not have (Q-621). §12f's bullet on the receiver
  says what holds now.
- **0065**: unchanged for the vault and the early key; the identity keys
  have their own approval keys, the image's and the verifier's. One gap
  the third review found holds for 0065's vault too: a loader Microsoft
  signed, booted where Microsoft's CA stays in db (beside atomos's keys,
  as on the laptop), can extend PCR 11 and 12 with the values a signed
  atomos UKI would. The identity binds PCR 4 against it; 06-setupseals'
  addendum carries the same for the vault (PCR 4 in its policy, or db
  narrowed to what the machine's option ROMs need).
- **0078**: unchanged; its counter is not in the identity keys' policy (an
  ahead counter would end them for good); the verifier's minimum and a
  re-key answer rollback for them.
- **0066 EX-3b and Q-639 R-117**: EX-3b admits the PCR-policy key because
  it is rotated; the identity approval key is rotated too, by the re-key
  act (§1), on a schedule and at events rather than at every version.
  R-117's device key bound by PolicyAuthorize and made anew after a
  rotation is this one; its clone detection from the clock's history is
  §3's; its optional import of a vendor's EK list for bulk purchases is a
  trust input of the verifier beside the act, never in place of it.
- **0096 and Q-482**: an `enrol` grant may carry a count and an expiry;
  Setup takes only keys with `enrol` alone. No second list: the grants are
  acts of the one register (0379 item 1), and several administrators exist
  only with the plane (D-20261225-0852).
- **M4.64**: the owner authorization set at installation stays; Setup
  persists the SRK while it holds it, so that nothing running needs it. A
  TPM shared with another operating system, whose lockout authorization
  that system holds, is answered item 1.
- **Q-454**: the backup's SSH keys leave the vault: made on the machines,
  kept and sealed like the host key, their public halves bound by the
  proof and named in the admission act (D-20261230-0225; §8).
- **M4.58, Q-132, Q-274** (WireGuard keys derived by the build in the
  vault): the keys are made on the device at every start of its link
  agent (the owner's answer, item 2), kept in memory only;
  `derived.rs`'s WireGuard derivations go, and peers learn each other's
  public halves from the link attestation (§4).
- **0066 R-50, M4.22** (a WireGuard preshared key per pair, through the
  vault): for links between atomos devices the preshared key is derived
  from the link attestation's exporter and the static-static X25519 at
  every attestation and renewed every two minutes (§4), kept in memory
  only; for a peer outside atomos, which runs no link attestation, a key a
  person enters stays -- the block 01-wireguardpsk, held until this record
  and to be re-framed to such peers alone (Q-487).
- **0066, a second TLS profile** (the owner's grant, D-20261224-1337): the
  link profile -- SecP384r1MLKEM1024 and TLS_AES_256_GCM_SHA384 alone,
  `psk_dhe_ke` alone -- is a second named profile of
  `atomos-cryptography`'s policy beside `tls::GROUPS`, for the link
  between two atomos devices alone; 0066 named such a server "a decision
  of its own".
- **0074, a standing exception** (the owner's grant, D-20261224-1337): the
  dual signature of a device's attestation -- by the letter of CONTRIBUTING
  §4 a bare ML-DSA-87 signature beside the TPM's ECDSA -- stands beside the
  TPM exception EX-3 and ends when every admitted device's TPM offers
  ML-DSA attestation keys.
- **CONTRIBUTING §4, "never home-made"** (the owner's grant,
  D-20261224-1337): RFC 9001's packet protection is atomos's own layer
  between `atomos-quic` and OpenSSL, over OpenSSL's primitives, held to RFC
  9001 Appendix A's vectors and differentially to OpenSSL's own QUIC; it
  negotiates nothing.
- **RFC 9000 and RFC 9257, not followed where silence or identity asks
  it**: no Version Negotiation (RFC 9000 §5.2.2, a SHOULD) and no stateless
  reset (§10.3, a MAY), for silence; a PSK shared by the project's devices
  (RFC 9257: NOT RECOMMENDED), with the remedy RFC 9257 §6 itself names --
  identifiers exchanged after the handshake, here the exporter-bound
  evidence.
- **The owner's preference of 2026-12-23 05:30 (D-20261223-0519: WireGuard
  first, the proof inside the tunnel)**: departed from, and said to him.
  That order is what made WireGuard need a peer's key before any proof,
  the cause of all three weaknesses he refused at 08:22. The proof now
  comes first, on the same one port he decided (D-20261223-0809-9), and
  the tunnel follows it within a second.
- **D-20261222-2218** ("the first contact must not need the tunnel"): the
  link attestation is that (answered item 2, T3).
- **Q-499 and D-20261223-0818-2**: the WireGuard key is made at start
  and the identity is the TPM's, but a site link needs one secret of the
  vault, the project's contact key (§1, since 2026-12-24); so where the
  vault does not open the link stays off, as Q-499 says of WireGuard, and
  what needs no secret keeps running (D-20261223-0818-2); the halt when the
  TPM's barrier fails (D-20261223-0809-3) is unchanged.
- **Q-511 F11**: the register's staleness is reported, never a cause to
  cut a link (0379 item 8; §4).
- **`links` (docs/schema, projects.md)**: unchanged in what a person
  writes; both ends behind NAT become possible through a third site of
  the project; the build's check names a link with neither a reachable
  end nor such a site. The firewall's `early` and `early_output` chains
  gain the link attestation's rules beside the port's `notrack`.
- **D-20261223-0809, Q-535, 0082**: no number in this record's formats --
  the act is in the register's form (`atomos-register-act`, signed in
  `atomos-register-admit`; since 2026-12-31 a statement of the one form
  in the namespace `atomos-register/admit`, block onestatement), the policyRefs `atomos-boot-approval` and
  `atomos-image-approval`; the link attestation carries named fields and
  keeps working across a rollout's waves by its rule (§4), with no number
  and no translation of former forms.
- **Q-378** (a router pair shares one link key, the tunnel following the
  master): each member keeps its own key and proof, the peer holds an
  entry for each, and AllowedIPs follow the master -- the standby's entry
  holds none until its attestation after a failover moves them (§4); the
  shared key goes, since no key leaves a device.
- **Q-385** (waves): the link attestation stays complete between every version at
  or above the minimum the newest image carries, held by a CI check; the
  minimum rises only with the last wave, or at once for a security fix
  (§4).
- **0094** (the last version proven and marked good): a peer refuses a
  version below the one this device last proved marked good, never below
  the highest it merely ran, so a rollback to the other A/B slot keeps its
  links (§4).
- **Access peers (`networks[].wireguard.peers`) of atomos devices**: the
  same link attestation with the site's router as the end that answers; their
  build-made keys go with §8's (§4, roaming devices).
- **The firewall's masquerade** on an atomos router that runs a link:
  its source-port range leaves the link's port out (§4).
- **M18.35** (dropped 2026-12-20; Q-511, Q-621): its drop stands -- the
  device directory is Identity's where a plane exists (M6.10), the act on
  the device for image projects; the register's entries are acts, what
  revocation and supersession name, not a directory (0379).
- **0093**: the escrow held to the console's SHA-256 is gone with
  journald's sealing (00-sealoff, the owner's 21:54); the requirement moves
  to atomos's own sealer (03-sealer, the owner's 21:53): a log's
  verification key or anchor is accepted only from an identity just proven
  (§8).
- **M4.27** (its block 45-pcrkeyrotate withdrawn, archreview-r61):
  applies to 0065's key alone, not to the identity approval key.
- **0224, Q-487**: unchanged; outside this decision's scope.
- **M8.20**: unchanged. Its SSH host key part stays: the kept key is
  sealed anew before a change atomos makes to db or dbx
  (D-20261230-0055-8); this record's text of 2026-12-24, which let that
  part go, is void (§1). The identity keys need no resealing at a dbx
  update (the boot path approved in advance by the verifier). Its carriers
  for the vault and the early key: 06-setupseals and 05-dbxappend, in the
  form (b) of 2026-12-23 ("Measured", the lesson).
- **M18.9** (attestation at every renewal, the compliance status, an
  alarm): carried by 47-renewalattest, whose comparison of PCR 7 by value
  is replaced by the verifier's judgement of §3 and §4 (PCR 7 by rule, PCR
  2 and 4 replayed).
- **0280** (atomos Identity): its devices as directory objects -- "the CA
  admits, Identity records (Q-485, Q-486)" -- disagree with this record
  and 0379: an administrator's act admits, the register logs it, the CA
  issues only from a proof, and Identity shows the register; 0280's row is
  amended by a dated pointer. Its other device rows agree: the Unix client
  authenticated by its certificate (RFC 8705), which is the LDevID of §5,
  its key a TPM usage key (§1).
- **0379** (the admission register): §6 builds on it and does not restate
  it; its four eyes for a lift and an infrastructure machine's revoke are
  the owner's D-20261227-1912's one administrator (00-onepermrecord), and
  its "nothing takes effect before it is logged" holds for every act but a
  lock since D-20261230-0015-4 (the coldstart briefs).
- **0080 and A2** (D-20261224-0100: a device with a PIN keeps its links
  down after a power cut until the PIN is typed): replaced by the owner's
  D-20261230-0009 -- no machine has a start PIN (§5); 0080's start PIN goes
  by 03-nostartpin, which writes it into 0080 and 0258.
- **M11.11, M11.18**: unchanged; a guest's admission is its signed
  configuration, its identity derived from its node's proof.
- **M18.4, R-52**: unchanged -- `atomos-tpm` over `tss-esapi` gives
  the TPM operations (01-tpmnv, 00-tpmkeys); whether that binding stays
  bought or becomes atomos's own is dependencyaudit's question under the
  owner's rule of 2026-12-22 20:36, not this record's.
- **Q-273**: amended -- a class device's suffix comes from SHA-256 of its
  EK's public area instead of its machine ID (decided for the owner by the
  coordinator, 2026-12-22); a collision is refused (§6).
- **Q-424, Q-484**: unchanged; this is their mechanism.

## Consequences

- Nothing about a device is trusted that it did not prove at the contact
  in question, the first included; nothing a person compares.
- The adopted `atomos-quic` crate is in the workspace (D-20261224-1338,
  00-quicprovider) with its dependency record; `atomos-openssl` gains the
  symbols and callback trampolines of OpenSSL's interface for the QUIC
  stacks of others, inside its existing exception; `atomos-cryptography`
  gains RFC 9001's packet protection, the link profile and the contact
  key's derivations; the roadmap rows of 00-quicprovider (M4.189, M4.210),
  04-hostkeytpm, 06-pqattestation, 02-linkmodels and 05-linkacceptance
  carry them.
- A class is pushed to like a single machine; `unbuilt-receiver` goes.
- An SSH connection to a device costs the TPM nothing: its host key is
  the kept one (§1). A push costs one proof (on the laptop's discrete TPM
  3.9 s with one usage key certified and signed, about 2.3 s more per
  further key).
- A device's usage keys sign only after its first contact, which approves
  its boot path, and it has no certificate before it. Its SSH serves from
  the installation on, under the kept host key Setup handed back, which
  the command line trusts until the certificate is delivered
  (D-20261230-0225-2), so the first push reaches it.
- An update -- a new UKI, a dbx -- needs no new key and no new
  certificate, the approval for the path it boots being sent at the
  contact that pushes it; a change nobody announced stops the keys until
  the next contact -- the device names the event.
- Each image carries its identity approval; the image build signs it with
  the identity approval key, a key of the vault's. The verifier holds the
  boot approval key: `atomos publish` opens it from the vault as it opens
  the SSH host authority; where the project has a plane, its signer holds
  the one boot approval key instead, moved there by a re-key when the
  plane is added. There is no record key: the register's logged admission
  is the record (§6).
- The project's contact key is one more secret of the project's vault,
  reaching each device in Setup's bundle and re-keyed by an act (§1, §4).
- After a power cut a site's links come back by themselves: no machine
  has a start PIN (D-20261230-0009).
- A new decision is needed to replace a broken TPM class's devices, as for
  any hardware recall; the verifier names them.

## Answered by the owner and the coordinator (2026-12-22, evening, and after)

1. **The test laptop's Secure Boot keys: yes** -- the project's keys beside
   Microsoft's, enrolled by Setup once it exists, under the coordinator's
   firm condition and in this order: the test signing key sealed to
   PCR 7 by value (measured above) is retired first, its trust root
   replaced; BitLocker's recovery key is in the owner's hand; Setup enrols
   in setup mode; reboot; the proof (the laptop brief, 47-laptopfirst). No
   recovery copy and no weaker second seal of the test key: the enrolment
   comes after its written retirement, or earlier only with the owner's
   word (the coordinator, 23:00, from the owner's 22:02) -- given since:
   the test key's end is the coordinator's, with the Secure Boot day
   (named for the evening of 2027-01-01, D-20261229-1348-9) or on
   2027-01-02 (D-20261229-0241); a new release key may simply be made (the
   owner, 23:01); the real release key is never bound to PCR 7 by value
   alone (00-releasedeploy, 02-compareandsign). The proof condition of
   22:54 -- "the release key still opens after the change, or its recovery
   proven" -- is answered by 23:00: the test key is retired first, not
   kept. `db` is composed as Q-323 as amended 2026-12-22 22:54 says, with
   Windows declared on the laptop -- the one machine where atomos runs
   beside Windows, for tests alone (D-20261227-1526-34). Its TPM is shared
   with Windows, whose lockout authorization is set: on a TPM shared with
   another system Setup sets no authorization, reuses the SRK that system
   persisted, and marks the act as shared (`TPM2_ClockSet` stays open
   there, clone detection weaker).
2. **WireGuard keys made on the device: yes**, on the owner's condition of
   2026-12-22 22:18 (D-20261222-2218): clean, no manual work -- "if one
   can't be met, back to Nick". He requires three things, each held by a
   test:
   - **T1: once both ends have been in contact, the link comes up by
     itself** -- the link attestation runs on the link's port with nothing
     known beforehand but the configuration's name and address (§4).
     Where the project has a plane, a new device's act counts once logged,
     so a device that meets a cut-off site for the first time waits, and
     is told why (0379 item 6). Shown: the peering lab's T1, the one-port
     lab's case 1 and both ends reinstalled together, contactway's case 1
     and 1b; built and held by
     47-wireguardkeyproof (M18.51, a two-site QEMU test with its breaker)
     and 05-linkacceptance.
   - **T2: a reinstalled or replaced device changes its peers' record by
     itself** (0379's Consequences call it the owner's "condition 3") -- a
     reinstallation's new act supersedes by the TPM's clock, a replacement
     is taken once the old TPM's revoke is logged, which the new device
     hands over (§6). Shown: the peering lab's T2a, T2b and T2c, the
     one-port lab's hub reinstalled and replaced; built and held by
     47-machinereplace and 05-linkacceptance.
   - **T3: the first contact needs no tunnel** -- the link attestation
     comes before any WireGuard entry exists (§4). Shown: the peering
     lab's T3a (no route to the tunnel's addresses before the proof) and
     the one-port lab's "before"; held by 05-linkacceptance.

   **One port** (the owner, 2026-12-23 08:09): WireGuard's, which also
   carries the link attestation, told apart by the kernel by QUIC's fixed
   bit. His refusal of 08:22 (three weaknesses; a proper solution, no hand
   work, the greatest comfort, 802.1X considered) is answered by §4: the
   link attestation comes before WireGuard, so nothing has to be known
   beforehand, nothing waits for a push, a version or a medium, and there
   is no doorbell. **The judgement:** no judgement of the coordinator's on
   these three is written beyond the study's own words -- "met by §1, §4
   and §6 in every case" (admissionredesign) -- which this record keeps:
   the three are met, with the residuals below, each the owner's own
   decision or a property no design removes; T1's and T2's "by itself"
   holds where the register's majority is reachable (0379, Consequences,
   and item 6). What remains,
   said where it is:
   - **A3** (D-20261224-0100-2): a network that blocks UDP passes no link;
     it is reported, and no other transport is supported in 1.0.
   - **A4** (D-20261224-0107): a copied WireGuard key is usable at most
     five minutes, and only to one who also controls the device's path;
     while the copier is root, only revocation answers it; after it,
     nothing from any address no attestation proved, and from a proven one
     the key alone stamps until the copied end makes a new key.
   - **A2** (D-20261224-0100: a device with a PIN keeps its links down
     after a power cut until the PIN is typed) is **withdrawn**: the
     owner's D-20261230-0009 took the start PIN away, so no device keeps
     its links down for a PIN (§5).
   - **What a holder of the contact key gains** (§4): no identity; the
     reading of Initials, the reach of the code before a proof, a place in
     the middle at TLS where the starter's evidence is shown, and the end
     of silence towards it until the next re-key.
   - **The sites of one project are linkable** by an observer of several,
     by their shared QUIC version (§4).
   - **Revocation, as decision 0379 words it**: a relying party that hears
     from nobody learns nothing until it does; at a site cut off from the
     majority "no device is admitted and nothing is locked, unlocked,
     revoked or wiped until the link returns" (D-20261225-0437) -- with
     D-20261230-0015-4's change, a lock and a device's revoke now act
     there at once -- and "a device locked elsewhere keeps its port and its
     certificate renewals there meanwhile"; an end that is a site's only
     path decides what that site hears.
   - **Two ends with no reachable end and no third site** cannot be linked
     by any design; the build refuses such a link (§4).
3. **A class device's name from its EK: yes** (Q-273 amended; §2, §6).
4. **The scope: atomos devices**; phones, printers (Q-487) and scanners
   (0224) keep a person's confirmation.
