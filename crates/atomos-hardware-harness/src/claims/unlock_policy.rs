// SPDX-License-Identifier: Apache-2.0

//! `unlock-policy`: the machine's TPM opens a sealed object by the signed
//! policies atomos seals with, and refuses every approval it must refuse --
//! the TPM's half of claim L3 of research ms-own-keys (section 6.2), which
//! Q-489 as amended on 2026-12-20 waits for on real firmware (roadmap
//! M9.67).
//!
//! **The seals** are decision 0065's: PCR 11, the image, through a signed
//! approval, and PCR 7, the Secure Boot state, and PCR 12, what configures
//! the kernel from outside the image, by their values -- the session
//! systemd 257 runs to open a credential, `TPM2_PolicyPCR` of PCR 11,
//! `TPM2_PolicyAuthorize`, then `TPM2_PolicyPCR` of PCR 7 and 12, each
//! PCR as it is now. Two forms of it:
//! - *one seal per admitted signer* (0065 as amended on 2026-12-20):
//!   authorised by the signer's own policy key under the empty reference,
//!   opened by that key's signed approval of PCR 11, as a `.pcrsig` opens
//!   it;
//! - *one seal for every signer, admitted by delegation* (47-planesigner1's
//!   detours addendum of 2026-12-23): authorised by the administrators' key
//!   under the reference [`REFERENCE`], opened by a signer's approval of
//!   PCR 11 and the administrators' approval of that signer's
//!   authorisation -- a second signer is a second signature, never a
//!   second seal.
//!
//! **Left out**: the addendum's floor term, `PolicyNV` over the minimum
//! version in the signed approval, and its epoch term, `PolicyNV` over a
//! signer-epoch index between the two authorisations. Both read an index
//! of the TPM's non-volatile memory that would have to be defined and
//! written first, which the claim must never do on a machine it borrows;
//! they are 47-planesigner1's to prove on swtpm.
//!
//! **The keys** are the TPM's own: RSA-2048 signing keys with RSASSA over
//! SHA-256, the one scheme systemd 257 hands `PolicyAuthorize` (Q-202), made
//! in the null hierarchy as a Management Plane makes its key in its TPM
//! (ms-own-keys, section 3.3); each signs the approvals asked of it and is
//! flushed. A signature is checked as systemd checks one: the key's public
//! half loaded alone into the owner hierarchy, `TPM2_VerifySignature`, its
//! ticket handed to `TPM2_PolicyAuthorize`.
//!
//! **The attempts** ([`attempts`]): each opening the design grants, and
//! each breaker it must refuse -- another key's approval, an approval of
//! another image's PCR 11, a signer the administrators never delegated to,
//! the administrators' own approval of PCR 11 under the empty reference
//! (the shape of a `.pcrsig`, which must never open a delegated seal), an
//! approval offered under a reference it was not signed for, and a seal
//! made under another PCR 7 -- the one an image of another Secure Boot
//! state meets. Each is held to the command and the error number that
//! refuse it. After every
//! step the TPM's policy digest is held to the one reckoner of policy
//! digests (`atomos_cryptography::tpm_policy`) -- what a build computes
//! offline -- works out, and the TPM's Names to the ones worked out from
//! the keys' public areas.
//!
//! **What it leaves**: nothing. Every object is in the null hierarchy or a
//! public key, flushed once used; nothing is written to the TPM's
//! non-volatile memory or extended into a PCR; every object carries `noDA`,
//! and the dictionary-attack counter is read before and after and must not
//! have moved -- the test laptop's TPM is Windows' too.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use atomos_cryptography::tpm_policy::{self, Pcr};
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use crate::command::Settings;
use crate::machine::Machine;
use crate::tpm::commands::Created;
use crate::tpm::commands::{
    self, LOCKOUT_COUNTER, NULL_HIERARCHY, OWNER, create, create_primary, flushed, load,
    load_external, policy_authorise, policy_digest, policy_pcr, policy_session, property, sign,
    unseal, verify_signature,
};
use crate::tpm::{DEVICE, Error, error_number};

/// The claim's word.
pub const CLAIM: &str = "unlock-policy";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 5] = ["M9.67", "Q-489", "0065", "Q-202", "0263"];

/// The PCR a seal binds through a signed approval: the image.
pub const SIGNED: [Pcr; 1] = [Pcr::KERNEL_BOOT];

/// The PCRs a seal binds by their values: the Secure Boot state, and what
/// configures the kernel from outside the image.
pub const BY_VALUE: [Pcr; 2] = [Pcr::SECURE_BOOT, Pcr::KERNEL_CONFIG];

/// Every PCR the claim reads.
pub const BOUND: [Pcr; 3] = [Pcr::SECURE_BOOT, Pcr::KERNEL_BOOT, Pcr::KERNEL_CONFIG];

/// The reference a delegated seal is authorised under: fixed and never
/// empty, so that no approval a `.pcrsig` carries opens it (47-planesigner1's
/// detours addendum, "the floor needs a dedicated policyRef").
pub const REFERENCE: &[u8] = b"atomos-floor";

/// The size of every policy key: RSA-2048, which every TPM loads and
/// systemd 257 requires (Q-202).
const POLICY_KEY_BITS: u16 = 2048;

/// Where the kernel says a PCR's value in the SHA-256 bank.
fn pcr_file(pcr: Pcr) -> String {
    format!("/sys/class/tpm/tpm0/pcr-sha256/{}", pcr.index())
}

/// A key the claim makes in the TPM, by its part in the design.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Signer {
    /// An admitted signer's policy key for this machine, `K(s,m)`.
    Admitted,
    /// A key no seal and no delegation names.
    Stranger,
    /// The administrators' policy key for this machine, `A(m)`.
    Administrators,
}

impl Signer {
    /// What tells its key from the others' in the hierarchy's seed.
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Admitted => b"atomos unlock-policy admitted signer",
            Self::Stranger => b"atomos unlock-policy stranger",
            Self::Administrators => b"atomos unlock-policy administrators",
        }
    }

    /// Its name in the evidence.
    const fn word(self) -> &'static str {
        match self {
            Self::Admitted => "the admitted signer",
            Self::Stranger => "a stranger",
            Self::Administrators => "the administrators",
        }
    }
}

/// A seal the claim makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Seal {
    /// Authorised by the admitted signer's key under the empty reference.
    PerSigner,
    /// Authorised by the administrators' key under [`REFERENCE`].
    Delegated,
    /// [`Seal::PerSigner`] made under a PCR 7 with every bit turned: what a
    /// machine sealed under another Secure Boot state holds.
    AnotherSecureBootState,
}

/// What a policy approves, in a step of an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Approved {
    /// PCR 11 as it is now.
    Current,
    /// PCR 11 of another image.
    Stale,
    /// The admitted signer's authorisation under the empty reference.
    Delegation,
}

/// One `PolicyAuthorize` of an attempt: who signed which approval under
/// which reference, and under which reference it is offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    /// The key that signed it.
    pub signer: Signer,
    /// What it approves.
    pub approved: Approved,
    /// The reference it was signed under.
    pub signed: &'static [u8],
    /// The reference it is offered under.
    pub offered: &'static [u8],
}

/// How the design has an attempt end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ends {
    /// The seal opens.
    Opened,
    /// The command named refuses it with the format-1 error number named:
    /// the check the design rests on (TPM 2.0 Library, part 3), so that a
    /// refusal by another command or for another error -- a size, a handle,
    /// a session the claim sent wrong -- proves nothing of the policy.
    RefusedBy(&'static str, u32),
}

/// An attempt to open a seal, and how the design has it end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attempt {
    /// What it is, as the evidence says it.
    pub what: &'static str,
    /// The seal it tries.
    pub seal: Seal,
    /// Its `PolicyAuthorize` steps after the `PolicyPCR`.
    pub steps: Vec<Step>,
    /// How it ends.
    pub ends: Ends,
}

impl Attempt {
    /// Whether it must open.
    #[must_use]
    pub const fn opens(&self) -> bool {
        matches!(self.ends, Ends::Opened)
    }
}

/// The command whose check refuses a ticket, an approved policy or a key the
/// session does not hold.
const AUTHORISE: &str = "TPM2_PolicyAuthorize";
/// The command whose check refuses a session whose digest is not the
/// object's policy.
const UNSEAL: &str = "TPM2_Unseal";

/// `TPM_RC_VALUE`'s number: an approved policy that is not the session's,
/// or a ticket that is not of the approval and reference offered.
const VALUE: u32 = 0x004;

/// `TPM_RC_POLICY_FAIL`'s number: a session whose digest is not the
/// object's policy.
const POLICY_FAIL: u32 = 0x01d;

/// A step's signature made and offered under the same reference.
const fn honest(signer: Signer, approved: Approved, reference: &'static [u8]) -> Step {
    Step {
        signer,
        approved,
        signed: reference,
        offered: reference,
    }
}

/// Every attempt the claim makes, the two openings first.
#[must_use]
pub fn attempts() -> Vec<Attempt> {
    let admitted = honest(Signer::Admitted, Approved::Current, b"");
    let delegated = honest(Signer::Administrators, Approved::Delegation, REFERENCE);
    vec![
        Attempt {
            what: "the admitted signer's approval opens its own seal",
            seal: Seal::PerSigner,
            steps: vec![admitted],
            ends: Ends::Opened,
        },
        Attempt {
            what: "the admitted signer's approval, delegated by the administrators, opens the delegated seal",
            seal: Seal::Delegated,
            steps: vec![admitted, delegated],
            ends: Ends::Opened,
        },
        Attempt {
            what: "a stranger's approval opens no signer's seal",
            seal: Seal::PerSigner,
            steps: vec![honest(Signer::Stranger, Approved::Current, b"")],
            ends: Ends::RefusedBy(UNSEAL, POLICY_FAIL),
        },
        Attempt {
            what: "an approval of another image's PCR 11 opens no signer's seal",
            seal: Seal::PerSigner,
            steps: vec![honest(Signer::Admitted, Approved::Stale, b"")],
            ends: Ends::RefusedBy(AUTHORISE, VALUE),
        },
        Attempt {
            what: "a signer the administrators never delegated to opens no delegated seal",
            seal: Seal::Delegated,
            steps: vec![honest(Signer::Stranger, Approved::Current, b""), delegated],
            ends: Ends::RefusedBy(AUTHORISE, VALUE),
        },
        Attempt {
            what: "the administrators' own approval of PCR 11 under the empty reference, a .pcrsig's shape, opens no delegated seal",
            seal: Seal::Delegated,
            steps: vec![honest(Signer::Administrators, Approved::Current, b"")],
            ends: Ends::RefusedBy(UNSEAL, POLICY_FAIL),
        },
        Attempt {
            what: "an approval offered under a reference it was not signed for opens no delegated seal",
            seal: Seal::Delegated,
            steps: vec![Step {
                signer: Signer::Administrators,
                approved: Approved::Current,
                signed: b"",
                offered: REFERENCE,
            }],
            ends: Ends::RefusedBy(AUTHORISE, VALUE),
        },
        Attempt {
            what: "a delegated signer's approval of another image's PCR 11 opens no delegated seal",
            seal: Seal::Delegated,
            steps: vec![honest(Signer::Admitted, Approved::Stale, b""), delegated],
            ends: Ends::RefusedBy(AUTHORISE, VALUE),
        },
        Attempt {
            what: "the admitted signer's approval opens no seal made under another PCR 7",
            seal: Seal::AnotherSecureBootState,
            steps: vec![admitted],
            ends: Ends::RefusedBy(UNSEAL, POLICY_FAIL),
        },
    ]
}

/// How an attempt ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// The seal opened, to what was sealed or not.
    Opened {
        /// Whether it gave what was sealed.
        right: bool,
    },
    /// A command refused it.
    Refused {
        /// The command.
        command: &'static str,
        /// `TPM_RC`.
        code: u32,
    },
    /// The PCRs the kernel reads are not those the TPM's `PolicyPCR` took:
    /// the attempt says nothing.
    Unbound,
}

/// What an attempt found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tried {
    /// How it ended.
    pub outcome: Outcome,
    /// Each step whose digest the TPM worked out otherwise than the
    /// arithmetic here, by the step's index.
    pub differing: Vec<usize>,
    /// How long it took, from the session's start to its end.
    pub took: Duration,
}

/// What the claim found of the TPM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Found {
    /// Each attempt with what it found.
    pub tried: Vec<(Attempt, Tried)>,
    /// The keys whose Name the TPM gave otherwise than their public area's.
    pub misnamed: Vec<Signer>,
    /// The slowest of the keys' making.
    pub slowest_key: Duration,
    /// The dictionary-attack counter before and after.
    pub lockout: (u32, u32),
}

/// A key made, its public area and the Name the TPM gave it, and the
/// signatures asked of it.
#[derive(Debug, Clone)]
struct Key {
    public: Vec<u8>,
    name: Vec<u8>,
    signatures: BTreeMap<(Approved, &'static [u8]), Vec<u8>>,
}

impl Key {
    /// Its signature of `approved` under `reference`. [`made`] signs every
    /// pair a step of [`attempts`] names of the key ([`asked_of`]), so a
    /// step finds its own; a pair never signed is offered as no signature,
    /// which the TPM refuses.
    fn signature(&self, approved: Approved, reference: &'static [u8]) -> &[u8] {
        self.signatures
            .get(&(approved, reference))
            .map_or(&[][..], Vec::as_slice)
    }
}

/// What the attempts ask `signer` to sign: each pair of an approval and the
/// reference it is signed under, once.
fn asked_of(signer: Signer) -> Vec<(Approved, &'static [u8])> {
    let mut asked: Vec<(Approved, &'static [u8])> = attempts()
        .iter()
        .flat_map(|attempt| attempt.steps.clone())
        .filter(|step| step.signer == signer)
        .map(|step| (step.approved, step.signed))
        .collect();
    asked.sort_unstable();
    asked.dedup();
    asked
}

/// The TPM the claim works on, and what it has loaded there: flushed at
/// the end whatever happened before.
struct Lab<'d, D: Read + Write + ?Sized> {
    device: &'d mut D,
    loaded: Vec<u32>,
}

impl<D: Read + Write + ?Sized> Lab<'_, D> {
    /// `handle`, loaded, to be flushed.
    fn holding(&mut self, handle: u32) -> u32 {
        self.loaded.push(handle);
        handle
    }

    /// `handle` flushed now.
    fn flush(&mut self, handle: u32) -> Result<(), Error> {
        self.loaded.retain(|loaded| *loaded != handle);
        flushed(self.device, handle)
    }

    /// Everything still loaded flushed, the last first; what the TPM
    /// refuses here is already gone.
    fn cleared(mut self) {
        while let Some(handle) = self.loaded.pop() {
            // The claim's verdict is made; a handle the TPM no longer has
            // changes nothing of it.
            let _ = flushed(self.device, handle);
        }
    }
}

/// The digests the attempts approve, and the PCRs the seals take by value.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Approvals {
    /// `PolicyPCR` of PCR 11 as it is: what a build signs
    /// (`atomos_image::pcr::policy`).
    current: [u8; 32],
    /// `PolicyPCR` of PCR 11 of another image.
    stale: [u8; 32],
    /// The admitted signer's authorisation under the empty reference.
    delegation: [u8; 32],
    /// PCR 7 and PCR 12 as they are.
    by_value: BTreeMap<Pcr, [u8; 32]>,
    /// PCR 7 of another Secure Boot state, PCR 12 as it is.
    another_secure_boot_state: BTreeMap<Pcr, [u8; 32]>,
}

/// `values` of the PCRs `pcrs` alone, the one `turned` names with every bit
/// turned: another image's PCR 11, another Secure Boot state's PCR 7, a
/// value no measurement gives the same.
fn chosen(
    values: &BTreeMap<Pcr, [u8; 32]>,
    pcrs: &[Pcr],
    turned: Option<Pcr>,
) -> BTreeMap<Pcr, [u8; 32]> {
    values
        .iter()
        .filter(|(pcr, _)| pcrs.contains(pcr))
        .map(|(&pcr, value)| {
            (
                pcr,
                if turned == Some(pcr) {
                    value.map(|byte| !byte)
                } else {
                    *value
                },
            )
        })
        .collect()
}

impl Approvals {
    /// The digests of the PCRs `values`, the admitted signer named
    /// `admitted`.
    fn of(values: &BTreeMap<Pcr, [u8; 32]>, admitted: &[u8]) -> Self {
        Self {
            current: tpm_policy::pcr(&[0; 32], &chosen(values, &SIGNED, None)),
            stale: tpm_policy::pcr(&[0; 32], &chosen(values, &SIGNED, Some(Pcr::KERNEL_BOOT))),
            delegation: tpm_policy::authorise(admitted, b""),
            by_value: chosen(values, &BY_VALUE, None),
            another_secure_boot_state: chosen(values, &BY_VALUE, Some(Pcr::SECURE_BOOT)),
        }
    }

    /// The digest of `approved`.
    const fn digest(&self, approved: Approved) -> [u8; 32] {
        match approved {
            Approved::Current => self.current,
            Approved::Stale => self.stale,
            Approved::Delegation => self.delegation,
        }
    }
}

/// The key of `signer` made in the null hierarchy, the approvals `asked`
/// of it signed, and flushed; how long its making took.
fn made<D: Read + Write + ?Sized>(
    lab: &mut Lab<'_, D>,
    signer: Signer,
    approvals: &Approvals,
) -> Result<(Key, Duration), Error> {
    let started = Instant::now();
    let object = create_primary(
        lab.device,
        NULL_HIERARCHY,
        &commands::signing_key(POLICY_KEY_BITS, signer.label()),
    )?;
    let took = started.elapsed();
    lab.holding(object.handle);
    let mut signatures = BTreeMap::new();
    for (approved, reference) in asked_of(signer) {
        let digest = tpm_policy::approval(&approvals.digest(approved), reference);
        signatures.insert(
            (approved, reference),
            sign(lab.device, object.handle, &digest)?,
        );
    }
    lab.flush(object.handle)?;
    Ok((
        Key {
            public: object.public,
            name: object.name,
            signatures,
        },
        took,
    ))
}

/// The seals made, each to be loaded under `storage` for its attempt, so
/// that no more than three objects are ever loaded at once.
struct Seals {
    /// The storage key they were made under, loaded.
    storage: u32,
    /// [`Seal::PerSigner`] as `TPM2_Create` gave it.
    per_signer: Created,
    /// [`Seal::Delegated`].
    delegated: Created,
    /// [`Seal::AnotherSecureBootState`].
    another_secure_boot_state: Created,
}

impl Seals {
    /// `seal` as it was made.
    const fn of(&self, seal: Seal) -> &Created {
        match seal {
            Seal::PerSigner => &self.per_signer,
            Seal::Delegated => &self.delegated,
            Seal::AnotherSecureBootState => &self.another_secure_boot_state,
        }
    }
}

/// `attempt` tried on its seal of `seals`, in 0065's order: `PolicyPCR` of
/// PCR 11, each `PolicyAuthorize`, `PolicyPCR` of PCR 7 and 12, `Unseal`.
fn tried<D: Read + Write + ?Sized>(
    lab: &mut Lab<'_, D>,
    attempt: &Attempt,
    seals: &Seals,
    keys: &Keys,
    approvals: &Approvals,
    sealing: &Sealing,
) -> Result<Tried, Error> {
    let started = Instant::now();
    let loaded = load(lab.device, seals.storage, seals.of(attempt.seal))?;
    let item = lab.holding(loaded.handle);
    let started_session = policy_session(lab.device, &sealing.nonce)?;
    let session = lab.holding(started_session);
    policy_pcr(lab.device, session, &tpm_policy::selection(SIGNED))?;
    let mut differing = Vec::new();
    let outcome = if policy_digest(lab.device, session)? == approvals.current {
        let mut refused = None;
        let mut authorised = approvals.current;
        for (index, step) in attempt.steps.iter().enumerate() {
            let key = keys.of(step.signer);
            let digest = approvals.digest(step.approved);
            let checker = load_external(lab.device, &key.public, OWNER)?;
            lab.holding(checker.handle);
            let ticket = verify_signature(
                lab.device,
                checker.handle,
                &tpm_policy::approval(&digest, step.signed),
                key.signature(step.approved, step.signed),
            );
            lab.flush(checker.handle)?;
            let answered = ticket.and_then(|ticket| {
                policy_authorise(
                    lab.device,
                    session,
                    &digest,
                    step.offered,
                    &key.name,
                    &ticket,
                )
            });
            match answered {
                Ok(()) => {}
                Err(Error::Refused { command, code }) => {
                    refused = Some(Outcome::Refused { command, code });
                    break;
                }
                Err(error) => return Err(error),
            }
            authorised = tpm_policy::authorise(&key.name, step.offered);
            if policy_digest(lab.device, session)? != authorised {
                differing.push(index);
            }
        }
        match refused {
            Some(refused) => refused,
            None => opened(lab, item, session, &authorised, approvals, sealing)?,
        }
    } else {
        Outcome::Unbound
    };
    lab.flush(session)?;
    lab.flush(item)?;
    Ok(Tried {
        outcome,
        differing,
        took: started.elapsed(),
    })
}

/// The session `session`, authorised to `authorised`, bound to PCR 7 and
/// 12 by their values and asked to open `item`.
fn opened<D: Read + Write + ?Sized>(
    lab: &mut Lab<'_, D>,
    item: u32,
    session: u32,
    authorised: &[u8; 32],
    approvals: &Approvals,
    sealing: &Sealing,
) -> Result<Outcome, Error> {
    policy_pcr(lab.device, session, &tpm_policy::selection(BY_VALUE))?;
    if policy_digest(lab.device, session)? != tpm_policy::pcr(authorised, &approvals.by_value) {
        return Ok(Outcome::Unbound);
    }
    match unseal(lab.device, item, session) {
        Ok(data) => Ok(Outcome::Opened {
            right: data == sealing.secret,
        }),
        Err(Error::Refused { command, code }) => Ok(Outcome::Refused { command, code }),
        Err(error) => Err(error),
    }
}

/// The three keys made.
#[derive(Debug, Clone)]
struct Keys {
    admitted: Key,
    stranger: Key,
    administrators: Key,
}

impl Keys {
    /// The key of `signer`.
    const fn of(&self, signer: Signer) -> &Key {
        match signer {
            Signer::Admitted => &self.admitted,
            Signer::Stranger => &self.stranger,
            Signer::Administrators => &self.administrators,
        }
    }
}

/// What a run seals and starts its sessions with. Its `Debug` leaves what
/// it seals out.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Sealing {
    /// The nonce every policy session starts with.
    pub nonce: [u8; 32],
    /// What both seals hold.
    pub secret: [u8; 32],
}

impl std::fmt::Debug for Sealing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Sealing")
            .field("nonce", &self.nonce)
            .finish_non_exhaustive()
    }
}

impl Sealing {
    /// The same every run: a policy session without an HMAC or a salt
    /// takes its nonce as the caller's freshness alone, and what is sealed
    /// is no secret -- the claim asks whether the TPM gives it back, never
    /// keeps anything.
    #[must_use]
    pub const fn fixed() -> Self {
        Self {
            nonce: *b"atomos unlock-policy, the nonce.",
            secret: *b"atomos unlock-policy, the sealed",
        }
    }
}

/// The claim's work on `lab`: the keys, the seals, the attempts.
fn found<D: Read + Write + ?Sized>(
    lab: &mut Lab<'_, D>,
    values: &BTreeMap<Pcr, [u8; 32]>,
    sealing: &Sealing,
) -> Result<Found, Error> {
    let before = property(lab.device, LOCKOUT_COUNTER)?;
    // The admitted signer's key first: the administrators' delegation
    // names it.
    let unnamed = Approvals::of(values, &[]);
    let (admitted, first) = made(lab, Signer::Admitted, &unnamed)?;
    let approvals = Approvals::of(values, &admitted.name);
    let (stranger, second) = made(lab, Signer::Stranger, &approvals)?;
    let (administrators, third) = made(lab, Signer::Administrators, &approvals)?;
    let keys = Keys {
        admitted,
        stranger,
        administrators,
    };
    let mut misnamed = Vec::new();
    for signer in [Signer::Admitted, Signer::Stranger, Signer::Administrators] {
        let key = keys.of(signer);
        if commands::name(&key.public) != key.name {
            misnamed.push(signer);
        }
    }
    let storage = create_primary(lab.device, NULL_HIERARCHY, &commands::storage_key())?;
    lab.holding(storage.handle);
    let per_signer = tpm_policy::authorise(&keys.admitted.name, b"");
    let delegated = tpm_policy::authorise(&keys.administrators.name, REFERENCE);
    let mut made = |authorised: &[u8; 32], by_value: &BTreeMap<Pcr, [u8; 32]>| {
        let policy = tpm_policy::pcr(authorised, by_value);
        create(
            lab.device,
            storage.handle,
            &commands::sealed_object(&policy),
            &sealing.secret,
        )
    };
    let seals = Seals {
        storage: storage.handle,
        per_signer: made(&per_signer, &approvals.by_value)?,
        delegated: made(&delegated, &approvals.by_value)?,
        another_secure_boot_state: made(&per_signer, &approvals.another_secure_boot_state)?,
    };
    let mut tried_all = Vec::new();
    for attempt in attempts() {
        let found = tried(lab, &attempt, &seals, &keys, &approvals, sealing)?;
        tried_all.push((attempt, found));
    }
    lab.flush(storage.handle)?;
    let after = property(lab.device, LOCKOUT_COUNTER)?;
    Ok(Found {
        tried: tried_all,
        misnamed,
        slowest_key: first.max(second).max(third),
        lockout: (before, after),
    })
}

/// A duration in whole milliseconds.
fn milliseconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

/// A count as a measure's value.
fn counted(count: usize) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

/// How `outcome` of `attempt` is said, and whether it fails the claim: an
/// opening the design grants giving what was sealed, and a breaker refused
/// by the command whose check the design rests on, alone do not.
fn outcome_said(attempt: &Attempt, outcome: &Outcome) -> (String, bool) {
    match (outcome, attempt.ends) {
        (Outcome::Opened { right: true }, Ends::Opened) => ("opened, as it must".to_owned(), false),
        (Outcome::Opened { right: false }, Ends::Opened) => (
            "opened to something other than what was sealed".to_owned(),
            true,
        ),
        (Outcome::Opened { .. }, Ends::RefusedBy(..)) => {
            ("OPENED, which the design forbids".to_owned(), true)
        }
        (Outcome::Refused { command, code }, Ends::Opened) => (
            format!("REFUSED by {command} with code {code:#x}, which the design grants"),
            true,
        ),
        (Outcome::Refused { command, code }, Ends::RefusedBy(by, number))
            if by == *command && error_number(*code) == Some(number) =>
        {
            (
                format!("refused by {command} with code {code:#x}, as it must"),
                false,
            )
        }
        (Outcome::Refused { command, code }, Ends::RefusedBy(by, number)) => (
            format!(
                "REFUSED by {command} with code {code:#x}, where the design has {by} refuse it with error {number:#x}: refused for another reason than the policy's"
            ),
            true,
        ),
        (Outcome::Unbound, _) => (
            "not tried: the TPM's PolicyPCR digest is not that of the PCR values the kernel reads"
                .to_owned(),
            false,
        ),
    }
}

/// The record of what the claim found.
#[must_use]
pub fn judged(found: &Found) -> Conclusion {
    let mut evidence = Vec::new();
    let mut failed = false;
    let mut unbound = false;
    let mut opened = 0;
    let mut refused = 0;
    for (attempt, tried) in &found.tried {
        let (said, fails) = outcome_said(attempt, &tried.outcome);
        failed |= fails;
        match tried.outcome {
            Outcome::Opened { .. } => opened += 1,
            Outcome::Refused { .. } => refused += 1,
            Outcome::Unbound => unbound = true,
        }
        evidence.push(format!("{}: {said}", attempt.what));
        if !tried.differing.is_empty() {
            failed = true;
            evidence.push(format!(
                "{}: the TPM's policy digest after step {:?} is not the one a build works out offline",
                attempt.what, tried.differing
            ));
        }
    }
    for signer in &found.misnamed {
        failed = true;
        evidence.push(format!(
            "the TPM names the key of {} otherwise than its public area's SHA-256",
            signer.word()
        ));
    }
    let (before, after) = found.lockout;
    if before == after {
        evidence.push(format!(
            "the dictionary-attack counter stayed at {before}: nothing the claim did counted towards the lockout"
        ));
    } else {
        failed = true;
        evidence.push(format!(
            "the dictionary-attack counter moved from {before} to {after}"
        ));
    }
    let verdict = if failed {
        Verdict::Failed
    } else if unbound {
        Verdict::Invalid
    } else {
        Verdict::Held
    };
    let took = |opening: Seal| {
        found
            .tried
            .iter()
            .find(|(attempt, _)| attempt.opens() && attempt.seal == opening)
            .map_or(0, |(_, tried)| milliseconds(tried.took))
    };
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: vec![
            Measure::new(
                "delegated-unseal",
                took(Seal::Delegated),
                Unit::Milliseconds,
            ),
            Measure::new(
                "per-signer-unseal",
                took(Seal::PerSigner),
                Unit::Milliseconds,
            ),
            Measure::new(
                "slowest-key",
                milliseconds(found.slowest_key),
                Unit::Milliseconds,
            ),
            Measure::new("opened", counted(opened), Unit::Count),
            Measure::new("refused", counted(refused), Unit::Count),
            Measure::new("lockout-counter", i64::from(before), Unit::Count),
        ],
        evidence,
    }
}

/// The claim asked of the TPM `device`, whose PCRs the kernel reads as
/// `values`, with `sealing`.
#[must_use]
pub fn asked(
    device: &mut (impl Read + Write + ?Sized),
    values: &BTreeMap<Pcr, [u8; 32]>,
    sealing: &Sealing,
) -> Conclusion {
    let mut lab = Lab {
        device,
        loaded: Vec::new(),
    };
    let found = found(&mut lab, values, sealing);
    lab.cleared();
    match found {
        Ok(found) => judged(&found),
        Err(error) => unanswered(
            match error {
                Error::Refused { .. } => Verdict::Failed,
                _ => Verdict::Invalid,
            },
            format!(
                "the TPM was not asked to the end: {}",
                atomos_error::said(&error)
            ),
        ),
    }
}

/// A record of no attempt, with `verdict` and why.
fn unanswered(verdict: Verdict, why: String) -> Conclusion {
    Conclusion {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict,
        measures: vec![Measure::new("delegated-unseal", 0, Unit::Milliseconds)],
        evidence: vec![why],
    }
}

/// The PCRs of [`BOUND`] as the kernel reads them on `machine`.
fn bound(machine: &Machine) -> Result<BTreeMap<Pcr, [u8; 32]>, Conclusion> {
    BOUND
        .iter()
        .map(|&pcr| {
            let text = machine.text(&pcr_file(pcr)).map_err(|error| {
                unanswered(
                    Verdict::Unmet,
                    format!("no PCR to bind: {}", atomos_error::said(&error)),
                )
            })?;
            let value: [u8; 32] =
                atomos_hexadecimal::decode_either_case(text.trim()).map_err(|_| {
                    unanswered(
                        Verdict::Invalid,
                        format!(
                            "{} holds no SHA-256 value: {:?}",
                            pcr_file(pcr),
                            text.trim()
                        ),
                    )
                })?;
            Ok((pcr, value))
        })
        .collect()
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, _settings: &Settings) -> Conclusion {
    let values = match bound(machine) {
        Ok(values) => values,
        Err(record) => return record,
    };
    let mut device = match crate::tpm::open(&machine.path(DEVICE)) {
        Ok(device) => device,
        Err(error) => {
            return unanswered(
                Verdict::Unmet,
                format!("no TPM to ask at {DEVICE}: {}", atomos_error::said(&error)),
            );
        }
    };
    asked(&mut *device, &values, &Sealing::fixed())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use atomos_cryptography::tpm_policy::Pcr;
    use atomos_test_record::{Conclusion, Verdict};

    use super::{
        Attempt, BOUND, CLAIM, Found, Outcome, Sealing, Signer, Tried, asked, attempts, judged,
        pcr_file, run,
    };
    use crate::command::Settings;
    use crate::machine::Machine;
    use crate::tpm::tests::simulated::{self, Misbehaviour, Simulated};

    /// PCR 7 and PCR 11 as the simulated TPM and the kernel hold them.
    const PCRS: [(u8, [u8; 32]); 3] = [(7, [0x07; 32]), (11, [0x0b; 32]), (12, [0x0c; 32])];

    fn values() -> BTreeMap<Pcr, [u8; 32]> {
        PCRS.into_iter()
            .map(|(pcr, value)| (Pcr::new(pcr).expect("a PCR of a PC"), value))
            .collect()
    }

    fn measure(record: &Conclusion, name: &str) -> i64 {
        record
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map_or_else(
                || panic!("no measure {name}: {record:?}"),
                |measure| measure.value,
            )
    }

    /// Whether a line of the evidence holds every one of `words`.
    fn said(record: &Conclusion, words: &[&str]) -> bool {
        record
            .evidence
            .iter()
            .any(|line| words.iter().all(|word| line.contains(word)))
    }

    #[test]
    fn a_tpm_that_keeps_to_the_policies_opens_both_seals_and_refuses_every_breaker() {
        // State transition over the whole claim against the simulated TPM;
        // oracle: the TPM 2.0 policy rules the simulation keeps and the
        // designs' grants (0065 as amended, 47-planesigner1's addendum).
        let mut tpm = Simulated::new(&PCRS);
        let record = asked(&mut tpm, &values(), &Sealing::fixed());
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        assert_eq!(record.claim, CLAIM);
        assert_eq!(measure(&record, "opened"), 2);
        assert_eq!(measure(&record, "refused"), 7);
        assert_eq!(measure(&record, "lockout-counter"), 0);
        // Each breaker refused where the TPM refuses it.
        for (what, by, code) in [
            (
                "a stranger's approval",
                "TPM2_Unseal",
                simulated::POLICY_FAIL,
            ),
            (
                "another image's PCR 11 opens no signer's",
                "TPM2_PolicyAuthorize",
                simulated::VALUE,
            ),
            (
                "never delegated to",
                "TPM2_PolicyAuthorize",
                simulated::VALUE,
            ),
            ("a .pcrsig's shape", "TPM2_Unseal", simulated::POLICY_FAIL),
            (
                "not signed for",
                "TPM2_PolicyAuthorize",
                simulated::CHECK_TICKET,
            ),
            (
                "delegated signer's approval of another",
                "TPM2_PolicyAuthorize",
                simulated::VALUE,
            ),
            (
                "no seal made under another PCR 7",
                "TPM2_Unseal",
                simulated::POLICY_FAIL,
            ),
        ] {
            let code = format!("{code:#x}, as it must");
            assert!(said(&record, &[what, by, &code]), "{what}: {record:?}");
        }
        assert!(said(&record, &["stayed at 0"]), "{record:?}");
        // 0065's order: every session takes PCR 11 first, and each that
        // got past its authorisations PCR 7 and 12 after them -- the two
        // openings, the stranger's, the .pcrsig's and the other PCR 7's.
        assert_eq!(tpm.selected[..2], [vec![11], vec![7, 12]]);
        assert_eq!(
            (
                tpm.selected.iter().filter(|pcrs| **pcrs == [11]).count(),
                tpm.selected.iter().filter(|pcrs| **pcrs == [7, 12]).count(),
                tpm.selected.len()
            ),
            (9, 5, 14)
        );
        // Nothing is left in the TPM, and no more than three objects were
        // ever loaded at once (the simulation refuses a fourth).
        assert_eq!(tpm.loaded(), 0);
    }

    #[test]
    fn the_approval_a_key_signs_is_of_pcr_11_alone_as_a_build_signs_it() {
        // Oracle: the product's own arithmetic, `atomos_image::pcr::policy`,
        // which a build signs into every UKI's .pcrsig (decision 0065):
        // PCR 7 and 12 are bound by value, never inside a signature.
        let approvals = super::Approvals::of(&values(), b"a name");
        assert_eq!(approvals.current, atomos_image::pcr::policy(&[0x0b; 32]));
        assert_eq!(
            approvals.by_value,
            BTreeMap::from([
                (Pcr::SECURE_BOOT, [0x07; 32]),
                (Pcr::KERNEL_CONFIG, [0x0c; 32])
            ])
        );
        assert_eq!(
            approvals.another_secure_boot_state,
            BTreeMap::from([
                (Pcr::SECURE_BOOT, [0xf8; 32]),
                (Pcr::KERNEL_CONFIG, [0x0c; 32])
            ])
        );
    }

    #[test]
    fn a_tpm_that_could_not_answer_leaves_the_claim_invalid_never_a_breaker_refused() {
        // Fault injection: PolicyAuthorize, then Unseal, answered with
        // TPM_RC_YIELDED -- a warning says the TPM could not, not that the
        // policy refused; were it counted, the openings would fail and the
        // breakers hold.
        for (yielding, command) in [(0x16a, "TPM2_PolicyAuthorize"), (0x15e, "TPM2_Unseal")] {
            let mut tpm = Simulated::new(&PCRS);
            tpm.yielding = vec![yielding];
            let record = asked(&mut tpm, &values(), &Sealing::fixed());
            assert_eq!(record.verdict, Verdict::Invalid, "{command}: {record:?}");
            assert!(
                said(&record, &["not asked to the end", command, "0x908"]),
                "{command}: {record:?}"
            );
            assert_eq!(tpm.loaded(), 0, "{command}");
        }
    }

    #[test]
    fn a_tpm_gone_while_an_approval_is_checked_or_the_seal_opened_leaves_the_claim_invalid() {
        // Fault injection: VerifySignature, then Unseal, answered with
        // nothing -- no refusal, so nothing of the policy to judge; whatever
        // was loaded is flushed all the same.
        for (silent, command) in [(0x177, "TPM2_VerifySignature"), (0x15e, "TPM2_Unseal")] {
            let mut tpm = Simulated::new(&PCRS);
            tpm.silent = vec![silent];
            let record = asked(&mut tpm, &values(), &Sealing::fixed());
            assert_eq!(record.verdict, Verdict::Invalid, "{command}: {record:?}");
            assert!(
                said(&record, &["not asked to the end", "before its header"]),
                "{command}: {record:?}"
            );
            assert_eq!(tpm.loaded(), 0, "{command}");
        }
    }

    #[test]
    fn a_tpm_that_names_a_key_otherwise_than_its_public_area_fails_the_claim() {
        // Breaker of the Names: a build works out each key's Name offline,
        // and a TPM that gives another one holds no seal a build made.
        let mut tpm = Simulated::new(&PCRS);
        tpm.misbehaves.push(Misbehaviour::Misnames);
        let record = asked(&mut tpm, &values(), &Sealing::fixed());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        for signer in ["the admitted signer", "a stranger", "the administrators"] {
            assert!(
                said(
                    &record,
                    &[&format!(
                        "the TPM names the key of {signer} otherwise than its public area's SHA-256"
                    )]
                ),
                "{signer}: {record:?}"
            );
        }
        assert_eq!(tpm.loaded(), 0);
    }

    #[test]
    fn every_step_of_every_attempt_is_signed_by_its_key_and_the_openings_come_first() {
        // Property of the attempts' table: the two openings first, one per
        // seal, every breaker refused by the design; and each step's
        // signature is one its key is asked to make.
        let all = attempts();
        assert_eq!(all.iter().filter(|attempt| attempt.opens()).count(), 2);
        assert!(all[0].opens() && all[1].opens());
        assert_ne!(all[0].seal, all[1].seal);
        for attempt in &all {
            for step in &attempt.steps {
                assert!(
                    super::asked_of(step.signer).contains(&(step.approved, step.signed)),
                    "{attempt:?}"
                );
            }
        }
    }

    #[test]
    fn a_tpm_that_opens_what_it_must_refuse_fails_the_claim() {
        // Breaker: a TPM that unseals whatever the session's policy is.
        let mut tpm = Simulated::new(&PCRS);
        tpm.misbehaves.push(Misbehaviour::OpensAnything);
        let record = asked(&mut tpm, &values(), &Sealing::fixed());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            said(&record, &["a stranger's approval", "OPENED"]),
            "{record:?}"
        );
    }

    #[test]
    fn a_tpm_whose_lockout_counts_the_refusals_fails_the_claim() {
        // Breaker: objects that count failures, as one without noDA does,
        // on a TPM another system shares.
        let mut tpm = Simulated::new(&PCRS);
        tpm.misbehaves.push(Misbehaviour::CountsFailures);
        let record = asked(&mut tpm, &values(), &Sealing::fixed());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(said(&record, &["moved from 0 to"]), "{record:?}");
    }

    #[test]
    fn a_tpm_whose_authorization_digest_differs_from_the_build_s_fails_the_claim() {
        // Breaker: the TPM's digest after PolicyAuthorize is not the one a
        // build works out offline.
        let mut tpm = Simulated::new(&PCRS);
        tpm.misbehaves.push(Misbehaviour::AuthorisationDiffers);
        let record = asked(&mut tpm, &values(), &Sealing::fixed());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(said(&record, &["after step [0]", "offline"]), "{record:?}");
    }

    #[test]
    fn pcrs_the_kernel_reads_otherwise_than_the_tpm_leave_the_claim_invalid() {
        // Partition: the kernel's PCR 11 is not the TPM's; no attempt says
        // anything of the TPM.
        let mut tpm = Simulated::new(&PCRS);
        let mut read = values();
        read.insert(Pcr::KERNEL_BOOT, [0x0c; 32]);
        let record = asked(&mut tpm, &read, &Sealing::fixed());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(said(&record, &["not tried"]), "{record:?}");
        assert_eq!(tpm.loaded(), 0);
    }

    #[test]
    fn a_refusal_while_the_keys_and_seals_are_made_fails_and_leaves_nothing_loaded() {
        // Partition of setup's refusals: TPM2_Create refused once the
        // parent is loaded, TPM2_CreatePrimary refused at once; each fails
        // the claim and the parent is flushed all the same.
        for refused in [0x153, 0x131] {
            let mut tpm = Simulated::new(&PCRS);
            tpm.refusing = vec![refused];
            let record = asked(&mut tpm, &values(), &Sealing::fixed());
            assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
            assert!(
                said(&record, &["not asked to the end", "0x101"]),
                "{record:?}"
            );
            assert_eq!(tpm.loaded(), 0, "{refused:#x}");
        }
    }

    /// A channel that can be neither written nor read.
    struct Broken;

    impl std::io::Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("gone"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("gone"))
        }
    }

    #[test]
    fn a_tpm_that_cannot_be_reached_leaves_the_claim_invalid() {
        let record = asked(&mut Broken, &values(), &Sealing::fixed());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(said(&record, &["could not be asked"]), "{record:?}");
    }

    /// What was found of a TPM with one attempt, `attempt`, ending
    /// `outcome`.
    fn found(attempt: Attempt, outcome: Outcome, differing: Vec<usize>) -> Found {
        Found {
            tried: vec![(
                attempt,
                Tried {
                    outcome,
                    differing,
                    took: Duration::from_millis(5),
                },
            )],
            misnamed: Vec::new(),
            slowest_key: Duration::from_millis(7),
            lockout: (3, 3),
        }
    }

    #[test]
    fn each_outcome_is_judged_by_what_the_design_grants() {
        // Decision table over (the design grants the opening, the outcome):
        // only an opening granted that gives what was sealed, and a refusal
        // of what is not granted, hold.
        let opening = attempts()[0].clone();
        let breaker = attempts()[2].clone();
        let refusal = Outcome::Refused {
            command: "TPM2_Unseal",
            code: 0x99d,
        };
        for (attempt, outcome, verdict, words) in [
            (
                opening.clone(),
                Outcome::Opened { right: true },
                Verdict::Held,
                "opened, as it must",
            ),
            (
                opening.clone(),
                Outcome::Opened { right: false },
                Verdict::Failed,
                "something other",
            ),
            (
                breaker.clone(),
                Outcome::Opened { right: true },
                Verdict::Failed,
                "OPENED",
            ),
            (opening.clone(), refusal.clone(), Verdict::Failed, "REFUSED"),
            (breaker.clone(), refusal, Verdict::Held, "as it must"),
            (opening, Outcome::Unbound, Verdict::Invalid, "not tried"),
        ] {
            let record = judged(&found(attempt, outcome, Vec::new()));
            assert_eq!(record.verdict, verdict, "{record:?}");
            assert!(said(&record, &[words]), "{record:?}");
        }
    }

    #[test]
    fn a_differing_digest_a_misnamed_key_or_a_moved_lockout_fails_whatever_opened() {
        // A failure outweighs an attempt that says nothing: Failed before
        // Invalid, as the program's status puts a failure first.
        let mut differing = found(attempts()[1].clone(), Outcome::Unbound, vec![1]);
        let record = judged(&differing);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(said(&record, &["after step [1]"]), "{record:?}");
        differing.tried[0].1.differing.clear();
        differing.misnamed = vec![Signer::Administrators];
        let record = judged(&differing);
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert!(
            said(&record, &["the key of the administrators"]),
            "{record:?}"
        );
        differing.misnamed = vec![Signer::Admitted, Signer::Stranger];
        differing.lockout = (3, 4);
        let record = judged(&differing);
        assert!(
            said(&record, &["the key of the admitted signer"]),
            "{record:?}"
        );
        assert!(said(&record, &["the key of a stranger"]), "{record:?}");
        assert!(said(&record, &["moved from 3 to 4"]), "{record:?}");
        // A breaker refused by its command for another error -- here
        // TPM_RC_SIZE of a parameter -- proves nothing of the policy:
        // failed; its own error naming another session holds.
        let size = judged(&found(
            attempts()[2].clone(),
            Outcome::Refused {
                command: "TPM2_Unseal",
                code: 0x1d5,
            },
            Vec::new(),
        ));
        assert_eq!(size.verdict, Verdict::Failed, "{size:?}");
        assert!(
            said(
                &size,
                &[
                    "REFUSED by TPM2_Unseal with code 0x1d5, where the design has TPM2_Unseal refuse it with error 0x1d"
                ]
            ),
            "{size:?}"
        );
        let other_session = judged(&found(
            attempts()[2].clone(),
            Outcome::Refused {
                command: "TPM2_Unseal",
                code: 0xa9d,
            },
            Vec::new(),
        ));
        assert_eq!(other_session.verdict, Verdict::Held, "{other_session:?}");
        // A breaker refused by a command other than the one whose check
        // the design rests on proves nothing of the policy: failed.
        let elsewhere = judged(&found(
            attempts()[2].clone(),
            Outcome::Refused {
                command: "TPM2_PolicyAuthorize",
                code: 0x1d5,
            },
            Vec::new(),
        ));
        assert_eq!(elsewhere.verdict, Verdict::Failed, "{elsewhere:?}");
        assert!(
            said(
                &elsewhere,
                &[
                    "REFUSED by TPM2_PolicyAuthorize with code 0x1d5, where the design has TPM2_Unseal refuse it with error 0x1d"
                ]
            ),
            "{elsewhere:?}"
        );
        // Measures: the openings' times, the slowest key, the counts.
        let record = judged(&found(
            attempts()[0].clone(),
            Outcome::Opened { right: true },
            Vec::new(),
        ));
        assert_eq!(measure(&record, "per-signer-unseal"), 5);
        assert_eq!(measure(&record, "delegated-unseal"), 0);
        assert_eq!(measure(&record, "slowest-key"), 7);
        assert_eq!(measure(&record, "lockout-counter"), 3);
    }

    /// A machine under a test's directory with PCR 7 and PCR 11 as the
    /// kernel says them, each `text`.
    fn machine_with(directory: &std::path::Path, text: &str) -> Machine {
        let machine = Machine::under(directory);
        for pcr in BOUND {
            let path = machine.path(&pcr_file(pcr));
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            std::fs::write(path, text).expect("written");
        }
        machine
    }

    #[test]
    fn the_machine_is_asked_where_it_has_its_pcrs_and_its_tpm() {
        // Partition of the machine: no PCRs (unmet), PCRs that are no
        // SHA-256 value (invalid), PCRs and no TPM (unmet), PCRs and a TPM
        // device that answers nothing (invalid).
        let settings = Settings::default();
        let empty = tempfile::tempdir().expect("a directory");
        let record = run(&Machine::under(empty.path()), &settings);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        let garbled = tempfile::tempdir().expect("a directory");
        let record = run(&machine_with(garbled.path(), "no value\n"), &settings);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert!(said(&record, &["holds no SHA-256 value"]), "{record:?}");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine_with(directory.path(), &format!("{}\n", "0B".repeat(32)));
        let record = run(&machine, &settings);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(said(&record, &["no TPM to ask"]), "{record:?}");
        let device = machine.path(crate::tpm::DEVICE);
        std::fs::create_dir_all(device.parent().expect("a parent")).expect("a directory");
        std::fs::write(&device, b"").expect("a device of nothing");
        let record = run(&machine, &settings);
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
    }

    #[test]
    fn a_sealing_s_debug_leaves_what_it_seals_out() {
        // What both seals hold is never said, its nonce is.
        let sealing = Sealing::fixed();
        assert_eq!(
            format!("{sealing:?}"),
            format!("Sealing {{ nonce: {:?}, .. }}", sealing.nonce)
        );
    }
}
