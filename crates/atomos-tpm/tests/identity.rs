// SPDX-License-Identifier: Apache-2.0

//! The device's identity in its TPM (roadmap M18.4's key half, as
//! proposed), held to a software TPM (`swtpm`) and to
//! tpm2-tools: the endorsement key and its maker's certificate, the attestation
//! key, a credential made without a TPM and activated by the TPM that holds the
//! endorsement key, a quote and a certification as the TPM signs them, and a
//! usage key that signs only in the state its two approvals approve.
//!
//! Oracles, run by the mechanism stage: each needs `swtpm` and tpm2-tools,
//! the endorsement key's `swtpm_setup` and `swtpm_localca` -- the
//! manufacturer whose certificates the key is held to -- and the usage
//! keys' approvals `openssl`.

use std::cell::RefCell;
use std::path::Path;

use atomos_attestation::attest::{Attest, Attested, PcrSelection, Signature};
use atomos_attestation::credential::{self, Credential};
use atomos_attestation::endorsement::{Template, certificate};
use atomos_attestation::public::Public;
use atomos_cryptography::public_key::{Curve, ecdsa_verified};
use atomos_cryptography::signature::Namespace;
use atomos_cryptography::tpm::{self as binding, Tpm};
use atomos_ledger::key::{self as ledger, Distrusted, Signer as _};
use atomos_testkit::tpm::{Emulator, PARENTS, PolicyKey as PolicyKeyFile};
use atomos_tpm::attestation::{self, ATTRIBUTES};
use atomos_tpm::endorsement::{self, Departure, Endorsement, KEPT, NoCertificate, Unreadable};
use atomos_tpm::key::KeyBlob;
use atomos_tpm::note::NoteSigner;
use atomos_tpm::parent::{self, StorageParent};
use atomos_tpm::policy::PolicyKey;
use atomos_tpm::usage::{self, Approval, Approved, Approvers, BOOT_REFERENCE, IMAGE_REFERENCE};
use atomos_tpm::{Error, credential as activation};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

/// A TPM on the bench: started, its storage parent kept as systemd keeps
/// one, and opened as a program of the crate opens it.
struct Bench {
    emulator: Emulator,
    tpm: Tpm,
    parent: StorageParent,
}

impl Bench {
    /// A TPM manufactured as a PC's, with its makers' certificates.
    fn manufactured(directory: &Path) -> Self {
        Self::of(Emulator::manufactured(directory), directory)
    }

    /// A TPM without a certificate.
    fn uncertified(directory: &Path) -> Self {
        Self::of(Emulator::started(directory), directory)
    }

    /// `emulator` with a parent of P-256 kept.
    fn of(emulator: Emulator, directory: &Path) -> Self {
        emulator.with_parent(PARENTS[0], directory);
        let mut tpm = Tpm::open(binding::Device::Emulator {
            port: emulator.port(),
        })
        .expect("the TPM answers");
        let parent = parent::take(&mut tpm).expect("a parent");
        Self {
            emulator,
            tpm,
            parent,
        }
    }

    /// Its endorsement, as atomos reads it.
    fn endorsement(&mut self) -> Endorsement {
        endorsement::read(&mut self.tpm, &self.parent).expect("the endorsement")
    }

    /// A new attestation key, and its public area.
    fn attestation_key(&mut self) -> (KeyBlob, Public) {
        let (blob, _) = attestation::create(&mut self.tpm, &self.parent).expect("made");
        let area = attestation::area(&blob).expect("its area");
        (blob, area)
    }
}

/// The public key `der`, a certificate, certifies, as DER.
fn certified(der: &[u8]) -> Vec<u8> {
    atomos_cryptography::certificate::Certificate::read_der(der)
        .and_then(|certificate| certificate.public_key())
        .and_then(|key| key.der())
        .expect("a certificate's key")
}

/// Verifies: REQ-TPM-24. Technique: differential. Oracle: reference
/// (`swtpm_setup` makes the endorsement keys from the EK Credential
/// Profile's templates and certifies them; the key atomos makes from its
/// own templates is the one certified).
#[test]
#[ignore = "an oracle: needs swtpm, swtpm_setup, swtpm_localca and tpm2-tools, and the mechanism stage runs it"]
fn the_endorsement_key_is_the_one_its_maker_certified_made_from_the_profile_s_template() {
    let directory = atomos_testkit::shallow::directory("tpm-endorsement").expect("a directory");
    let mut machine = Bench::manufactured(directory.path());
    let found = machine.endorsement();
    assert_eq!(
        found
            .certificates
            .iter()
            .map(|certificate| certificate.template)
            .collect::<Vec<_>>(),
        [Template::EccP384, Template::Rsa2048]
    );
    assert!(found.certified);
    // The P-384 key, certified, made from H-3 -- not the RSA key kept at
    // 0x81010001, which the maker persisted there.
    assert_eq!(found.key.template(), Template::EccP384);
    assert!(!found.key.kept());
    assert_eq!(
        found.key.public().subject_public_key_info().expect("a key"),
        certified(&found.certificates[0].der)
    );
    // L-1, as the profile writes it, is the template the maker made the
    // key it keeps from.
    let kept = Public::read_sized(&machine.tpm.public_area(KEPT).expect("kept")).expect("read");
    let made = machine
        .tpm
        .endorsement_public(machine.parent.handle(), &Template::Rsa2048.marshalled())
        .expect("made");
    assert_eq!(Public::read_sized(&made).expect("read"), kept);
    assert_eq!(
        kept.subject_public_key_info().expect("a key"),
        certified(&found.certificates[1].der)
    );
    // The low range's kept template and nonce, where the maker keeps none,
    // leave the profile's.
    let mut departures = Vec::new();
    assert_eq!(
        endorsement::made_from(
            &mut machine.tpm,
            &machine.parent,
            Template::Rsa2048,
            &mut departures
        )
        .expect("read"),
        Template::Rsa2048.public()
    );
    // `swtpm_setup` defines its indices as the PC Client Platform TPM
    // Profile asks: nothing departs.
    assert_eq!((found.departures, departures), (Vec::new(), Vec::new()));
}

/// Verifies: REQ-TPM-24. Technique: partition. Oracle: specification (the
/// device identity, as proposed for M18.4: a TPM without a certificate is said
/// as such, and its key is the profile's L-2).
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_tpm_without_a_certificate_is_said_as_such_and_its_key_is_l_2() {
    let directory = atomos_testkit::shallow::directory("tpm-uncertified").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let found = machine.endorsement();
    assert_eq!(found.certificates, Vec::new());
    assert!(!found.certified);
    assert_eq!(found.key.template(), Template::EccP256);
    assert!(!found.key.kept());
    let (curve, x, _) = found.key.public().point().expect("a point");
    assert_eq!((curve, x.len()), (Curve::P256, 32));
    // Made again, it is the same key.
    assert_eq!(machine.endorsement().key, found.key);
}

/// `bytes` written at the endorsement certificate index `index` of
/// `machine`'s TPM, as a maker writes one: by the platform, read by the
/// index's own authorisation.
fn stored(machine: &Bench, index: u32, bytes: &[u8], directory: &Path) {
    defined(
        machine,
        &Index {
            handle: index,
            by: "p",
            attributes: MAKER_S,
            size: bytes.len(),
            policed: false,
        },
        Some(bytes),
        directory,
    );
}

/// The attributes a maker defines an endorsement key's index with, as
/// tpm2-tools names them: the platform's, written by it alone.
const MAKER_S: &str = "ppwrite|ppread|ownerread|authread|no_da|platformcreate";

/// An NV index as tpm2-tools defines it.
struct Index {
    /// Its handle.
    handle: u32,
    /// The hierarchy that defines it: `p` the platform, `o` the owner.
    by: &'static str,
    /// Its attributes, as tpm2-tools names them.
    attributes: &'static str,
    /// Its size in bytes.
    size: usize,
    /// Whether it is written under its policy, `TPM2_PolicyCommandCode` of
    /// `TPM2_NV_Write`, rather than by the hierarchy that defined it.
    policed: bool,
}

/// `index` defined on `machine`'s TPM, and `bytes` written into it, where
/// given: by the hierarchy that defined it, or in a policy session where
/// it is written under its policy.
fn defined(machine: &Bench, index: &Index, bytes: Option<&[u8]>, directory: &Path) {
    let handle = format!("{:#x}", index.handle);
    let size = index.size.to_string();
    let path = |name: &str| {
        directory
            .join(format!("{handle}.{name}"))
            .display()
            .to_string()
    };
    let (policy, trial, session) = (path("policy"), path("trial.ctx"), path("session.ctx"));
    let mut arguments = vec![
        handle.as_str(),
        "-C",
        index.by,
        "-s",
        size.as_str(),
        "-a",
        index.attributes,
    ];
    if index.policed {
        machine
            .emulator
            .tool("tpm2_startauthsession", &["-S", &trial]);
        machine.emulator.tool(
            "tpm2_policycommandcode",
            &["-S", &trial, "-L", &policy, "TPM2_CC_NV_Write"],
        );
        machine.emulator.tool("tpm2_flushcontext", &[&trial]);
        arguments.extend(["-L", policy.as_str()]);
    }
    machine.emulator.tool("tpm2_nvdefine", &arguments);
    let Some(bytes) = bytes else {
        return;
    };
    let file = path("stored");
    std::fs::write(&file, bytes).expect("written");
    if index.policed {
        machine.emulator.tool(
            "tpm2_startauthsession",
            &["--policy-session", "-S", &session],
        );
        machine.emulator.tool(
            "tpm2_policycommandcode",
            &["-S", &session, "TPM2_CC_NV_Write"],
        );
        let authorised = format!("session:{session}");
        machine.emulator.tool(
            "tpm2_nvwrite",
            &[&handle, "-C", &handle, "-P", &authorised, "-i", &file],
        );
        machine.emulator.tool("tpm2_flushcontext", &[&session]);
    } else {
        machine
            .emulator
            .tool("tpm2_nvwrite", &[&handle, "-C", index.by, "-i", &file]);
    }
}

/// The breakers of the rule of who wrote an endorsement key's index: an
/// index defined, and written where bytes are given, beside what its
/// refusal says -- the index's kind and every fault.
struct Breaker {
    /// The index.
    index: Index,
    /// What is written into it.
    bytes: Option<Vec<u8>>,
    /// What the index keeps, as the refusal says it.
    what: &'static str,
    /// Why it is refused.
    why: &'static str,
}

/// L-2's template index defined and written by the owner, holding L-2's
/// own template; L-2's nonce index the platform's but written by its own
/// authorization value too; H-3's certificate index the platform's and
/// never written; H-6's certificate index the owner's, written under a
/// policy.
fn breakers() -> [Breaker; 4] {
    let (nonce, kept) = Template::EccP256
        .nonce_and_template_indices()
        .expect("L-2 is of the low range");
    let template = Template::EccP256.marshalled();
    [
        Breaker {
            index: Index {
                handle: kept,
                by: "o",
                attributes: "ownerwrite|ownerread|authread|no_da",
                size: template.len(),
                policed: false,
            },
            bytes: Some(template),
            what: "template",
            why: "TPMA_NV_OWNERWRITE set, so the owner writes it; TPMA_NV_PLATFORMCREATE clear, \
                  so the owner defined it",
        },
        Breaker {
            index: Index {
                handle: nonce,
                by: "p",
                attributes: "ppwrite|authwrite|ppread|ownerread|authread|no_da|platformcreate",
                size: 32,
                policed: false,
            },
            bytes: Some(vec![7; 32]),
            what: "nonce",
            why: "TPMA_NV_AUTHWRITE set, so its own authorization value writes it",
        },
        Breaker {
            index: Index {
                handle: Template::EccP384.certificate_index(),
                by: "p",
                attributes: MAKER_S,
                size: 64,
                policed: false,
            },
            bytes: None,
            what: "certificate",
            why: "TPMA_NV_WRITTEN clear, so it was never written",
        },
        Breaker {
            index: Index {
                handle: Template::Rsa3072.certificate_index(),
                by: "o",
                attributes: "policywrite|ownerread|authread|no_da",
                size: 64,
                policed: true,
            },
            bytes: Some(vec![0x30; 64]),
            what: "certificate",
            why: "TPMA_NV_PLATFORMCREATE clear, so the owner defined it",
        },
    ]
}

/// Verifies: REQ-TPM-24. Technique: fault-injection. Oracle: specification
/// (the PC Client Platform TPM Profile 1.07, §4.6.3.1, items 2 to 5; TPM
/// 2.0 Part 2, §13.4). Breakers: each of [`breakers`], on a TPM of its own
/// -- each refused naming the index and every fault, nothing it holds
/// read; the owner's index written under a policy refused as the owner's.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn an_index_another_than_its_maker_could_have_written_is_refused_naming_it() {
    for (number, breaker) in breakers().iter().enumerate() {
        let directory =
            atomos_testkit::shallow::directory(&format!("tpm-endorsement-index-{number}"))
                .expect("a directory");
        let mut machine = Bench::uncertified(directory.path());
        defined(
            &machine,
            &breaker.index,
            breaker.bytes.as_deref(),
            directory.path(),
        );
        let refused = endorsement::read(&mut machine.tpm, &machine.parent).expect_err("refused");
        assert_eq!(
            refused,
            Error::WritableIndex {
                index: breaker.index.handle,
                what: breaker.what,
                why: breaker.why.to_owned(),
            },
            "case {number}"
        );
        assert_eq!(
            refused.to_string(),
            format!(
                "the endorsement key's {} index {:#010x} is not as the TPM's maker defines and \
                 writes one, and nothing it holds is read: {}",
                breaker.what, breaker.index.handle, breaker.why
            )
        );
    }
}

/// Verifies: REQ-TPM-24. Technique: partition. Oracle: specification (the
/// PC Client Platform TPM Profile 1.07, §4.6.3.1: `TPMA_NV_PPWRITE` set
/// and `TPMA_NV_POLICYWRITE` clear are recommendations, and its informative
/// text names a maker's index written under a policy; items 3 and 5 for
/// `TPMA_NV_NO_DA`). The maker's index as that vendor writes it -- the
/// platform's, written under a policy, `TPMA_NV_PPWRITE` and
/// `TPMA_NV_NO_DA` clear -- is read, and its departure said; the key made
/// from the template it holds, L-2's own, is L-2's.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_maker_s_index_written_under_a_policy_is_read_and_its_departure_said() {
    let directory =
        atomos_testkit::shallow::directory("tpm-endorsement-policed").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let (_, kept) = Template::EccP256
        .nonce_and_template_indices()
        .expect("L-2 is of the low range");
    let template = Template::EccP256.marshalled();
    let index = Index {
        handle: kept,
        by: "p",
        attributes: "policywrite|ppread|ownerread|authread|platformcreate",
        size: template.len(),
        policed: true,
    };
    defined(&machine, &index, Some(&template), directory.path());
    let found = machine.endorsement();
    assert_eq!(
        found.departures,
        [Departure {
            index: kept,
            what: "template",
            bits: vec!["TPMA_NV_NO_DA clear"],
        }]
    );
    assert_eq!(found.key.template(), Template::EccP256);
    let made = machine
        .tpm
        .endorsement_public(machine.parent.handle(), &template)
        .expect("made");
    assert_eq!(
        found.key.public(),
        &Public::read_sized(&made).expect("read")
    );
}

/// Verifies: REQ-TPM-24. Technique: fault-injection. Oracle: specification
/// (the EK Credential Profile 2.7, §2.2.2.6, and table 1 of §2.2.2.3: a
/// nonce kept without its template is a pair no maker provisions).
/// Breaker: L-2's nonce index the maker's, written, and no template index.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_nonce_kept_without_its_template_is_refused() {
    let directory =
        atomos_testkit::shallow::directory("tpm-endorsement-nonce").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let (nonce, kept) = Template::EccP256
        .nonce_and_template_indices()
        .expect("L-2 is of the low range");
    stored(&machine, nonce, &[7; 32], directory.path());
    let refused = endorsement::read(&mut machine.tpm, &machine.parent).expect_err("refused");
    assert_eq!(
        refused,
        Error::NonceWithoutTemplate {
            nonce,
            template: kept,
        }
    );
    assert_eq!(
        refused.to_string(),
        "the endorsement key's nonce index 0x01c0000b is kept and its template index 0x01c0000c \
         is not, which the EK Credential Profile forbids: no key is made from them"
    );
}

/// Verifies: REQ-TPM-24. Technique: fault-injection. Oracle: specification
/// (the device identity, as proposed for M18.4: a certificate is of the key
/// the TPM makes from its index's template, or the TPM is said to be
/// uncertified; an index whose bytes are no certificate is read past and
/// said, detect and warn; one unreadable index hides no other). Breakers:
/// bytes that are none at two indices, beside a maker's certificates and on
/// a TPM without one, and another TPM's certificate at H-3's index.
#[test]
#[ignore = "an oracle: needs swtpm, swtpm_setup, swtpm_localca and tpm2-tools, and the mechanism stage runs it"]
fn an_index_of_nothing_is_read_past_and_said_and_another_tpm_s_certificate_is_refused() {
    // H-6's index holds no DER, H-7's a SEQUENCE cut short: each its reason.
    let junk: [(Template, &[u8]); 2] = [
        (Template::Rsa3072, b"no certificate"),
        (Template::Rsa4096, &[0x30, 0x82, 0x10, 0x00]),
    ];
    let said: Vec<Unreadable> = junk
        .iter()
        .map(|(template, nothing)| Unreadable {
            index: template.certificate_index(),
            why: NoCertificate::Cut(certificate(nothing).expect_err("none")),
        })
        .collect();
    let store = |machine: &Bench, directory: &Path| {
        for (template, nothing) in junk {
            stored(machine, template.certificate_index(), nothing, directory);
        }
    };
    // The maker's certificates are read past the junk, and certify the key.
    let maker = atomos_testkit::shallow::directory("tpm-endorsement-other").expect("a directory");
    let mut other = Bench::manufactured(maker.path());
    store(&other, maker.path());
    let found = other.endorsement();
    assert!(found.certified);
    assert_eq!(found.key.template(), Template::EccP384);
    assert_eq!(found.unreadable, said);
    // A TPM with no readable certificate is said to be uncertified, both
    // unreadable indices beside it.
    let directory =
        atomos_testkit::shallow::directory("tpm-endorsement-refused").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    store(&machine, directory.path());
    let uncertified = machine.endorsement();
    assert!(!uncertified.certified);
    assert_eq!(uncertified.key.template(), Template::EccP256);
    assert_eq!(uncertified.unreadable, said);
    // Another TPM's certificate is no certificate of this one's key.
    let index = Template::EccP384.certificate_index();
    assert_eq!(found.certificates[0].template, Template::EccP384);
    stored(
        &machine,
        index,
        &found.certificates[0].der,
        directory.path(),
    );
    assert!(matches!(
        endorsement::read(&mut machine.tpm, &machine.parent),
        Err(Error::Uncertified { index: at, template: "H-3" }) if at == index
    ));
}

/// Verifies: REQ-TPM-24. Technique: fault-injection. Oracle: specification
/// (TPM 2.0 Part 1, §14.3 and §26.4: an endorsement key is the endorsement
/// seed's, and a primary key of the owner's hierarchy ends with
/// `TPM2_Clear`; Addendum E: systemd's key is taken where it is the TPM's).
/// Breaker: a key of the owner's hierarchy, made from L-2's template, kept
/// at the endorsement key's handle.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_key_of_another_hierarchy_kept_at_the_endorsement_key_s_handle_is_not_taken() {
    let directory =
        atomos_testkit::shallow::directory("tpm-endorsement-owner").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let made = machine.endorsement().key;
    let policy = directory.path().join("policy-a");
    std::fs::write(&policy, Template::EccP256.public().policy).expect("written");
    let context = directory.path().join("owner.ctx").display().to_string();
    machine.emulator.tool(
        "tpm2_createprimary",
        &[
            "-C",
            "o",
            "-g",
            "sha256",
            "-G",
            "ecc256:null:aes128cfb",
            "-a",
            "fixedtpm|fixedparent|sensitivedataorigin|adminwithpolicy|restricted|decrypt",
            "-L",
            &policy.display().to_string(),
            "-c",
            &context,
        ],
    );
    machine.emulator.tool(
        "tpm2_evictcontrol",
        &["-C", "o", "-c", &context, &format!("{KEPT:#x}")],
    );
    // The tools reach the TPM without a resource manager: the primary they
    // made stays loaded until flushed.
    machine.emulator.tool("tpm2_flushcontext", &["-t"]);
    let kept = Public::read_sized(&machine.tpm.public_area(KEPT).expect("kept")).expect("read");
    // Of L-2's template, as the profile writes it.
    assert_eq!(Template::of(&kept), Some(Template::EccP256));
    let found = machine.endorsement();
    assert!(!found.key.kept());
    assert_eq!(found.key, made);
}

/// Verifies: REQ-TPM-25. Technique: partition. Oracle: specification
/// (deviceidentity addendum item 1: under the storage parent, noDA, no
/// policy, P-384 where the TPM has it).
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_attestation_key_is_a_restricted_signing_key_of_p_384_without_a_policy() {
    let directory = atomos_testkit::shallow::directory("tpm-attestation-key").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let (blob, area) = machine.attestation_key();
    assert_eq!(area.attributes, ATTRIBUTES);
    assert_eq!(area.policy, [] as [u8; 0]);
    assert_eq!(area.point().map(|(curve, _, _)| curve), Some(Curve::P384));
    let public = attestation::check(&mut machine.tpm, &machine.parent, &blob).expect("held");
    assert_eq!(Ok(public.name), area.name());
    // Another key of the TPM's -- a usage key -- is no attestation key.
    let approvers = approvers(directory.path(), 1).0;
    let (usage, _) = usage::create(&mut machine.tpm, &machine.parent, &approvers).expect("made");
    assert!(matches!(
        attestation::check(&mut machine.tpm, &machine.parent, &usage),
        Err(Error::NotTheKey {
            key: "the attestation key",
            ..
        })
    ));
}

/// The secret of `made`, opened by `machine`'s TPM for `blob`.
fn activated(machine: &mut Bench, blob: &KeyBlob, made: &Credential) -> Result<Vec<u8>, Error> {
    let key = machine.endorsement().key;
    activation::activate(&mut machine.tpm, &machine.parent, blob, &key, made)
        .map(|secret| secret.expose_secret().to_vec())
}

/// Verifies: REQ-TPM-26. Technique: property. Oracle: relation (TPM 2.0
/// Part 1, §24: only the TPM of the endorsement key opens a credential, and
/// only for the Name it was made for). Breakers: a credential made for
/// another Name, and one made for another endorsement key.
#[test]
#[ignore = "an oracle: needs swtpm, swtpm_setup, swtpm_localca and tpm2-tools, and the mechanism stage runs it"]
fn a_credential_made_without_a_tpm_is_opened_by_the_endorsement_key_s_tpm_for_its_name_alone() {
    let directory = atomos_testkit::shallow::directory("tpm-credential").expect("a directory");
    let machine = RefCell::new(Bench::manufactured(directory.path()));
    let (blob, area) = machine.borrow_mut().attestation_key();
    let endorsement = machine.borrow_mut().endorsement().key.public().clone();
    let mut runner = TestRunner::new(atomos_testkit::properties::configuration());
    runner
        .run(&proptest::collection::vec(any::<u8>(), 1..=48), |secret| {
            let made = credential::make(&endorsement, &area.name().expect("a Name"), &secret)
                .expect("made");
            let opened = activated(&mut machine.borrow_mut(), &blob, &made).expect("opened");
            prop_assert_eq!(opened, secret);
            Ok(())
        })
        .expect("every credential opened");
    let mut machine = machine.into_inner();
    // Made for another Name: the TPM refuses its integrity.
    let mut other_name = area.name().expect("a Name");
    other_name[2] ^= 1;
    let made = credential::make(&endorsement, &other_name, b"a secret").expect("made");
    assert!(matches!(
        activated(&mut machine, &blob, &made),
        Err(Error::Tpm(binding::Error::Refused {
            command: "TPM2_ActivateCredential",
            ..
        }))
    ));
    // Made for the endorsement key of another TPM.
    let other = atomos_testkit::shallow::directory("tpm-credential-other").expect("a directory");
    let other = Bench::manufactured(other.path())
        .endorsement()
        .key
        .public()
        .clone();
    let made = credential::make(&other, &area.name().expect("a Name"), b"a secret").expect("made");
    assert!(matches!(
        activated(&mut machine, &blob, &made),
        Err(Error::Tpm(binding::Error::Refused {
            command: "TPM2_ActivateCredential",
            ..
        }))
    ));
}

/// Verifies: REQ-TPM-26. Technique: partition. Oracle: specification (the
/// EK Credential Profile's L-2: `userWithAuth` clear, so the USER role is
/// `PolicyA`'s alone). The low range's key made each time and the same
/// key kept at `0x81010001` -- by `tpm2_createek`, as systemd keeps one --
/// each open a credential by `PolicySecret` of the endorsement hierarchy.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_credential_for_the_low_range_key_is_opened_by_policy_a_made_or_kept() {
    let directory = atomos_testkit::shallow::directory("tpm-credential-l2").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let (blob, area) = machine.attestation_key();
    let made_key = machine.endorsement().key;
    assert!(!made_key.kept());
    let made =
        credential::make(made_key.public(), &area.name().expect("a Name"), &[7; 32]).expect("made");
    assert_eq!(
        activated(&mut machine, &blob, &made).expect("opened"),
        [7; 32]
    );
    let kept = directory.path().join("ek.pub").display().to_string();
    machine.emulator.tool(
        "tpm2_createek",
        &["-c", &format!("{KEPT:#x}"), "-G", "ecc", "-u", &kept],
    );
    let kept_key = machine.endorsement().key;
    assert!(kept_key.kept());
    assert_eq!(kept_key.template(), Template::EccP256);
    assert_eq!(kept_key.public(), made_key.public());
    let made =
        credential::make(kept_key.public(), &area.name().expect("a Name"), &[9; 16]).expect("made");
    assert_eq!(
        activated(&mut machine, &blob, &made).expect("opened"),
        [9; 16]
    );
}

/// Verifies: REQ-TPM-26. Technique: property. Oracle: relation (TPM 2.0
/// Part 1, §24 and Annex B.10.3: the TPM decrypts the seed by its RSA
/// endorsement key under OAEP of its name algorithm and the label
/// `IDENTITY`, and opens the credential for the Name it was made for
/// alone; the TPM decides). A TPM whose only certificate is L-1's (RSA
/// 2048): its key, kept at `0x81010001` as its maker left it and then made
/// from the template, opens a credential made without a TPM for any secret
/// of one byte to a digest of SHA-256. Breaker: a credential made for
/// another Name.
#[test]
#[ignore = "an oracle: needs swtpm, swtpm_setup, swtpm_localca and tpm2-tools, and the mechanism stage runs it"]
fn a_credential_for_the_rsa_key_alone_certified_is_opened_kept_or_made() {
    let directory = atomos_testkit::shallow::directory("tpm-credential-rsa").expect("a directory");
    let mut machine = Bench::manufactured(directory.path());
    // P-384's certificate taken away by the platform, which wrote it: the
    // maker's L-1 certificate alone is left.
    let p384 = format!("{:#x}", Template::EccP384.certificate_index());
    machine
        .emulator
        .tool("tpm2_nvundefine", &["-C", "p", &p384]);
    let (blob, area) = machine.attestation_key();
    let name = area.name().expect("a Name");
    let found = machine.endorsement();
    assert_eq!(
        found
            .certificates
            .iter()
            .map(|certificate| certificate.template)
            .collect::<Vec<_>>(),
        [Template::Rsa2048]
    );
    assert!(found.certified);
    assert_eq!(found.key.template(), Template::Rsa2048);
    assert!(found.key.kept());
    let endorsement = found.key.public().clone();
    let machine = RefCell::new(machine);
    let mut runner = TestRunner::new(atomos_testkit::properties::configuration());
    runner
        .run(&proptest::collection::vec(any::<u8>(), 1..=32), |secret| {
            let made = credential::make(&endorsement, &name, &secret).expect("made");
            let opened = activated(&mut machine.borrow_mut(), &blob, &made).expect("opened");
            prop_assert_eq!(opened, secret);
            Ok(())
        })
        .expect("every credential opened");
    let mut machine = machine.into_inner();
    // Made for another Name: the TPM refuses its integrity.
    let mut other_name = name.clone();
    other_name[2] ^= 1;
    let made = credential::make(&endorsement, &other_name, b"a secret").expect("made");
    assert!(matches!(
        activated(&mut machine, &blob, &made),
        Err(Error::Tpm(binding::Error::Refused {
            command: "TPM2_ActivateCredential",
            ..
        }))
    ));
    // No longer kept: the key made from L-1's template each time, the same
    // key, opens it too.
    machine.emulator.tool(
        "tpm2_evictcontrol",
        &["-C", "o", "-c", &format!("{KEPT:#x}")],
    );
    let made_key = machine.endorsement().key;
    assert!(!made_key.kept());
    assert_eq!(made_key.public(), &endorsement);
    let made = credential::make(made_key.public(), &name, &[3; 32]).expect("made");
    assert_eq!(
        activated(&mut machine, &blob, &made).expect("opened"),
        [3; 32]
    );
}

/// Verifies: REQ-TPM-26. Technique: partition. Oracle: relation (TPM 2.0
/// Part 1, §24 and Annex B.10.3: the TPM decrypts the seed by its RSA
/// endorsement key under OAEP of SHA-384, its name algorithm, and opens
/// the credential, AES-256's, for the Name it was made for alone; the TPM
/// decides). The high range's H-6 key (RSA 3072, SHA-384, AES-256,
/// `userWithAuth` set), made in the endorsement hierarchy from the
/// profile's template and kept at `0x81010001`, opens a credential of a
/// digest's length of SHA-384 by the empty password. Breaker: a
/// credential made for another Name.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_credential_for_the_high_range_rsa_key_is_opened_by_the_empty_password() {
    let directory = atomos_testkit::shallow::directory("tpm-credential-h6").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let (blob, area) = machine.attestation_key();
    let name = area.name().expect("a Name");
    let template = Template::Rsa3072.public();
    let policy = directory.path().join("policy-b");
    std::fs::write(&policy, &template.policy).expect("written");
    let context = directory.path().join("h6.ctx").display().to_string();
    machine.emulator.tool(
        "tpm2_createprimary",
        &[
            "-C",
            "e",
            "-g",
            "sha384",
            "-G",
            "rsa3072:null:aes256cfb",
            "-a",
            &format!("{:#x}", template.attributes),
            "-L",
            &policy.display().to_string(),
            "-c",
            &context,
        ],
    );
    machine.emulator.tool(
        "tpm2_evictcontrol",
        &["-C", "o", "-c", &context, &format!("{KEPT:#x}")],
    );
    machine.emulator.tool("tpm2_flushcontext", &["-t"]);
    let key = machine.endorsement().key;
    assert_eq!(key.template(), Template::Rsa3072);
    assert!(key.kept());
    let made = credential::make(key.public(), &name, &[6; 48]).expect("made");
    assert_eq!(
        activated(&mut machine, &blob, &made).expect("opened"),
        [6; 48]
    );
    let mut other_name = name.clone();
    other_name[2] ^= 1;
    let made = credential::make(key.public(), &other_name, &[6; 48]).expect("made");
    assert!(matches!(
        activated(&mut machine, &blob, &made),
        Err(Error::Tpm(binding::Error::Refused {
            command: "TPM2_ActivateCredential",
            ..
        }))
    ));
}

/// Verifies: REQ-TPM-27. Technique: partition. Oracle: specification (TPM
/// 2.0 Part 3, §18.4: the quote's digest is the signing scheme's digest of
/// the PCRs' values in the selection's order). Breakers: the attestation
/// altered, and another attestation key.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_quote_of_pcrs_7_and_11_is_signed_by_the_attestation_key_over_their_values() {
    let directory = atomos_testkit::shallow::directory("tpm-quote").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    machine
        .emulator
        .extend(7, b"secure boot, with the project's db");
    machine.emulator.extend(11, b"the kernel");
    let (blob, area) = machine.attestation_key();
    let nonce = [0x5a; 32];
    let quote = attestation::quote(&mut machine.tpm, &machine.parent, &blob, &[7, 11], &nonce)
        .expect("quoted");
    let (attest, signed) = Attest::read_sized(&quote.attested).expect("a TPM2B_ATTEST");
    let signature = Signature::read(&quote.signature).expect("a signature");
    assert!(signature.verifies(&area, signed));
    assert_eq!(attest.extra_data, nonce);
    assert_eq!(attest.qualified_signer.len(), 2 + 32);
    let values = machine.tpm.pcrs(&[7, 11]).expect("read").concat();
    assert_eq!(
        attest.attested,
        Attested::Quote {
            selection: vec![PcrSelection::of(0x000b, &[7, 11])],
            digest: Curve::P384.digest(&values),
        }
    );
    // Any byte altered -- the nonce's first among them -- and the
    // signature is no longer the TPM's.
    let nonce_at = 4 + 2 + 2 + attest.qualified_signer.len() + 2;
    for altered in [nonce_at, signed.len() - 1] {
        let mut forged = signed.to_vec();
        forged[altered] ^= 1;
        assert!(!signature.verifies(&area, &forged), "byte {altered}");
    }
    let (_, other) = machine.attestation_key();
    assert!(!signature.verifies(&other, signed));
}

/// Verifies: REQ-TPM-28. Technique: differential. Oracle: reference
/// (tpm2-tools' `tpm2_print` reads the attestation key's public area and
/// the quote; `tpm2_checkquote` verifies the quote with the nonce).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and tpm2_print, and the mechanism stage runs it"]
fn tpm2_tools_read_the_attestation_key_and_its_quote_as_atomos_reads_them() {
    let directory = atomos_testkit::shallow::directory("tpm-print").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let (blob, area) = machine.attestation_key();
    let nonce = [0x3c; 16];
    let quote =
        attestation::quote(&mut machine.tpm, &machine.parent, &blob, &[7], &nonce).expect("quoted");
    let (attest, signed) = Attest::read_sized(&quote.attested).expect("read");
    let Attested::Quote { digest, .. } = &attest.attested else {
        panic!("a quote: {attest:?}");
    };
    let file = |name: &str, bytes: &[u8]| {
        let path = directory.path().join(name);
        std::fs::write(&path, bytes).expect("written");
        path.display().to_string()
    };
    let public = file("ak.pub", &area.marshalled_sized().expect("bytes"));
    let message = file("quote.msg", signed);
    let signature = file("quote.sig", &quote.signature);
    let printed = String::from_utf8(
        machine
            .emulator
            .asked("tpm2_print", &["-t", "TPM2B_PUBLIC", &public])
            .stdout,
    )
    .expect("text");
    let (_, x, y) = area.point().expect("a point");
    for said in [
        format!("raw: 0x{:x}", area.attributes),
        format!("x: {}", atomos_hexadecimal::encode(x)),
        format!("y: {}", atomos_hexadecimal::encode(y)),
    ] {
        assert!(printed.contains(&said), "{said} in {printed}");
    }
    let printed = String::from_utf8(
        machine
            .emulator
            .asked("tpm2_print", &["-t", "TPMS_ATTEST", &message])
            .stdout,
    )
    .expect("text");
    for said in [
        "magic: ff544347".to_owned(),
        "type: 8018".to_owned(),
        format!(
            "extraData: {}",
            atomos_hexadecimal::encode(&attest.extra_data)
        ),
        format!(
            "qualifiedSigner: {}",
            atomos_hexadecimal::encode(&attest.qualified_signer)
        ),
        format!("clock: {}", attest.clock.clock),
        format!("resetCount: {}", attest.clock.reset_count),
        format!("restartCount: {}", attest.clock.restart_count),
        format!("pcrDigest: {}", atomos_hexadecimal::encode(digest)),
    ] {
        assert!(printed.contains(&said), "{said} in {printed}");
    }
    machine.emulator.tool(
        "tpm2_checkquote",
        &[
            "-u",
            &public,
            "-m",
            &message,
            "-s",
            &signature,
            "-q",
            &atomos_hexadecimal::encode(nonce),
        ],
    );
}

/// Verifies: REQ-TPM-27. Technique: partition. Oracle: specification (TPM
/// 2.0 Part 3, §18.2: the certification names the object certified).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_usage_key_is_certified_by_the_attestation_key_under_its_name() {
    let directory = atomos_testkit::shallow::directory("tpm-certify").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let (blob, area) = machine.attestation_key();
    let approvers = approvers(directory.path(), 1).0;
    let (usage, public) =
        usage::create(&mut machine.tpm, &machine.parent, &approvers).expect("made");
    let qualifying = [0x11; 48];
    let certification = attestation::certify(
        &mut machine.tpm,
        &machine.parent,
        &blob,
        &usage,
        &qualifying,
    )
    .expect("certified");
    let (attest, signed) = Attest::read_sized(&certification.attested).expect("read");
    let signature = Signature::read(&certification.signature).expect("read");
    assert!(signature.verifies(&area, signed));
    assert_eq!(attest.extra_data, qualifying);
    let Attested::Certify { name, .. } = &attest.attested else {
        panic!("a certification: {attest:?}");
    };
    assert_eq!(name, &public.name);
    assert_eq!(
        name,
        &attestation::area(&usage)
            .expect("read")
            .name()
            .expect("a Name")
    );
}

/// `count` identity approval keys and the boot approval key, made in
/// `directory`.
fn approvers(directory: &Path, count: usize) -> (Approvers, Vec<PolicyKeyFile>) {
    let files: Vec<PolicyKeyFile> = (0..count)
        .map(|index| PolicyKeyFile::made(directory, &format!("identity-{index}")))
        .collect();
    let keys = files.iter().map(read_key).collect();
    (Approvers::new(keys).expect("approvers"), files)
}

/// The key of `file`, as the crate reads it.
fn read_key(file: &PolicyKeyFile) -> PolicyKey {
    PolicyKey::read(&std::fs::read(file.public()).expect("read")).expect("a policy key")
}

/// What `boot` approves of the machine's boot path and `image` of its
/// image, as they stand.
fn approvals(
    machine: &mut Bench,
    boot: &PolicyKeyFile,
    image: &PolicyKeyFile,
    directory: &Path,
) -> (Approval, Approval) {
    let boot_values = machine.tpm.pcrs(&usage::BOOT_PCRS).expect("read");
    let approved = usage::boot_policy(&[boot_values[0], boot_values[1], boot_values[2]]);
    let boot_approval = Approval {
        approved,
        signature: boot.signature_under(&approved, BOOT_REFERENCE, directory),
    };
    let image_values = machine.tpm.pcrs(&usage::IMAGE_PCRS).expect("read");
    let approved = usage::image_policy(&read_key(boot), &[image_values[0], image_values[1]]);
    let image_approval = Approval {
        approved,
        signature: image.signature_under(&approved, IMAGE_REFERENCE, directory),
    };
    (boot_approval, image_approval)
}

/// Verifies: REQ-TPM-29. Technique: partition. Oracle: reference (OpenSSL
/// verifies the signature; the TPM decides the policy). Breakers: PCR 4
/// changed after the boot's approval, an approval named for the other
/// signer, the boot approved by a key that is not the boot approval key, a
/// signer the approvers lack, the key checked under other approvers, and
/// none or nine signers.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_usage_key_signs_where_one_of_its_signers_approved_the_state_and_nowhere_else() {
    let directory = atomos_testkit::shallow::directory("tpm-usage").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    for pcr in [2, 4, 7, 11] {
        machine
            .emulator
            .extend(pcr, format!("PCR {pcr}").as_bytes());
    }
    let (approvers, files) = approvers(directory.path(), 2);
    let boot = PolicyKeyFile::made(directory.path(), "boot");
    let boot_key = read_key(&boot);
    let (usage, public) =
        usage::create(&mut machine.tpm, &machine.parent, &approvers).expect("made");
    let (boot_approval, image_approval) =
        approvals(&mut machine, &boot, &files[1], directory.path());
    let message = b"a record of the device's";
    let sign = |machine: &mut Bench, approved: Approved<'_>| {
        usage::sign(
            &mut machine.tpm,
            &machine.parent,
            &usage,
            &approvers,
            approved,
            message,
        )
    };
    let approved = Approved {
        boot_key: &boot_key,
        boot: &boot_approval,
        signer: 1,
        image: &image_approval,
    };
    let signature = sign(&mut machine, approved).expect("signed");
    assert!(ecdsa_verified(public.curve, &public.spki, message, &signature).expect("a key"));
    // The image approved by signer 1, named as signer 0's.
    let refused = sign(
        &mut machine,
        Approved {
            signer: 0,
            ..approved
        },
    );
    assert!(matches!(refused, Err(Error::Tpm(_))), "{refused:?}");
    // The boot approved by a key that is not the boot approval key.
    let (forged, _) = approvals(&mut machine, &files[0], &files[1], directory.path());
    let refused = sign(
        &mut machine,
        Approved {
            boot: &forged,
            ..approved
        },
    );
    assert!(matches!(refused, Err(Error::Tpm(_))), "{refused:?}");
    // A signer the approvers do not have.
    let refused = sign(
        &mut machine,
        Approved {
            signer: 2,
            ..approved
        },
    );
    assert!(matches!(refused, Err(Error::PolicyKey(_))), "{refused:?}");
    // The key under other approvers: one signer is another policy.
    let (others, _) = self::approvers(directory.path(), 1);
    let refused = usage::check(&mut machine.tpm, &machine.parent, &usage, &others);
    assert!(
        matches!(refused, Err(Error::NotTheKey { .. })),
        "{refused:?}"
    );
    // One to eight signers, and no more or fewer.
    let key = read_key(&files[0]);
    assert!(Approvers::new(vec![key.clone(); 8]).is_ok());
    assert!(matches!(
        Approvers::new(vec![key; 9]),
        Err(Error::PolicyKey(_))
    ));
    assert!(matches!(
        Approvers::new(Vec::new()),
        Err(Error::PolicyKey(_))
    ));
    // PCR 4 measured again: the boot path is no longer the one approved.
    machine.emulator.extend(4, b"another boot loader");
    assert!(matches!(
        sign(&mut machine, approved),
        Err(Error::Tpm(binding::Error::PolicyRefused(_)))
    ));
}

/// Verifies: REQ-TPM-29 (a usage key as the ledger's second signer, the
/// coordinator's ruling of 2026-12-28). Technique: partition. Oracle:
/// reference (the ledger's one verifier of a note, over OpenSSL's ECDSA).
/// Breakers: a name that names no key, the note trusted under another
/// namespace, and its text altered.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_usage_key_signs_a_note_the_ledger_s_verifier_trusts_under_its_namespace_alone() {
    let directory = atomos_testkit::shallow::directory("tpm-usage-note").expect("a directory");
    let mut machine = Bench::uncertified(directory.path());
    let (approvers, files) = approvers(directory.path(), 1);
    let boot = PolicyKeyFile::made(directory.path(), "boot");
    let boot_key = read_key(&boot);
    let (usage, public) =
        usage::create(&mut machine.tpm, &machine.parent, &approvers).expect("made");
    let (boot_approval, image_approval) =
        approvals(&mut machine, &boot, &files[0], directory.path());
    let approved = Approved {
        boot_key: &boot_key,
        boot: &boot_approval,
        signer: 0,
        image: &image_approval,
    };
    assert!(matches!(
        NoteSigner::new(
            "a device",
            &mut machine.tpm,
            &machine.parent,
            &usage,
            &approvers,
            approved
        ),
        Err(Error::NoteName { name }) if name == "a device"
    ));
    let mut signer = NoteSigner::new(
        "device.example/usage",
        &mut machine.tpm,
        &machine.parent,
        &usage,
        &approvers,
        approved,
    )
    .expect("a signer");
    assert_eq!(signer.key(), ledger::ecdsa_key(public.curve, &public.spki));
    let verifier = ledger::read(&ledger::Verifier::of(&signer).expect("a verifier").write())
        .expect("read back");
    let written = ledger::signed("a checkpoint\n".to_owned(), Namespace::Ledger, &mut signer)
        .expect("signed");
    let note = atomos_ledger::note::read(&written).expect("a note");
    let trusted = std::slice::from_ref(&verifier);
    assert_eq!(ledger::trusted(&note, Namespace::Ledger, trusted), Ok(()));
    let forged = Err(Distrusted::Forged {
        name: "device.example/usage".to_owned(),
    });
    assert_eq!(
        ledger::trusted(&note, Namespace::ReleaseIndex, trusted),
        forged
    );
    let mut altered = note.clone();
    altered.text = "another checkpoint\n".to_owned();
    assert_eq!(
        ledger::trusted(&altered, Namespace::Ledger, trusted),
        forged
    );
}

/// Verifies: REQ-TPM-29. Technique: boundary (one signer, where `PolicyOR`
/// needs two branches). Oracle: reference (OpenSSL verifies the signature;
/// the TPM decides the policy).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_usage_key_of_one_signer_alone_signs_without_a_policy_or() {
    let message = b"a record of the device's";
    let lone = atomos_testkit::shallow::directory("tpm-usage-lone").expect("a directory");
    let mut machine = Bench::uncertified(lone.path());
    let (approvers, files) = self::approvers(lone.path(), 1);
    let boot = PolicyKeyFile::made(lone.path(), "boot");
    let (usage, public) =
        usage::create(&mut machine.tpm, &machine.parent, &approvers).expect("made");
    let (boot_approval, image_approval) = approvals(&mut machine, &boot, &files[0], lone.path());
    let signature = usage::sign(
        &mut machine.tpm,
        &machine.parent,
        &usage,
        &approvers,
        Approved {
            boot_key: &read_key(&boot),
            boot: &boot_approval,
            signer: 0,
            image: &image_approval,
        },
        message,
    )
    .expect("signed");
    assert!(ecdsa_verified(public.curve, &public.spki, message, &signature).expect("a key"));
}
