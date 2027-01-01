// SPDX-License-Identifier: Apache-2.0

//! The journal's anchor key and the moment it is bound to, held to a
//! software TPM (`swtpm`) and to systemd's own sealing (decision 0065 as
//! amended 2026-12-23; roadmap M4.123, requirement R1 of the sealer).
//!
//! Oracles, run in groups of their own by the mechanism stage: each needs
//! `swtpm`, `tpm2-tools` and `openssl`, the first `systemd-creds` and
//! `unshare` too. A machine's moment is made as the stub and systemd make
//! it: PCR 7 extended as a firmware measures Secure Boot, PCR 11 as the
//! stub measures an image, and the image's PCR-policy key -- made for the
//! run by OpenSSL -- signing PCR 11's policy as `atomos_engine::pcr_policy`
//! signs it, written as systemd-measure writes it.

mod common;
#[path = "common/lockout.rs"]
mod lockout;

use std::path::Path;

use atomos_cryptography::public_key::{Curve, ecdsa_verified};
use atomos_cryptography::tpm::{self, Device, SigningKey, Tpm};
use atomos_testkit::tpm::{Emulator as SoftwareTpm, Interposed, PARENTS, verified_by_openssl};
use atomos_tpm::Error;
use atomos_tpm::checkpoint;
use atomos_tpm::key::{self, ATTRIBUTES, KeyBlob};
use atomos_tpm::parent::{self, HANDLE};
use atomos_tpm::policy::{Moment, SignedPolicy};

use common::{ImageKey, opened, parent_of, refused_by_the_tpm};

/// What PCR `pcr` holds.
fn pcr(tpm: &mut Tpm, pcr: u8) -> [u8; 32] {
    tpm.pcrs(&[pcr]).expect("read")[0]
}

/// A machine in its moment: the TPM started with `parent` kept, PCR 7 and
/// PCR 11 measured, the image's signature of PCR 11 read.
struct Machine {
    tpm: SoftwareTpm,
    image: ImageKey,
    signature: Vec<u8>,
}

impl Machine {
    /// A machine in `directory`, its parent of `template`.
    fn in_its_moment(directory: &Path, template: &str) -> Self {
        let tpm = SoftwareTpm::started(directory);
        tpm.with_parent(template, directory);
        let image = ImageKey::made(directory, "image");
        let signature = measured(&tpm, &image, directory);
        Self {
            tpm,
            image,
            signature,
        }
    }
}

/// PCR 7 and PCR 11 of `tpm` measured as a firmware and the stub measure
/// them, and PCR 11's value signed by `image`.
fn measured(tpm: &SoftwareTpm, image: &ImageKey, directory: &Path) -> Vec<u8> {
    tpm.extend(7, b"secure boot, with the project's db");
    tpm.extend(11, b".linux\0");
    tpm.extend(11, b"the kernel");
    let value = pcr(&mut opened(tpm), 11);
    image.signed(&value, b"", directory)
}

/// `message` signed in the machine's moment by the anchor key named
/// `name`, as the signer asks.
fn signed(machine: &Machine, name: &[u8], message: &[u8]) -> Result<Vec<u8>, Error> {
    signed_on(&mut opened(&machine.tpm), machine, name, message)
}

/// The anchor key made in the machine's moment: its public half and area.
fn made(machine: &Machine) -> key::Anchor {
    let mut tpm = opened(&machine.tpm);
    let parent = parent_of(&mut tpm);
    let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
    key::create(&mut tpm, &parent, &moment).expect("made")
}

/// The transient objects the TPM holds, as `tpm2_getcap` lists them: none
/// where every key made was let go of.
fn transient(tpm: &SoftwareTpm) -> String {
    let out = tpm.asked("tpm2_getcap", &["handles-transient"]);
    assert!(out.status.success(), "{out:?}");
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

/// `signature` verified over `message` by OpenSSL's own verifier, the
/// reference, against `public`.
fn openssl_verifies(public: &key::Public, message: &[u8], signature: &[u8], directory: &Path) {
    let digest = match public.curve {
        Curve::P256 => "sha256",
        Curve::P384 => "sha384",
    };
    assert!(verified_by_openssl(
        &public.spki,
        digest,
        message,
        signature,
        directory
    ));
}

/// Verifies: REQ-TPM-2. Technique: differential. Oracle: reference.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools, systemd-creds, unshare and openssl, and the mechanism stage runs it"]
fn the_moment_s_digest_is_the_policy_systemd_creds_seals_to() {
    // The credential systemd 257 seals as decision 0065 seals
    // -- to the image's key for PCR 11, to PCR 7 and PCR 12 by value --
    // carries its policy in its TPM header; the moment's digest, worked out
    // without a TPM, is that digest, byte for byte, under the PCR 7 the TPM
    // holds.
    let directory = atomos_testkit::shallow::directory("tpm-moment").expect("a directory");
    let tpm = SoftwareTpm::started(directory.path());
    tpm.extend(7, b"secure boot, with the project's db");
    let image = ImageKey::made(directory.path(), "image");
    let plain = directory.path().join("plain");
    let sealed = directory.path().join("sealed");
    std::fs::write(&plain, b"a secret").expect("written");
    let out = atomos_testkit::run::command("unshare")
        .args([
            "-r",
            "systemd-creds",
            "encrypt",
            "--with-key=tpm2-with-public-key",
        ])
        .arg(format!("--tpm2-public-key={}", image.0.public().display()))
        .args([
            "--tpm2-public-key-pcrs=11",
            "--tpm2-pcrs=7+12",
            "--name=moment",
        ])
        .arg(format!("--tpm2-device={}", tpm.tcti()))
        .arg(&plain)
        .arg(&sealed)
        .output()
        .expect("systemd-creds runs");
    assert!(out.status.success(), "{out:?}");
    let header = credential_policy(&std::fs::read(&sealed).expect("read"));
    let secure_boot = pcr(&mut opened(&tpm), 7);
    assert_eq!(
        Moment::new(image.key(), secure_boot).digest().to_vec(),
        header
    );
}

/// The policy digest of the TPM's header of a credential `systemd-creds`
/// 257 wrote, in base64 (`src/shared/creds-util.c`): after the
/// credential's header -- its ID, four sizes, the IV, padded to eight --
/// the PCR mask (8), the bank (2), the primary's algorithm (2), the blob's
/// and the policy's sizes (4 each), the blob, the policy.
fn credential_policy(file: &[u8]) -> Vec<u8> {
    let text: String = std::str::from_utf8(file)
        .expect("text")
        .split_ascii_whitespace()
        .collect();
    let bytes = atomos_cryptography::base64::decode(&text).expect("base64");
    let u32_at = |at: usize| {
        usize::try_from(u32::from_le_bytes(
            bytes[at..at + 4].try_into().expect("four"),
        ))
        .expect("a size")
    };
    let iv = u32_at(24);
    let tpm_header = (32 + iv).div_ceil(8) * 8;
    let blob = u32_at(tpm_header + 12);
    let policy = u32_at(tpm_header + 16);
    let at = tpm_header + 20 + blob;
    bytes[at..at + policy].to_vec()
}

/// Verifies: REQ-TPM-4, REQ-TPM-39, REQ-TPM-1. Technique: scenario.
/// Oracle: reference (OpenSSL's verifier; TPM 2.0 Part 1, §26: the same
/// template makes the same key from the hierarchy's seed).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_anchor_key_signs_in_the_moment_and_again_after_a_power_loss_with_nothing_of_it_kept() {
    // R1, decision 0065: the anchor key made from its template in the moment
    // signs a boot's start there -- OpenSSL verifies it over the public
    // half it was answered with --, is checked by its name, and signs again
    // after the power was lost and the same boot measured again, nothing of
    // it kept anywhere: the TPM makes the same key from the same template
    // (TPM 2.0 Part 1, §26). Its sessions salted by systemd's ECC P-256
    // parent and the TCG's RSA-2048 one alike.
    for template in PARENTS {
        let directory = atomos_testkit::shallow::directory("tpm-anchor").expect("a directory");
        let machine = Machine::in_its_moment(directory.path(), template);
        let key::Anchor { public, area } = made(&machine);
        assert_eq!(public.curve, Curve::P384, "swtpm offers P-384 ({template})");
        let message = b"atomos journal boot start v1\0the first boot";
        let signature = signed(&machine, &public.name, message).expect("signed in the moment");
        assert!(ecdsa_verified(public.curve, &public.spki, message, &signature).expect("checked"));
        openssl_verifies(&public, message, &signature, directory.path());

        let mut tpm = opened(&machine.tpm);
        let parent = parent_of(&mut tpm);
        let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
        let checked = key::check(&mut tpm, &parent, &moment, &public.name).expect("checked");
        assert_eq!(
            checked,
            key::Anchor {
                public: public.clone(),
                area: area.clone()
            }
        );
        // Its public area, read as a verifier reads it: the anchor key's
        // attributes and the moment's policy, its name the area's digest.
        let read = atomos_attestation::public::Public::read_sized(&area).expect("an area");
        assert_eq!(read.attributes, ATTRIBUTES);
        assert_eq!(read.policy, moment.digest().to_vec());
        assert_eq!(read.name().expect("its name"), public.name);
        drop(tpm);
        assert_eq!(transient(&machine.tpm), "", "every key made was let go of");

        let Machine { tpm, image, .. } = machine;
        let restarted = SoftwareTpm::on(tpm.lost_power());
        let signature = measured(&restarted, &image, directory.path());
        let machine = Machine {
            tpm: restarted,
            image,
            signature,
        };
        let second = b"atomos journal boot start v1\0the second boot";
        let again = signed(&machine, &public.name, second).expect("signed after the power loss");
        assert!(ecdsa_verified(public.curve, &public.spki, second, &again).expect("checked"));
        openssl_verifies(&public, second, &again, directory.path());
    }
}

/// The halves of `blob`, as the binding loads them.
fn tpm_pair(blob: &KeyBlob) -> tpm::KeyPair {
    let bytes = blob.to_bytes();
    let public = 2 + usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    tpm::KeyPair {
        public: bytes[..public].to_vec(),
        wrapped: bytes[public..].to_vec(),
    }
}

/// Verifies: REQ-TPM-32. Technique: partition. Oracle: reference (OpenSSL
/// verifies the signature; TPM 2.0 Part 1 §19.6.4: a key's USER role by
/// its empty authorization where `userWithAuth` is set).
///
/// The brake log's checkpoint key, made under the storage parent, signs a
/// checkpoint's message with no moment begun -- no PCR measured, no image's
/// key; a key of its attributes but with a policy is refused as another
/// key, naming the policy; and a digest of another length than the key's
/// curve signs is refused before the TPM is asked.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_checkpoint_key_signs_with_no_moment_and_a_key_with_a_policy_is_not_it() {
    let directory = atomos_testkit::shallow::directory("tpm-checkpoint").expect("a directory");
    let emulator = SoftwareTpm::started(directory.path());
    emulator.with_parent(PARENTS[0], directory.path());
    let mut tpm = opened(&emulator);
    let parent = parent::take(&mut tpm).expect("a parent");
    let (blob, public) = checkpoint::create(&mut tpm, &parent).expect("made");
    let message = checkpoint::message(3, [1; 32], Some(2), None);
    let signature = checkpoint::sign(&mut tpm, &parent, &blob, &message).expect("signed");
    openssl_verifies(&public, &message, &signature, directory.path());
    let pair = tpm
        .create(
            HANDLE,
            &tpm::Template {
                attributes: checkpoint::ATTRIBUTES,
                curve: public.curve,
                policy: Some([7; 32]),
            },
        )
        .expect("made");
    let policied = KeyBlob::read(&[pair.public, pair.wrapped].concat()).expect("a kept key");
    match checkpoint::sign(&mut tpm, &parent, &policied, &message) {
        Err(Error::NotTheKey { key, why }) => {
            assert_eq!(key, "the brake log's checkpoint key");
            assert_eq!(why, format!("it has the policy {}", "07".repeat(32)));
        }
        other => panic!("a key with a policy was to be refused: {other:?}"),
    }
    let short = tpm.sign_with_empty_authorization(HANDLE, &tpm_pair(&blob), public.curve, &[0; 20]);
    assert!(
        matches!(&short, Err(tpm::Error::Unfit(why)) if why.starts_with("a digest of 20 bytes")),
        "{short:?}"
    );
}

/// Verifies: REQ-TPM-4. Technique: state-transition, partition. Oracle: observation.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_moment_ends_at_sysinit_and_holds_under_no_other_secure_boot_configuration_or_key() {
    // Decision 0065: what is bound to the moment is usable in it alone. The
    // TPM itself refuses the policy -- TPM_RC_POLICY_FAIL or TPM_RC_VALUE,
    // named -- once systemd measured `sysinit` into PCR 11, under another
    // PCR 7, with PCR 12 at anything but noughts, and under a policy
    // another key signed.
    let message = b"atomos journal boot start v1\0a boot";
    let fresh = |name: &str| {
        let directory = atomos_testkit::shallow::directory(name).expect("a directory");
        let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
        let anchor = made(&machine).public.name;
        signed(&machine, &anchor, message).expect("signed in the moment");
        (directory, machine, anchor)
    };

    let (_directory, machine, anchor) = fresh("tpm-sysinit");
    machine.tpm.extend(11, b"sysinit");
    let why = refused_by_the_tpm(signed(&machine, &anchor, message));
    assert!(
        why.contains("TPM2_PolicyAuthorize") || why.contains("TPM2_Sign"),
        "{why}"
    );

    // Under another PCR 7 the moment's template makes another key, which is
    // asked nothing; the key of the PCR 7 it was made under, made again from
    // its own template, is refused by the TPM.
    let (_directory, machine, anchor) = fresh("tpm-secure-boot");
    let mut tpm = opened(&machine.tpm);
    let before = Moment::new(machine.image.key(), pcr(&mut tpm, 7));
    drop(tpm);
    machine.tpm.extend(7, b"a db with another key in it");
    match signed(&machine, &anchor, message) {
        Err(Error::NotTheKey { why, .. }) => {
            assert!(why.contains("another Secure Boot state"), "{why}");
        }
        other => panic!("the key of another PCR 7 was to be refused: {other:?}"),
    }
    let mut tpm = opened(&machine.tpm);
    let parent = parent_of(&mut tpm);
    let now = pcr(&mut tpm, 11);
    let policy = SignedPolicy::read(&machine.signature, before.key(), Some(&now)).expect("read");
    refused_by_the_tpm(key::sign(
        &mut tpm, &parent, &before, &policy, &anchor, message,
    ));
    drop(tpm);

    // PCR 12 is read first by every moment taken from the TPM; held to a
    // moment of PCR 7's value alone, the TPM refuses it too.
    let (_directory, machine, anchor) = fresh("tpm-configured");
    machine.tpm.extend(12, b"rdinit=/bin/sh");
    let mut tpm = opened(&machine.tpm);
    assert!(matches!(
        Moment::of(&mut tpm, machine.image.key()),
        Err(Error::Configured(_))
    ));
    let parent = parent_of(&mut tpm);
    let moment = Moment::new(machine.image.key(), pcr(&mut tpm, 7));
    let now = pcr(&mut tpm, 11);
    let policy = SignedPolicy::read(&machine.signature, moment.key(), Some(&now)).expect("read");
    refused_by_the_tpm(key::sign(
        &mut tpm, &parent, &moment, &policy, &anchor, message,
    ));
    drop(tpm);

    // Another key's signature of the same PCR 11, named as the image's.
    let (directory, machine, anchor) = fresh("tpm-other-key");
    let other = ImageKey::made(directory.path(), "other");
    let now = pcr(&mut opened(&machine.tpm), 11);
    let forged = other.signed(&now, b"", directory.path());
    let forged = String::from_utf8(forged)
        .expect("text")
        .replace(
            &atomos_hexadecimal::encode(other.key().fingerprint()),
            &atomos_hexadecimal::encode(machine.image.key().fingerprint()),
        )
        .into_bytes();
    let forged = Machine {
        signature: forged,
        ..machine
    };
    refused_by_the_tpm(signed(&forged, &anchor, message));
}

/// Verifies: REQ-TPM-4. Technique: fault-injection. Oracle: observation.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_anchor_key_signs_where_the_tpm_is_in_dictionary_attack_lockout() {
    // noDA (research device-identity-spikes/repro-da.sh): a TPM in lockout
    // refuses every key without noDA, and the journal's anchor is needed
    // most on a machine somebody tried passwords on. A key without noDA,
    // its authorization value tried wrong until the TPM locks out, puts it
    // there; the anchor key still signs.
    let directory = atomos_testkit::shallow::directory("tpm-lockout").expect("a directory");
    let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
    let public = made(&machine).public;
    lockout::locked_out(&machine.tpm, directory.path());
    let message = b"atomos journal boot start v1\0in lockout";
    let signature = signed(&machine, &public.name, message).expect("signed in lockout");
    assert!(ecdsa_verified(public.curve, &public.spki, message, &signature).expect("checked"));
}

/// Verifies: REQ-TPM-1. Technique: partition. Oracle: observation.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_handle_without_a_storage_key_is_refused_naming_what_is_there() {
    let directory = atomos_testkit::shallow::directory("tpm-parent").expect("a directory");
    let tpm = SoftwareTpm::started(directory.path());
    let mut empty = opened(&tpm);
    assert_eq!(
        parent::take(&mut empty),
        Err(Error::Tpm(tpm::Error::Empty(HANDLE)))
    );
    drop(empty);
    // None made where another system set the owner's authorization, which
    // keeps anything from making one: said so (REQ-TPM-23).
    tpm.tool("tpm2_changeauth", &["-c", "o", "another-system-s"]);
    let mut owned = opened(&tpm);
    let refused = parent::take(&mut owned);
    assert_eq!(refused, Err(Error::OwnerElsewhere { handle: HANDLE }));
    assert!(
        refused
            .map_err(|error| error.to_string())
            .is_err_and(|said| {
                said.contains(
            "the TPM's owner hierarchy has an authorization nothing on this machine was given -- \
             another system set it"
        )
            })
    );
    drop(owned);
    tpm.tool("tpm2_changeauth", &["-c", "o", "-p", "another-system-s"]);
    // A signing key kept at the handle: no storage key.
    let context = directory.path().join("signing.ctx");
    tpm.tool(
        "tpm2_createprimary",
        &[
            "-C",
            "o",
            "-G",
            "ecc256",
            "-a",
            "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign",
            "-c",
            &context.display().to_string(),
        ],
    );
    tpm.tool(
        "tpm2_evictcontrol",
        &[
            "-C",
            "o",
            "-c",
            &context.display().to_string(),
            &format!("{HANDLE:#x}"),
        ],
    );
    let refused = parent::take(&mut opened(&tpm))
        .expect_err("refused")
        .to_string();
    assert!(
        refused.contains("without restricted, decrypt, noDA"),
        "{refused}"
    );
}

/// An object of `kind` -- `tpm2_createprimary`'s `-G` -- with `attributes`
/// made and kept at `handle` of `emulator`.
fn kept_object(
    emulator: &SoftwareTpm,
    kind: &str,
    attributes: &str,
    handle: &str,
    directory: &Path,
) {
    let context = directory.join(format!("{kind}.ctx")).display().to_string();
    emulator.tool(
        "tpm2_createprimary",
        &["-C", "o", "-G", kind, "-a", attributes, "-c", &context],
    );
    emulator.tool("tpm2_evictcontrol", &["-C", "o", "-c", &context, handle]);
    emulator.tool("tpm2_flushcontext", &["-t"]);
}

/// A step that authorises by a key of `modulus` bytes with a signature of
/// `signature` bytes, both of no key's.
fn authorised(modulus: usize, signature: usize) -> [tpm::Step; 1] {
    [tpm::Step::Authorise(tpm::Authorization {
        approved: [0; 32],
        reference: Vec::new(),
        modulus: vec![0xc5; modulus],
        signature: vec![0x5c; signature],
    })]
}
/// Verifies: REQ-TPM-6. Technique: error guessing. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn what_the_tpm_cannot_take_is_refused_before_it_is_asked_and_a_silent_tpm_by_the_command() {
    let directory = atomos_testkit::shallow::directory("tpm-refusals").expect("a directory");
    let emulator = SoftwareTpm::started(directory.path());
    emulator.with_parent(PARENTS[0], directory.path());
    let made = "fixedtpm|fixedparent|sensitivedataorigin|userwithauth";
    // A keyed hash, a symmetric key, an ECC key that only decrypts.
    for (kind, role, handle) in [
        ("hmac", "sign", "0x81000010"),
        ("aes128cfb", "decrypt", "0x81000011"),
        ("ecc256", "decrypt", "0x81000012"),
    ] {
        let attributes = format!("{made}|{role}");
        kept_object(&emulator, kind, &attributes, handle, directory.path());
    }
    let mut tpm = opened(&emulator);
    assert_eq!(format!("{tpm:?}"), "Tpm");
    // Objects of other kinds, by their TCG identifiers: keyed hash, symmetric.
    assert_eq!(
        tpm.persistent(0x8100_0010).expect("kept").kind,
        tpm::Kind::Other(0x0008)
    );
    assert_eq!(
        tpm.persistent(0x8100_0011).expect("kept").kind,
        tpm::Kind::Other(0x0025)
    );
    assert_eq!(
        tpm.persistent(0x8000_0001),
        Err(tpm::Error::Unfit(
            "0x80000001 is no persistent handle (0x81000000 to 0x81ffffff)".to_owned()
        ))
    );
    assert_eq!(tpm.offers(Curve::P256), Ok(true));
    // A key whose policy no session below satisfies: each is refused first.
    let template = tpm::Template {
        attributes: ATTRIBUTES,
        curve: Curve::P256,
        policy: Some([0; 32]),
    };
    let pair = tpm.create(HANDLE, &template).expect("made");
    // Halves that are none, and parents that are none: a keyed hash salts
    // no session, a key that is no storage key parents nothing.
    let garbled = tpm::KeyPair {
        public: vec![0, 1, 0],
        wrapped: pair.wrapped.clone(),
    };
    assert_eq!(
        tpm.loaded(HANDLE, &garbled),
        Err(tpm::Error::Unmarshalled("TPM2B_PUBLIC"))
    );
    let refused = refusal(tpm.create(0x8100_0010, &template));
    assert!(
        refused.starts_with("the TPM refused TPM2_StartAuthSession: "),
        "{refused}"
    );
    let refused = refusal(tpm.create(0x8100_0012, &template));
    assert!(
        refused.starts_with("the TPM refused TPM2_Create: "),
        "{refused}"
    );
    let unfit = |tpm: &mut Tpm, policy: &[tpm::Step], digest: &[u8]| {
        tpm.sign(HANDLE, SigningKey::Kept(&pair), Curve::P256, policy, digest)
            .err()
            .map(|error| error.to_string())
    };
    assert_eq!(
        unfit(&mut tpm, &[], &[0; 48]),
        Some("a digest of 48 bytes, where P-256 signs one of 32".to_owned())
    );
    assert_eq!(
        unfit(&mut tpm, &[tpm::Step::Pcrs(vec![24])], &[0; 32]),
        Some("PCR 24 is beyond the 24 a TPM has".to_owned())
    );
    assert_eq!(
        unfit(&mut tpm, &authorised(513, 256), &[0; 32]),
        Some("the approved policy's key is no RSA-2048 key".to_owned())
    );
    assert_eq!(
        unfit(&mut tpm, &authorised(256, 513), &[0; 32]),
        Some("the approved policy's signature is no RSA-2048 signature".to_owned())
    );
    // A modulus of another size than the key's 2048 bits (TPM_RC_KEY).
    let refused = unfit(&mut tpm, &authorised(128, 256), &[0; 32]).unwrap_or_default();
    assert!(
        refused.starts_with("the TPM refused TPM2_LoadExternal: "),
        "{refused}"
    );
    // The TPM gone: each command is refused by its name.
    let _state = emulator.lost_power();
    let silent = [
        tpm.pcrs(&[7]).map(drop),
        tpm.persistent(HANDLE).map(drop),
        tpm.offers(Curve::P384).map(drop),
    ];
    let commands = ["TPM2_PCR_Read", "TPM2_ReadPublic", "TPM2_TestParms"];
    for (answer, command) in silent.into_iter().zip(commands) {
        let said = refusal(answer);
        assert!(
            said.starts_with(&format!("the TPM refused {command}: ")),
            "{said}"
        );
    }
}

/// What `result` was refused with, said; empty where it was not.
fn refusal<T>(result: Result<T, tpm::Error>) -> String {
    result
        .err()
        .map_or_else(String::new, |error| error.to_string())
}

/// Verifies: REQ-TPM-6. Technique: fault-injection. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_tpm_whose_sha_256_bank_is_not_active_is_refused_naming_the_bank() {
    let directory = atomos_testkit::shallow::directory("tpm-bank").expect("a directory");
    let emulator = SoftwareTpm::started(directory.path());
    emulator.tool("tpm2_pcrallocate", &["sha1:all+sha256:none"]);
    // The allocation holds from the TPM's next start.
    let emulator = SoftwareTpm::on(emulator.lost_power());
    assert_eq!(
        refusal(opened(&emulator).pcrs(&[7])),
        "the TPM refused TPM2_PCR_Read: no SHA-256 value for PCR 7: is the bank active?"
    );
}

/// Verifies: REQ-TPM-4. Technique: partition. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_anchor_key_checked_under_another_image_s_key_is_not_this_moment_s() {
    let directory = atomos_testkit::shallow::directory("tpm-check").expect("a directory");
    let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
    let anchor = made(&machine);
    let mut tpm = opened(&machine.tpm);
    let parent = parent_of(&mut tpm);
    let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
    assert_eq!(
        key::check(&mut tpm, &parent, &moment, &anchor.public.name),
        Ok(anchor.clone())
    );
    let other = ImageKey::made(directory.path(), "other");
    let elsewhere = Moment::of(&mut tpm, other.key()).expect("another moment");
    let refused = key::check(&mut tpm, &parent, &elsewhere, &anchor.public.name)
        .expect_err("refused")
        .to_string();
    assert!(
        refused.contains(&format!(
            "not {}",
            atomos_hexadecimal::encode(&anchor.public.name)
        )) && refused.contains("another image's PCR-policy key"),
        "{refused}"
    );
}

/// Verifies: REQ-TPM-39, REQ-TPM-4. Technique: scenario, partition.
/// Oracle: specification (TPM 2.0 Part 1, §26: a primary object is derived
/// from its hierarchy's seed and its template, so the same template makes
/// the same key, and a template another in its `unique` another key).
///
/// The anchor key made twice from its template is one key -- the same
/// public area, the same name --, each use one `TPM2_CreatePrimary` and
/// never a `TPM2_Create` or a `TPM2_Load`; it signs by the name it was
/// answered; a template of another `unique` -- a rotation -- makes another
/// key, which the anchor's template does not sign as, asking the TPM to
/// sign nothing; and nothing made stays in the TPM.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_anchor_key_is_one_key_from_its_template_made_at_each_use_and_another_unique_another() {
    let directory = atomos_testkit::shallow::directory("tpm-primary").expect("a directory");
    let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
    let interposed = Interposed::before(&machine.tpm);
    let mut tpm = through(&interposed);
    let parent = parent_of(&mut tpm);
    let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
    // Each count since the one before: the stand-in forgets what it counted.
    let made_by = |interposed: &Interposed| {
        interposed.asked_each([TPM_CC_CREATE_PRIMARY, TPM_CC_CREATE, TPM_CC_LOAD])
    };
    let first = key::create(&mut tpm, &parent, &moment).expect("made");
    assert_eq!(made_by(&interposed), [1, 0, 0]);
    let again = key::create(&mut tpm, &parent, &moment).expect("made again");
    assert_eq!(again, first, "one key from one template");
    assert_eq!(
        key::check(&mut tpm, &parent, &moment, &first.public.name),
        Ok(first.clone())
    );
    assert_eq!(made_by(&interposed), [2, 0, 0]);
    let message = b"atomos journal boot start v1\0a boot signed by its name";
    let now = pcr(&mut tpm, 11);
    let policy = SignedPolicy::read(&machine.signature, moment.key(), Some(&now)).expect("read");
    let signature = key::sign(
        &mut tpm,
        &parent,
        &moment,
        &policy,
        &first.public.name,
        message,
    )
    .expect("signed");
    assert_eq!(made_by(&interposed), [1, 0, 0]);
    openssl_verifies(&first.public, message, &signature, directory.path());

    let mut rotated = key::template(&moment, first.public.curve);
    rotated.unique[22] = b'2';
    assert_eq!(&rotated.unique[..23], b"atomos journal anchor 2");
    let (other, _) = tpm.primary(parent.handle(), &rotated).expect("made");
    let (anchor, _) = tpm
        .primary(parent.handle(), &key::template(&moment, first.public.curve))
        .expect("made");
    assert_eq!(anchor.name, first.public.name);
    assert_ne!(other.name, anchor.name);
    assert_ne!(other.kind, anchor.kind, "another point");
    assert_eq!(made_by(&interposed), [2, 0, 0]);
    match key::sign(&mut tpm, &parent, &moment, &policy, &other.name, message) {
        Err(Error::NotTheKey { why, .. }) => assert!(
            why.contains(&format!(
                "named {}, not {}",
                atomos_hexadecimal::encode(&first.public.name),
                atomos_hexadecimal::encode(&other.name)
            )),
            "{why}"
        ),
        answered => panic!("another key's name was to be refused: {answered:?}"),
    }
    assert_eq!(
        interposed.asked_each([TPM_CC_CREATE_PRIMARY, TPM_CC_SIGN]),
        [1, 0],
        "made once, asked to sign nothing"
    );
    drop(tpm);
    assert_eq!(transient(&machine.tpm), "", "every key made was let go of");
}

/// Verifies: REQ-TPM-39. Technique: differential. Oracle: reference
/// (tpm2-tools' `tpm2_createprimary`; TPM 2.0 Part 1, §26).
///
/// `tpm2_createprimary`, given the anchor key's template -- its attributes,
/// the moment's digest as its policy, its curve and scheme, its `unique` --
/// makes in the owner hierarchy the key atomos made: of the same name.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn tpm2_tools_make_the_anchor_key_from_its_template_as_atomos_does() {
    let directory = atomos_testkit::shallow::directory("tpm-tools").expect("a directory");
    let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
    let anchor = made(&machine);
    assert_eq!(anchor.public.curve, Curve::P384);
    let moment = Moment::of(&mut opened(&machine.tpm), machine.image.key()).expect("the moment");
    let at = |file: &str| directory.path().join(file).display().to_string();
    std::fs::write(at("policy"), moment.digest()).expect("written");
    // The unique field as tpm2-tools reads it: a `TPMS_ECC_POINT` as the
    // stack's C structure lays it out, each `TPM2B_ECC_PARAMETER` its size
    // in little-endian order and a buffer of 128 bytes.
    let mut unique = vec![32, 0];
    unique.extend_from_slice(&key::UNIQUE);
    unique.resize(2 + 128 + 2 + 128, 0);
    std::fs::write(at("unique"), unique).expect("written");
    machine.tpm.tool(
        "tpm2_createprimary",
        &[
            "-C",
            "o",
            "-g",
            "sha256",
            "-G",
            "ecc384:ecdsa-sha384",
            "-a",
            "fixedtpm|fixedparent|sensitivedataorigin|noda|sign",
            "-L",
            &at("policy"),
            "-u",
            &at("unique"),
            "-c",
            &at("primary.ctx"),
        ],
    );
    machine.tpm.tool(
        "tpm2_readpublic",
        &["-c", &at("primary.ctx"), "-n", &at("name")],
    );
    machine.tpm.tool("tpm2_flushcontext", &["-t"]);
    assert_eq!(
        std::fs::read(at("name")).expect("read"),
        anchor.public.name,
        "tpm2-tools made another key from the template"
    );
}

/// Verifies: REQ-TPM-39. Technique: partition. Oracle: specification
/// (TPM 2.0 Part 3, §24.1: `TPM2_CreatePrimary` is authorised by the
/// hierarchy's authorization; Part 1, §26).
///
/// The anchor key is made again at each use by the owner hierarchy's
/// empty authorization. Where another system set one, making the key,
/// checking it and signing by it are each refused by the TPM, the refusal
/// naming the owner's authorization, and nothing is signed.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_owner_authorization_another_system_set_refuses_the_anchor_key_saying_so() {
    let directory = atomos_testkit::shallow::directory("tpm-owner").expect("a directory");
    let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
    let anchor = made(&machine);
    machine
        .tpm
        .tool("tpm2_changeauth", &["-c", "o", "another-system-s-value"]);
    let mut tpm = opened(&machine.tpm);
    let parent = parent_of(&mut tpm);
    let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
    let made = key::create(&mut tpm, &parent, &moment).map(|_| ());
    let checked = key::check(&mut tpm, &parent, &moment, &anchor.public.name).map(|_| ());
    drop(tpm);
    let signed = signed(&machine, &anchor.public.name, b"a boot's start").map(|_| ());
    for refused in [made, checked, signed] {
        match refused {
            Err(Error::Tpm(tpm::Error::Refused { command, answer })) => {
                assert_eq!(command, "TPM2_CreatePrimary");
                assert!(
                    answer.ends_with(
                        ": the owner hierarchy's authorization is not the one given -- another \
                         system set one"
                    ),
                    "{answer}"
                );
            }
            other => panic!("the TPM was to refuse the owner's authorization: {other:?}"),
        }
    }
    assert_eq!(transient(&machine.tpm), "", "nothing was left made");
}

/// The TPM's command codes and response codes the stand-in below answers
/// with (TPM 2.0 Part 2, §6.5 and §6.6).
const TPM_CC_SIGN: u32 = 0x0000_015d;
const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_READ_PUBLIC: u32 = 0x0000_0173;
const TPM_CC_POLICY_PCR: u32 = 0x0000_017f;
const TPM_CC_TEST_PARMS: u32 = 0x0000_018a;
/// `TPM_RC_FAILURE`: the TPM is in failure mode.
const TPM_RC_FAILURE: u32 = 0x0000_0101;
/// `TPM_RC_PCR_CHANGED`: a PCR was measured while the session was open.
const TPM_RC_PCR_CHANGED: u32 = 0x0000_0128;
/// `TPM_RC_CURVE` of the command's first parameter: a curve the TPM does
/// not offer.
const TPM_RC_CURVE_OF_THE_PARAMETERS: u32 = 0x0000_01e6;

/// The TPM behind `interposed`, opened as a program of the crate opens one.
fn through(interposed: &Interposed) -> Tpm {
    Tpm::open(Device::Emulator {
        port: interposed.port(),
    })
    .expect("the TPM answers")
}

/// `message` signed in the machine's moment by the anchor key named
/// `name`, on `tpm`.
fn signed_on(
    tpm: &mut Tpm,
    machine: &Machine,
    name: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let parent = parent::take(tpm)?;
    let moment = Moment::of(tpm, machine.image.key())?;
    let now = pcr(tpm, 11);
    let policy = SignedPolicy::read(&machine.signature, moment.key(), Some(&now))?;
    key::sign(tpm, &parent, &moment, &policy, name, message)
}

/// Verifies: REQ-TPM-4. Technique: fault-injection. Oracle: reference.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_tpm_without_p_384_has_the_anchor_key_made_and_signing_on_p_256() {
    // The emulator offers P-384; the stand-in answers TPM2_TestParms for it
    // as a TPM without the curve does (TPM_RC_CURVE), so the key is made on
    // P-256, and its signature is held to OpenSSL's verifier.
    let directory = atomos_testkit::shallow::directory("tpm-p256").expect("a directory");
    let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
    let interposed = Interposed::before(&machine.tpm);
    interposed
        .answering(|code| (code == TPM_CC_TEST_PARMS).then_some(TPM_RC_CURVE_OF_THE_PARAMETERS));
    let mut tpm = through(&interposed);
    assert_eq!(tpm.offers(Curve::P384), Ok(false));
    let parent = parent_of(&mut tpm);
    let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
    let public = key::create(&mut tpm, &parent, &moment)
        .expect("made")
        .public;
    assert_eq!(public.curve, Curve::P256);
    let message = b"atomos journal boot start v1\0a boot on a TPM without P-384";
    let signature =
        signed_on(&mut tpm, &machine, &public.name, message).expect("signed in the moment");
    openssl_verifies(&public, message, &signature, directory.path());
}

/// Verifies: REQ-TPM-6. Technique: fault-injection, boundary. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_session_a_measurement_broke_is_started_again_and_after_30_refused_said() {
    // TPM2_Sign answered TPM_RC_PCR_CHANGED as a TPM does where a PCR was
    // measured during the session (systemd's early units beside the
    // caller): once, and the next session signs; every time, and the 30th
    // refusal is the last command asked.
    let directory = atomos_testkit::shallow::directory("tpm-changed").expect("a directory");
    let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
    let public = made(&machine).public;
    let interposed = Interposed::before(&machine.tpm);
    let mut tpm = through(&interposed);
    let mut first = true;
    interposed.answering(move |code| {
        (code == TPM_CC_SIGN && std::mem::take(&mut first)).then_some(TPM_RC_PCR_CHANGED)
    });
    let message = b"atomos journal boot start v1\0a boot measured beside";
    let signature = signed_on(&mut tpm, &machine, &public.name, message).expect("signed again");
    assert_eq!(interposed.asked(TPM_CC_SIGN), 2);
    openssl_verifies(&public, message, &signature, directory.path());
    interposed.answering(|code| (code == TPM_CC_SIGN).then_some(TPM_RC_PCR_CHANGED));
    let refused = signed_on(&mut tpm, &machine, &public.name, message);
    assert_eq!(interposed.asked(TPM_CC_SIGN), 30);
    assert_eq!(
        refused,
        Err(Error::Tpm(tpm::Error::PcrsChanged("TPM2_Sign", 30)))
    );
    assert_eq!(
        refused.map_err(|error| error.to_string()),
        Err(
            "a PCR was measured during each of 30 attempts at TPM2_Sign, each in a session of its \
             own; the TPM was too busy to ask"
                .to_owned()
        )
    );
}

/// Verifies: REQ-TPM-6, REQ-TPM-39. Technique: fault-injection. Oracle: specification.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn a_command_the_tpm_refuses_after_another_it_answered_is_refused_by_its_name() {
    // The second command of a reading, and a policy's PCR step in a session
    // the TPM started: each refused as a TPM in failure mode refuses it,
    // and said by the command's name, never taken for the first's answer.
    let directory = atomos_testkit::shallow::directory("tpm-midway").expect("a directory");
    let emulator = SoftwareTpm::started(directory.path());
    emulator.with_parent(PARENTS[0], directory.path());
    let interposed = Interposed::before(&emulator);
    let mut tpm = through(&interposed);
    let mut reads = 0;
    interposed.answering(move |code| {
        reads += usize::from(code == TPM_CC_READ_PUBLIC);
        (code == TPM_CC_READ_PUBLIC && reads == 2).then_some(TPM_RC_FAILURE)
    });
    let refused = refusal(tpm.persistent(HANDLE));
    assert!(
        refused.starts_with("the TPM refused TPM2_ReadPublic: "),
        "{refused}"
    );
    assert_eq!(interposed.asked(TPM_CC_READ_PUBLIC), 2);
    interposed.answering(|_| None);
    let template = tpm::Template {
        attributes: ATTRIBUTES,
        curve: Curve::P256,
        policy: Some([0; 32]),
    };
    let pair = tpm.create(HANDLE, &template).expect("made");
    interposed.answering(|code| (code == TPM_CC_POLICY_PCR).then_some(TPM_RC_FAILURE));
    let refused = refusal(tpm.sign(
        HANDLE,
        SigningKey::Kept(&pair),
        Curve::P256,
        &[tpm::Step::Pcrs(vec![7])],
        &[0; 32],
    ));
    assert!(
        refused.starts_with("the TPM refused TPM2_PolicyPCR: "),
        "{refused}"
    );
    assert_eq!(interposed.asked(TPM_CC_POLICY_PCR), 1);
    // A primary the TPM refuses to make for another cause than the owner's
    // authorization: said by the command, never as the owner's.
    interposed.answering(|code| (code == TPM_CC_CREATE_PRIMARY).then_some(TPM_RC_FAILURE));
    let primary = tpm::Primary {
        template,
        unique: key::UNIQUE,
    };
    let refused = refusal(tpm.primary(HANDLE, &primary));
    assert!(
        refused.starts_with("the TPM refused TPM2_CreatePrimary: ")
            && !refused.contains("the owner hierarchy's authorization"),
        "{refused}"
    );
    assert_eq!(interposed.asked(TPM_CC_CREATE_PRIMARY), 1);
}

/// `TPM2_GetRandom`'s command code (TPM 2.0 Part 2, §6.5).
const TPM_CC_GET_RANDOM: u32 = 0x0000_017b;

/// Whether `answer`, a response with sessions (`TPM_ST_SESSIONS`) and one
/// session, has that session's attributes carry `encrypt`
/// (`TPMA_SESSION`, bit 6): the TPM encrypted its first parameter. Laid
/// out as TPM 2.0 Part 1, §18.8, has it: the header's ten bytes, the
/// parameters' size and the parameters, then the session's nonce, its
/// attributes and its HMAC.
fn encrypted_in_its_session(answer: &[u8]) -> bool {
    const TPM_ST_SESSIONS: [u8; 2] = [0x80, 0x02];
    const ENCRYPT: u8 = 0x40;
    let size = |at: usize, wide: usize| {
        answer.get(at..at + wide).map(|bytes| {
            bytes
                .iter()
                .fold(0, |sum, byte| (sum << 8) | usize::from(*byte))
        })
    };
    let Some(parameters) = size(10, 4) else {
        return false;
    };
    let nonce_at = 14 + parameters;
    let Some(nonce) = size(nonce_at, 2) else {
        return false;
    };
    answer.starts_with(&TPM_ST_SESSIONS)
        && answer
            .get(nonce_at + 2 + nonce)
            .is_some_and(|attributes| attributes & ENCRYPT == ENCRYPT)
}

/// Verifies: REQ-VAULT-282. Technique: fault-injection, partition.
/// Oracle: specification. The TPM's random bytes, a source of a device's
/// key (D-20261224-0120): a SHA-256 digest's length, drawn in an encrypted
/// session, another at each draw; a TPM refusing the command is said by its
/// name.
#[test]
#[ignore = "an oracle: needs swtpm and tpm2-tools, and the mechanism stage runs it"]
fn the_tpm_s_random_bytes_are_a_digest_s_length_and_a_refusal_is_said_by_its_name() {
    let directory = atomos_testkit::shallow::directory("tpm-random").expect("a directory");
    let machine = Machine::in_its_moment(directory.path(), PARENTS[0]);
    let interposed = Interposed::before(&machine.tpm);
    let mut tpm = through(&interposed);
    let first = tpm.random(HANDLE).expect("drawn");
    let second = tpm.random(HANDLE).expect("drawn");
    assert_eq!(first.expose_secret().len(), tpm::RANDOM);
    assert_ne!(first.expose_secret(), second.expose_secret());
    assert_eq!(interposed.asked(TPM_CC_GET_RANDOM), 2);
    // On the wire, each answer is in a session that encrypts it: its one
    // session's attributes carry `encrypt`, and the bytes drawn are
    // nowhere in what the wire carried.
    let heard = interposed.heard(TPM_CC_GET_RANDOM);
    assert_eq!(heard.len(), 2);
    for (answer, drawn) in heard.iter().zip([&first, &second]) {
        assert!(encrypted_in_its_session(answer), "{answer:02x?}");
        assert!(
            !answer
                .windows(tpm::RANDOM)
                .any(|window| window == drawn.expose_secret()),
            "the bytes drawn crossed the wire in the clear"
        );
    }
    interposed.answering(|code| (code == TPM_CC_GET_RANDOM).then_some(TPM_RC_FAILURE));
    assert!(matches!(
        tpm.random(HANDLE),
        Err(tpm::Error::Refused {
            command: "TPM2_GetRandom",
            ..
        })
    ));
    // No parent at the handle: nothing is asked of the generator.
    assert!(matches!(tpm.random(0x8100_0fff), Err(tpm::Error::Empty(_))));
}
