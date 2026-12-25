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

use std::io::Write as _;
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::{Arc, Mutex};

use atomos_cryptography::public_key::{Curve, ecdsa_verified};
use atomos_cryptography::tls::Uninterrupted;
use atomos_cryptography::tpm::{self, Device, Tpm};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::tpm::{Emulator as SoftwareTpm, PARENTS, verified_by_openssl};
use atomos_tpm::Error;
use atomos_tpm::key::{self, ATTRIBUTES, KeyBlob};
use atomos_tpm::parent::{self, HANDLE};
use atomos_tpm::policy::{Moment, SignedPolicy};

use common::{ImageKey, message, opened, refused_by_the_tpm};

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

/// `message` signed in the machine's moment by `blob`, as the signer asks.
fn signed(machine: &Machine, blob: &KeyBlob, message: &[u8]) -> Result<Vec<u8>, Error> {
    signed_on(&mut opened(&machine.tpm), machine, blob, message)
}

/// The anchor key made in the machine's moment, with its public half.
fn made(machine: &Machine) -> (KeyBlob, key::Public) {
    let mut tpm = opened(&machine.tpm);
    let parent = parent::take(&mut tpm).expect("a parent");
    let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
    key::create(&mut tpm, &parent, &moment).expect("made")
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

/// Verifies: REQ-TPM-4, REQ-TPM-1. Technique: scenario. Oracle: reference.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_anchor_key_signs_in_the_moment_and_again_after_a_power_loss_under_either_parent() {
    // R1, decision 0065: the anchor key made under the moment signs a
    // boot's start there -- OpenSSL verifies it over the public half it was
    // answered with --, is held to what it was made as, and signs again
    // after the power was lost and the same boot measured again: the kept
    // key outlives the TPM's restart. Under systemd's ECC P-256 parent and
    // the TCG's RSA-2048 one alike.
    for template in PARENTS {
        let directory = atomos_testkit::shallow::directory("tpm-anchor").expect("a directory");
        let machine = Machine::in_its_moment(directory.path(), template);
        let (blob, public) = made(&machine);
        assert_eq!(public.curve, Curve::P384, "swtpm offers P-384 ({template})");
        let message = b"atomos journal boot start v1\0the first boot";
        let signature = signed(&machine, &blob, message).expect("signed in the moment");
        assert!(ecdsa_verified(public.curve, &public.spki, message, &signature).expect("checked"));
        openssl_verifies(&public, message, &signature, directory.path());

        let mut tpm = opened(&machine.tpm);
        let parent = parent::take(&mut tpm).expect("a parent");
        let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
        let checked = key::check(&mut tpm, &parent, &blob, &moment).expect("checked");
        assert_eq!(checked, public);
        let loaded = tpm
            .loaded(parent.handle(), &tpm_pair(&blob))
            .expect("loaded");
        assert_eq!(loaded.attributes, ATTRIBUTES);
        assert_eq!(loaded.policy, moment.digest().to_vec());
        drop(tpm);

        let Machine { tpm, image, .. } = machine;
        let restarted = SoftwareTpm::on(tpm.lost_power());
        let signature = measured(&restarted, &image, directory.path());
        let machine = Machine {
            tpm: restarted,
            image,
            signature,
        };
        let second = b"atomos journal boot start v1\0the second boot";
        let again = signed(&machine, &blob, second).expect("signed after the power loss");
        assert!(ecdsa_verified(public.curve, &public.spki, second, &again).expect("checked"));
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
        let (blob, _) = made(&machine);
        signed(&machine, &blob, message).expect("signed in the moment");
        (directory, machine, blob)
    };

    let (_directory, machine, blob) = fresh("tpm-sysinit");
    machine.tpm.extend(11, b"sysinit");
    let why = refused_by_the_tpm(signed(&machine, &blob, message));
    assert!(
        why.contains("TPM2_PolicyAuthorize") || why.contains("TPM2_Sign"),
        "{why}"
    );

    let (_directory, machine, blob) = fresh("tpm-secure-boot");
    machine.tpm.extend(7, b"a db with another key in it");
    refused_by_the_tpm(signed(&machine, &blob, message));

    // PCR 12 is read first by every moment taken from the TPM; held to a
    // moment of PCR 7's value alone, the TPM refuses it too.
    let (_directory, machine, blob) = fresh("tpm-configured");
    machine.tpm.extend(12, b"rdinit=/bin/sh");
    let mut tpm = opened(&machine.tpm);
    assert!(matches!(
        Moment::of(&mut tpm, machine.image.key()),
        Err(Error::Configured(_))
    ));
    let parent = parent::take(&mut tpm).expect("a parent");
    let moment = Moment::new(machine.image.key(), pcr(&mut tpm, 7));
    let now = pcr(&mut tpm, 11);
    let policy = SignedPolicy::read(&machine.signature, moment.key(), Some(&now)).expect("read");
    refused_by_the_tpm(key::sign(
        &mut tpm, &parent, &blob, &moment, &policy, message,
    ));
    drop(tpm);

    // Another key's signature of the same PCR 11, named as the image's.
    let (directory, machine, blob) = fresh("tpm-other-key");
    let other = ImageKey::made(directory.path(), "other");
    let now = pcr(&mut opened(&machine.tpm), 11);
    let forged = other.signed(&now, b"", directory.path());
    let forged = String::from_utf8(forged)
        .expect("text")
        .replace(
            &hex::encode(other.key().fingerprint()),
            &hex::encode(machine.image.key().fingerprint()),
        )
        .into_bytes();
    let forged = Machine {
        signature: forged,
        ..machine
    };
    refused_by_the_tpm(signed(&forged, &blob, message));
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
    let (blob, public) = made(&machine);
    let guarded = directory.path().join("guarded.ctx");
    machine.tpm.tool(
        "tpm2_createprimary",
        &[
            "-C",
            "o",
            "-G",
            "ecc256",
            "-a",
            "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign",
            "-p",
            "the right one",
            "-c",
            &guarded.display().to_string(),
        ],
    );
    machine.tpm.tool("tpm2_flushcontext", &["-t"]);
    let digest = directory.path().join("digest");
    std::fs::write(&digest, [0u8; 32]).expect("written");
    // One failure locks the TPM out, as a machine's does after its own
    // number of them (swtpm's 3 failures count slower than one a try).
    machine.tpm.tool(
        "tpm2_dictionarylockout",
        &["-s", "-n", "1", "-t", "600", "-l", "600"],
    );
    let sign = |password: &str| {
        let signed = atomos_testkit::run::command("tpm2_sign")
            .env("TPM2TOOLS_TCTI", machine.tpm.tcti())
            .args([
                "-c",
                &guarded.display().to_string(),
                "-p",
                password,
                "-g",
                "sha256",
                "-d",
            ])
            .arg(&digest)
            .args(["-o", "/dev/null"])
            .output()
            .expect("tpm2_sign runs");
        machine.tpm.tool("tpm2_flushcontext", &["-t"]);
        signed
    };
    let in_lockout = || {
        let said = machine.tpm.asked("tpm2_getcap", &["properties-variable"]);
        String::from_utf8_lossy(&said.stdout)
            .lines()
            .any(|line| line.contains("inLockout") && line.trim_end().ends_with('1'))
    };
    for _ in 0..4 {
        if in_lockout() {
            break;
        }
        assert!(
            !sign("a wrong one").status.success(),
            "a wrong authorization signed"
        );
    }
    assert!(in_lockout(), "the TPM never locked out");
    // The oracle that it is: the key without noDA refused with its right
    // authorization: TPM_RC_LOCKOUT, 0x921.
    let refused = sign("the right one");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("Esys_Sign(0x921)"),
        "{refused:?}"
    );
    let message = b"atomos journal boot start v1\0in lockout";
    let signature = signed(&machine, &blob, message).expect("signed in lockout");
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
        policy: [0; 32],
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
        tpm.sign(HANDLE, &pair, Curve::P256, policy, digest)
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
    let (blob, public) = made(&machine);
    let mut tpm = opened(&machine.tpm);
    let parent = parent::take(&mut tpm).expect("a parent");
    let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
    assert_eq!(key::check(&mut tpm, &parent, &blob, &moment), Ok(public));
    let other = ImageKey::made(directory.path(), "other");
    let elsewhere = Moment::of(&mut tpm, other.key()).expect("another moment");
    let refused = key::check(&mut tpm, &parent, &blob, &elsewhere)
        .expect_err("refused")
        .to_string();
    assert!(
        refused.contains("not this moment's") && refused.contains("another image's PCR-policy key"),
        "{refused}"
    );
}

/// The TPM's command codes and response codes the stand-in below answers
/// with (TPM 2.0 Part 2, §6.5 and §6.6).
const TPM_CC_SIGN: u32 = 0x0000_015d;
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

/// What the stand-in answers itself: for a command's code, the response
/// code it refuses it with, or nothing, where the emulator answers.
type Answering = Box<dyn FnMut(u32) -> Option<u32> + Send>;

/// Every answer a TPM gave, by its command's code, in order.
type Heard = Mutex<Vec<(u32, Vec<u8>)>>;

/// A TPM whose answers a test chooses: a stand-in on the loopback address
/// in front of an emulator, both its channels, handing each command on and
/// its answer back -- but a command [`Self::answering`] names, which it
/// answers itself with that response code alone, as a TPM refusing it
/// does: the fault a sound emulator never answers, where the program asks
/// (fault injection). A refusal carries no session, so a salted session's
/// answers, which the emulator signs, are never forged.
struct Interposed {
    /// The port of its commands; its control channel is at the next.
    port: u16,
    /// The code of every command it was sent, in order.
    asked: Arc<Mutex<Vec<u32>>>,
    /// Every answer the TPM behind it gave, by its command's code.
    heard: Arc<Heard>,
    /// What it answers itself.
    answering: Arc<Mutex<Answering>>,
}

impl Interposed {
    /// The stand-in in front of `emulator`, handing every command on.
    fn before(emulator: &SoftwareTpm) -> Self {
        let (commands, control) = two_ports();
        let port = commands.local_addr().expect("bound").port();
        let behind = emulator.port();
        let asked = Arc::new(Mutex::new(Vec::new()));
        let heard = Arc::new(Mutex::new(Vec::new()));
        let answering: Arc<Mutex<Answering>> = Arc::new(Mutex::new(Box::new(|_| None)));
        let (said, answers, logged) = (
            Arc::clone(&asked),
            Arc::clone(&answering),
            Arc::clone(&heard),
        );
        std::thread::spawn(move || {
            for client in commands.incoming().map_while(Result::ok) {
                let tpm = connected(behind);
                let (said, answers, logged) =
                    (Arc::clone(&said), Arc::clone(&answers), Arc::clone(&logged));
                std::thread::spawn(move || handed_on(client, tpm, &answers, (&said, &logged)));
            }
        });
        std::thread::spawn(move || {
            for client in control.incoming().map_while(Result::ok) {
                relayed(&client, &connected(behind + 1));
            }
        });
        Self {
            port,
            asked,
            heard,
            answering,
        }
    }

    /// Every answer the TPM behind it gave to a command of `code`, as the
    /// wire carried it.
    fn heard(&self, code: u32) -> Vec<Vec<u8>> {
        self.heard
            .lock()
            .expect("held")
            .iter()
            .filter(|(heard, _)| *heard == code)
            .map(|(_, answer)| answer.clone())
            .collect()
    }

    /// From now on, `answer` decides which commands it answers itself.
    fn answering(&self, answer: impl FnMut(u32) -> Option<u32> + Send + 'static) {
        *self.answering.lock().expect("held") = Box::new(answer);
    }

    /// How many commands of `code` it was sent, and forgets them.
    fn asked(&self, code: u32) -> usize {
        let mut asked = self.asked.lock().expect("held");
        let count = asked.iter().filter(|&&asked| asked == code).count();
        asked.clear();
        count
    }

    /// The TPM behind it, opened as a program of the crate opens one.
    fn opened(&self) -> Tpm {
        Tpm::open(Device::Emulator { port: self.port }).expect("the TPM answers")
    }
}

/// Two listeners on the loopback address, at a port and the next, as
/// `swtpm`'s channels are.
fn two_ports() -> (TcpListener, TcpListener) {
    for _ in 0..64 {
        let commands = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = commands.local_addr().expect("bound").port();
        if let Some(control) = port
            .checked_add(1)
            .and_then(|next| TcpListener::bind(("127.0.0.1", next)).ok())
        {
            return (commands, control);
        }
    }
    panic!("no two free ports side by side in 64 tries");
}

/// A connection to the emulator's channel at `port`.
fn connected(port: u16) -> TcpStream {
    TcpStream::connect(("127.0.0.1", port)).expect("the emulator listens")
}

/// Each command `client` sends, handed on to `tpm` and its answer back, or
/// answered as `answering` says; ends where either side does.
fn handed_on(
    mut client: TcpStream,
    tpm: TcpStream,
    answering: &Mutex<Answering>,
    (asked, heard): (&Mutex<Vec<u32>>, &Heard),
) {
    let mut tpm = Uninterrupted::new(tpm, Timeout::Answer.duration());
    while let Some(command) = message(&mut client) {
        let code = u32::from_be_bytes([command[6], command[7], command[8], command[9]]);
        asked.lock().expect("held").push(code);
        let refused = (answering.lock().expect("held"))(code);
        let answer = match refused {
            // TPM_ST_NO_SESSIONS, ten bytes, the response code.
            Some(code) => [&[0x80, 0x01, 0, 0, 0, 10][..], &code.to_be_bytes()].concat(),
            None => match tpm
                .write_all(&command)
                .ok()
                .and_then(|()| message(&mut tpm))
            {
                Some(answer) => {
                    heard.lock().expect("held").push((code, answer.clone()));
                    answer
                }
                None => return,
            },
        };
        if client.write_all(&answer).is_err() {
            return;
        }
    }
}

/// The control channel's bytes copied both ways until either side ends,
/// each wait for a side bounded.
fn relayed(client: &TcpStream, tpm: &TcpStream) {
    let within = Timeout::Answer.duration();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let _copied = std::io::copy(
                &mut Uninterrupted::new(tpm, within),
                &mut Uninterrupted::new(client, within),
            );
            let _ended = client.shutdown(std::net::Shutdown::Write);
        });
        let _copied = std::io::copy(
            &mut Uninterrupted::new(client, within),
            &mut Uninterrupted::new(tpm, within),
        );
        let _ended = tpm.shutdown(std::net::Shutdown::Write);
    });
}

/// `message` signed by `blob` in the machine's moment, on `tpm`.
fn signed_on(
    tpm: &mut Tpm,
    machine: &Machine,
    blob: &KeyBlob,
    message: &[u8],
) -> Result<Vec<u8>, Error> {
    let parent = parent::take(tpm)?;
    let moment = Moment::of(tpm, machine.image.key())?;
    let now = pcr(tpm, 11);
    let policy = SignedPolicy::read(&machine.signature, moment.key(), Some(&now))?;
    key::sign(tpm, &parent, blob, &moment, &policy, message)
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
    let mut tpm = interposed.opened();
    assert_eq!(tpm.offers(Curve::P384), Ok(false));
    let parent = parent::take(&mut tpm).expect("a parent");
    let moment = Moment::of(&mut tpm, machine.image.key()).expect("the moment");
    let (blob, public) = key::create(&mut tpm, &parent, &moment).expect("made");
    assert_eq!(public.curve, Curve::P256);
    let message = b"atomos journal boot start v1\0a boot on a TPM without P-384";
    let signature = signed_on(&mut tpm, &machine, &blob, message).expect("signed in the moment");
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
    let (blob, public) = made(&machine);
    let interposed = Interposed::before(&machine.tpm);
    let mut tpm = interposed.opened();
    let mut first = true;
    interposed.answering(move |code| {
        (code == TPM_CC_SIGN && std::mem::take(&mut first)).then_some(TPM_RC_PCR_CHANGED)
    });
    let message = b"atomos journal boot start v1\0a boot measured beside";
    let signature = signed_on(&mut tpm, &machine, &blob, message).expect("signed again");
    assert_eq!(interposed.asked(TPM_CC_SIGN), 2);
    openssl_verifies(&public, message, &signature, directory.path());
    interposed.answering(|code| (code == TPM_CC_SIGN).then_some(TPM_RC_PCR_CHANGED));
    let refused = signed_on(&mut tpm, &machine, &blob, message);
    assert_eq!(interposed.asked(TPM_CC_SIGN), 30);
    assert_eq!(refused, Err(Error::Tpm(tpm::Error::PcrsChanged(30))));
    assert_eq!(
        refused.map_err(|error| error.to_string()),
        Err(
            "a PCR was measured during each of 30 attempts to sign; the TPM was too busy to ask"
                .to_owned()
        )
    );
}

/// Verifies: REQ-TPM-6. Technique: fault-injection. Oracle: specification.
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
    let mut tpm = interposed.opened();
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
        policy: [0; 32],
    };
    let pair = tpm.create(HANDLE, &template).expect("made");
    interposed.answering(|code| (code == TPM_CC_POLICY_PCR).then_some(TPM_RC_FAILURE));
    let refused = refusal(tpm.sign(
        HANDLE,
        &pair,
        Curve::P256,
        &[tpm::Step::Pcrs(vec![7])],
        &[0; 32],
    ));
    assert!(
        refused.starts_with("the TPM refused TPM2_PolicyPCR: "),
        "{refused}"
    );
    assert_eq!(interposed.asked(TPM_CC_POLICY_PCR), 1);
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
    let mut tpm = interposed.opened();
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
