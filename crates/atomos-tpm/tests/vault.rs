// SPDX-License-Identifier: Apache-2.0

//! The vault's seal on a software TPM (`swtpm`): sealed once in a state
//! that is not the one it opens in -- as atomos Setup seals it in its own
//! boot, UKI profile 1, before the enrolment's restart -- under the moment
//! of the start after, worked out in software; opened in that start, and
//! refused in the sealing state, under another PCR 7, under another
//! PCR 12, after `sysinit` and under an approval of another reference;
//! and what is planted in its place refused by the opener before anything
//! opens it (decision 0258 as amended 2026-12-23, D-20261223-0242).
//!
//! The oracle of every digest is the TPM's own: `TPM2_PolicyGetDigest` of
//! a trial session walked through the same steps, each value given.
//! Each test needs `swtpm`, `tpm2-tools` and `openssl`.

mod common;
#[path = "common/lockout.rs"]
mod lockout;

use std::io::Write as _;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::path::{Path, PathBuf};

use atomos_cryptography::tpm::{self, Tpm, Trial};
use atomos_testkit::tpm::{Emulator, message};
use atomos_tpm::Error;
use atomos_tpm::parent::{self, StorageParent};
use atomos_tpm::policy::{Moment, SignedPolicy};
use atomos_tpm::vault::{self, ATTRIBUTES, Sealed};

use common::{ImageKey, opened, refused_by_the_tpm};

/// The vault's secret: 64 hexadecimal characters, as decision 0258 seals.
const SECRET: &[u8] = b"8f14e45fceea167a5a36dedd4bea2543c4ca4238a0b923820dcc509a6f75849b";

/// What a firmware measures into PCR 7 under the db atomos Setup starts
/// with, and under the db the enrolment leaves for the installed system.
const SETUP_DB: &[u8] = b"secure boot, the db Setup starts under";
const INSTALLED_DB: &[u8] = b"secure boot, the project's db enrolled";

/// The value a PCR holds after one extension by `event` from noughts.
fn extended(event: &[u8]) -> [u8; 32] {
    let mut both = [0u8; 64];
    both[32..].copy_from_slice(&atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::TcgPcClientEvent,
        event,
    ));
    atomos_cryptography::digest::standard(atomos_cryptography::digest::Standard::TpmExtend, &both)
}

/// The storage parent of `tpm`.
fn parent_of(tpm: &mut Tpm) -> StorageParent {
    parent::take(tpm).expect("a storage parent")
}

/// An installation: its TPM's state, its image's key, and its ESPs' places.
struct Installation {
    directory: PathBuf,
    state: PathBuf,
    image: ImageKey,
}

impl Installation {
    /// A machine whose TPM keeps systemd's storage parent, nothing measured.
    fn new(directory: &Path) -> Self {
        let tpm = Emulator::started(directory);
        tpm.with_parent(atomos_testkit::tpm::PARENTS[0], directory);
        let image = ImageKey::made(directory, "image");
        Self {
            directory: directory.to_path_buf(),
            state: tpm.lost_power(),
            image,
        }
    }

    /// The machine started in atomos Setup's boot: the db Setup starts
    /// under in PCR 7, UKI profile 1 in PCR 11 and PCR 12.
    fn in_setup(&self) -> Emulator {
        let tpm = Emulator::on(self.state.clone());
        tpm.extend(7, SETUP_DB);
        tpm.extend(11, b".linux\0");
        tpm.extend(11, b"atomos Setup's kernel");
        tpm.extend(12, b".profile\0");
        tpm.extend(12, b"profile 1: atomos Setup");
        tpm
    }

    /// The machine started as its installed system: `db` in PCR 7, the
    /// image in PCR 11, nothing in PCR 12 -- its PCR 11 and the image's
    /// signature of it under `reference`.
    fn started(&self, db: &[u8], reference: &[u8]) -> (Emulator, Vec<u8>) {
        let tpm = Emulator::on(self.state.clone());
        tpm.extend(7, db);
        tpm.extend(11, b".linux\0");
        tpm.extend(11, b"the image's kernel");
        let value = opened(&tpm).pcrs(&[11]).expect("read")[0];
        let signature = self.image.signed(&value, reference, &self.directory);
        (tpm, signature)
    }

    /// The moment of the installed system's start, as Setup works it out:
    /// the image's key, PCR 12 at noughts, PCR 7 as the enrolled db leaves
    /// it.
    fn next_start(&self) -> Moment {
        Moment::new(self.image.key(), extended(INSTALLED_DB))
    }

    /// The ESPs' places of the vault's seal, `count` of them.
    fn places(&self, count: usize) -> Vec<PathBuf> {
        (0..count)
            .map(|esp| {
                self.directory
                    .join(format!("esp{esp}"))
                    .join("EFI/ATOMOS/vault/vault.tpm")
            })
            .collect()
    }
}

/// `SECRET` sealed in Setup's boot for `moment`, on `places`.
fn sealed_in_setup(machine: &Installation, moment: &Moment, places: &[PathBuf]) -> Sealed {
    let tpm = machine.in_setup();
    let mut opened = opened(&tpm);
    let parent = parent_of(&mut opened);
    let written = vault::seal(&mut opened, &parent, moment, SECRET, places).expect("sealed");
    for (place, result) in &written.places {
        assert!(result.is_ok(), "{}: {result:?}", place.display());
    }
    drop(opened);
    let _state = tpm.lost_power();
    written.sealed
}

/// What opening `sealed` in `moment` with `signature` came to on `tpm`.
fn opening(
    tpm: &Emulator,
    sealed: &Sealed,
    moment: &Moment,
    signature: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut opened = opened(tpm);
    let parent = parent_of(&mut opened);
    let now = opened.pcrs(&[11]).expect("read")[0];
    let signed = SignedPolicy::read(signature, moment.key(), Some(&now))?;
    vault::open(&mut opened, &parent, sealed, moment, &signed)
        .map(|secret| secret.expose_secret().to_vec())
}

/// Verifies: REQ-TPM-17. Technique: state transition. Oracle: specification.
/// Sealed in Setup's boot for the next start, it opens in that start and at
/// every start after, on any ESP it was written to, and the TPM refuses it
/// in Setup's boot, under another PCR 7, with PCR 12 configured and after
/// `sysinit`.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_seal_made_in_setup_s_boot_for_the_next_start_opens_there_alone() {
    let directory = atomos_testkit::shallow::directory("tpm-vault-setup").expect("a directory");
    let machine = Installation::new(directory.path());
    let moment = machine.next_start();
    let places = machine.places(3);
    let sealed = sealed_in_setup(&machine, &moment, &places);
    // Written whole on every ESP, each the same bytes.
    for place in &places {
        assert_eq!(std::fs::read(place).expect("read"), sealed.to_bytes());
    }
    // The next start, and the one after: opened, from each ESP's copy.
    for _start in 0..2 {
        let (tpm, signature) = machine.started(INSTALLED_DB, b"");
        let found = vault::found(&places);
        assert!(found.lacking.is_empty(), "{:?}", found.lacking);
        for (_, copy) in &found.sealed {
            assert_eq!(
                opening(&tpm, copy, &moment, &signature).expect("opened"),
                SECRET
            );
        }
        let _state = tpm.lost_power();
    }
    // In Setup's boot, where it was sealed: PCR 7 and PCR 12 are not the
    // next start's.
    let tpm = machine.in_setup();
    let value = opened(&tpm).pcrs(&[11]).expect("read")[0];
    let signature = machine.image.signed(&value, b"", directory.path());
    assert_ne!(
        refused_by_the_tpm(opening(&tpm, &sealed, &moment, &signature)),
        ""
    );
    let _state = tpm.lost_power();
    // Under another Secure Boot state.
    let (tpm, signature) = machine.started(SETUP_DB, b"");
    refused_by_the_tpm(opening(&tpm, &sealed, &moment, &signature));
    // Held to that start's own moment, as the keyring holds it: the seal,
    // made alike under the PCR 7 it names, is told apart before the TPM is
    // asked (Q-499).
    let now = Moment::of(&mut opened(&tpm), moment.key().clone()).expect("the moment");
    assert_ne!(now.secure_boot(), moment.secure_boot());
    assert!(
        matches!(
            opening(&tpm, &sealed, &now, &signature),
            Err(Error::AnotherSecureBootState { .. })
        ),
        "another PCR 7"
    );
    let _state = tpm.lost_power();
    // With PCR 12 configured from outside the image.
    let (tpm, signature) = machine.started(INSTALLED_DB, b"");
    tpm.extend(12, b"an add-on's command line");
    refused_by_the_tpm(opening(&tpm, &sealed, &moment, &signature));
    let _state = tpm.lost_power();
    // After sysinit: PCR 11 holds no value the image's key signed.
    let (tpm, signature) = machine.started(INSTALLED_DB, b"");
    tpm.extend(11, b"sysinit");
    refused_by_the_tpm(opening(&tpm, &sealed, &moment, &signature));
}

/// Verifies: REQ-TPM-17, REQ-VAULT-249. Technique: fault-injection -- the
/// TPM's own answer from outside: dictionary-attack lockout, as a machine
/// somebody tried passwords on, or one that lost power without
/// `TPM2_Shutdown`, is left in. Oracle: specification (decision 0258 as
/// amended 2026-12-23: a TPM in lockout never keeps the vault shut) and
/// the TPM's refusal of a key without `noDA` (`TPM_RC_LOCKOUT`), which
/// proves the lockout: the storage parent the seal loads under, and the
/// seal's policy session, which checks no authorization value, open the
/// vault's secret all the same. The seal's own `noDA` is not what this
/// holds -- its policy alone would open it in lockout --; its attributes
/// are held bit by bit (`vault::ATTRIBUTES`' test).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_seal_opens_where_the_tpm_is_in_dictionary_attack_lockout() {
    let directory = atomos_testkit::shallow::directory("tpm-vault-lockout").expect("a directory");
    let machine = Installation::new(directory.path());
    let moment = machine.next_start();
    let places = machine.places(1);
    let sealed = sealed_in_setup(&machine, &moment, &places);
    let (tpm, signature) = machine.started(INSTALLED_DB, b"");
    lockout::locked_out(&tpm, directory.path());
    assert_eq!(
        opening(&tpm, &sealed, &moment, &signature).expect("opened in lockout"),
        SECRET
    );
}

/// Verifies: REQ-TPM-18. Technique: error guessing. Oracle: specification.
/// What whoever writes the ESP may plant in the seal's place, made by this
/// very TPM under its storage parent, as anybody who boots the machine
/// otherwise can: an object anyone opens by its empty password, as a seal
/// with systemd's null key or a host secret alone opens wherever it is;
/// the vault's own policy with that password beside it; and a weaker
/// policy, the image's signed PCR 11 alone. In the start whose moment opens
/// the vault's own seal, the opener refuses each, by what it is, before the
/// TPM is asked to unseal it -- the plant check PID 1 made of a staged seal
/// before (decision 0258 as amended 2026-12-23).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_seal_planted_on_the_esp_is_refused_by_the_opener_before_anything_opens_it() {
    use atomos_cryptography::tpm::attribute::{FIXED_PARENT, FIXED_TPM, NO_DA, USER_WITH_AUTH};
    let directory = atomos_testkit::shallow::directory("tpm-vault-planted").expect("a directory");
    let machine = Installation::new(directory.path());
    let moment = machine.next_start();
    let places = machine.places(1);
    let sealed = sealed_in_setup(&machine, &moment, &places);
    let (tpm, signature) = machine.started(INSTALLED_DB, b"");
    let planted = {
        let mut opened = opened(&tpm);
        let parent = parent_of(&mut opened);
        let weaker = opened
            .trial(parent.handle(), &moment.trial()[..1])
            .expect("the TPM's digest of PCR 11 alone");
        [
            (
                "its password",
                FIXED_TPM | FIXED_PARENT | NO_DA | USER_WITH_AUTH,
                [0; 32],
                "its attributes are 0x00000452",
            ),
            (
                "the moment's policy and its password",
                ATTRIBUTES | USER_WITH_AUTH,
                moment.digest(),
                "its attributes are 0x000004d2",
            ),
            ("PCR 11 alone", ATTRIBUTES, weaker, "its policy is"),
        ]
        .map(|(what, attributes, policy, said)| {
            let pair = opened
                .seal(
                    parent.handle(),
                    &tpm::Sealing { attributes, policy },
                    b"a passphrase of whoever planted it",
                )
                .expect("the TPM seals what it is handed");
            // Named as sealed for this very PCR 7.
            let planted =
                Sealed::read(&[pair.public, pair.wrapped, moment.secure_boot().to_vec()].concat())
                    .expect("read");
            (what, planted, said)
        })
    };
    for (what, planted, said) in planted {
        match opening(&tpm, &planted, &moment, &signature) {
            Err(Error::NotTheSeal(why)) => assert!(why.starts_with(said), "{what}: {why}"),
            other => panic!("{what}: the opener was to refuse it: {other:?}"),
        }
    }
    // The vault's own seal opens in the same start.
    assert_eq!(
        opening(&tpm, &sealed, &moment, &signature).expect("opened"),
        SECRET
    );
}

/// Verifies: REQ-TPM-17. Technique: partition. Oracle: specification.
/// A seal under a reference opens by an approval of that reference alone:
/// one systemd-measure signs, of the empty reference, is refused.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_seal_under_a_reference_opens_by_that_reference_s_approval_alone() {
    let directory = atomos_testkit::shallow::directory("tpm-vault-reference").expect("a directory");
    let machine = Installation::new(directory.path());
    let moment = machine.next_start().referenced(b"atomos-floor");
    assert_eq!(moment.reference(), b"atomos-floor");
    let sealed = sealed_in_setup(&machine, &moment, &machine.places(1));
    let (tpm, signature) = machine.started(INSTALLED_DB, b"atomos-floor");
    assert_eq!(
        opening(&tpm, &sealed, &moment, &signature).expect("opened"),
        SECRET
    );
    let _state = tpm.lost_power();
    // A `.pcrsig`'s approval, of the empty reference, offered under it.
    let (tpm, signature) = machine.started(INSTALLED_DB, b"");
    refused_by_the_tpm(opening(&tpm, &sealed, &moment, &signature));
    let _state = tpm.lost_power();
    // And the seal held to the empty reference is not this one.
    let (tpm, signature) = machine.started(INSTALLED_DB, b"");
    assert!(matches!(
        opening(&tpm, &sealed, &machine.next_start(), &signature),
        Err(Error::NotTheSeal(_))
    ));
}

/// Verifies: REQ-TPM-17. Technique: property. Oracle: reference (the TPM's
/// own trial digest). For any PCR 7 and any reference up to a digest's
/// length, the moment's digest is the one the TPM works out for the same
/// steps, and the seal's policy.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn the_moment_s_digest_is_the_tpm_s_own_for_any_pcr_7_and_reference() {
    use proptest::prelude::*;
    let directory = atomos_testkit::shallow::directory("tpm-vault-trial").expect("a directory");
    let emulator = Emulator::started(directory.path());
    emulator.with_parent(atomos_testkit::tpm::PARENTS[1], directory.path());
    let key = ImageKey::made(directory.path(), "image").key();
    let mut tpm = opened(&emulator);
    let parent = parent_of(&mut tpm);
    // The runner's property is a `Fn`: the one TPM context borrowed in turn.
    let shared = std::cell::RefCell::new(tpm);
    // Fewer than the tier's count: each case walks a trial session through
    // the software TPM, a dozen commands over its socket.
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(24));
    runner
        .run(
            &(
                proptest::array::uniform32(any::<u8>()),
                proptest::collection::vec(any::<u8>(), 0..=32),
            ),
            |(secure_boot, reference)| {
                let moment = Moment::new(key.clone(), secure_boot).referenced(&reference);
                let reckoned = shared
                    .borrow_mut()
                    .trial(parent.handle(), &moment.trial())
                    .expect("the TPM's digest");
                prop_assert_eq!(reckoned, moment.digest());
                Ok(())
            },
        )
        .expect("the property holds");
    let mut tpm = shared.into_inner();
    // The seal made under a moment is bound to its digest, with exactly the
    // seal's attributes.
    let moment = Moment::new(key, [3; 32]);
    let written = vault::seal(&mut tpm, &parent, &moment, SECRET, &[]).expect("sealed");
    vault::check(&mut tpm, &parent, &written.sealed, &moment).expect("the vault's seal");
    assert!(written.places.is_empty());
    let object = tpm
        .loaded(parent.handle(), &sealed_pair(&written.sealed))
        .expect("loaded");
    assert_eq!(object.attributes, ATTRIBUTES);
    assert_eq!(object.policy, moment.digest());
}

/// The halves of `sealed`, as the binding loads them: what is kept before
/// the PCR 7 it was sealed for.
fn sealed_pair(sealed: &Sealed) -> tpm::KeyPair {
    let bytes = sealed.to_bytes();
    let public = usize::from(u16::from_be_bytes([bytes[0], bytes[1]])) + 2;
    tpm::KeyPair {
        public: bytes[..public].to_vec(),
        wrapped: bytes[public..bytes.len() - 32].to_vec(),
    }
}

/// Verifies: REQ-TPM-17. Technique: partition. Oracle: specification.
/// A seal another TPM made, one under another parent, and what the binding
/// cannot take are refused before or by the TPM, each by its kind.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn what_is_not_this_tpm_s_seal_or_cannot_be_sealed_is_refused_by_its_kind() {
    let directory = atomos_testkit::shallow::directory("tpm-vault-refused").expect("a directory");
    let one = Emulator::started(&directory.path().join("one"));
    one.with_parent(atomos_testkit::tpm::PARENTS[0], directory.path());
    let other = Emulator::started(&directory.path().join("other"));
    other.with_parent(atomos_testkit::tpm::PARENTS[0], directory.path());
    let key = ImageKey::made(directory.path(), "image").key();
    let moment = Moment::new(key, [0; 32]);
    let mut tpm = opened(&one);
    let parent = parent_of(&mut tpm);
    let sealed = vault::seal(&mut tpm, &parent, &moment, SECRET, &[])
        .expect("sealed")
        .sealed;
    // Another TPM's storage parent does not load it.
    let mut elsewhere = opened(&other);
    let other_parent = parent_of(&mut elsewhere);
    assert!(matches!(
        vault::check(&mut elsewhere, &other_parent, &sealed, &moment),
        Err(Error::Tpm(tpm::Error::Refused {
            command: "TPM2_Load",
            ..
        }))
    ));
    // Secrets the TPM keeps no seal of.
    for secret in [&[][..], &[1; tpm::LARGEST_SECRET + 1][..]] {
        assert!(matches!(
            tpm.seal(parent.handle(), &vault::sealing(&moment), secret),
            Err(tpm::Error::Unfit(said)) if said.starts_with(&format!("a secret of {} bytes", secret.len()))
        ));
    }
    // A sealed data object of the attributes the TPM refuses for one.
    let refused = tpm.seal(
        parent.handle(),
        &tpm::Sealing {
            attributes: ATTRIBUTES | tpm::attribute::SENSITIVE_DATA_ORIGIN,
            policy: moment.digest(),
        },
        SECRET,
    );
    assert!(
        matches!(
            refused,
            Err(tpm::Error::Refused {
                command: "TPM2_Create",
                ..
            })
        ),
        "{refused:?}"
    );
    // Trial steps the TPM cannot take.
    assert!(matches!(
        tpm.trial(parent.handle(), &[Trial::Pcrs { pcrs: vec![7, 12], values: vec![[0; 32]] }]),
        Err(tpm::Error::Unfit(said)) if said == "1 values for 2 PCRs"
    ));
    assert!(matches!(
        tpm.trial(parent.handle(), &[Trial::Pcrs { pcrs: vec![24], values: vec![[0; 32]] }]),
        Err(tpm::Error::Unfit(said)) if said == "PCR 24 is beyond the 24 a TPM has"
    ));
    assert!(matches!(
        tpm.trial(parent.handle(), &[Trial::Authorise { modulus: vec![1; 513], reference: Vec::new() }]),
        Err(tpm::Error::Unfit(said)) if said == "the approved policy's key is no RSA-2048 key"
    ));
    let modulus = match moment.trial().first() {
        Some(Trial::Authorise { modulus, .. }) => modulus.clone(),
        other => panic!("the moment's first step authorises: {other:?}"),
    };
    assert!(matches!(
        tpm.trial(parent.handle(), &[Trial::Authorise { modulus, reference: vec![1; 65] }]),
        Err(tpm::Error::Unfit(said)) if said == "a policy reference of more than 64 bytes"
    ));
    assert!(matches!(
        tpm.trial(0x8100_0f0f, &[]),
        Err(tpm::Error::Empty(0x8100_0f0f))
    ));
    // Nothing kept at the parent's handle: nothing loads.
    assert!(matches!(
        tpm.unseal(0x8100_0f0f, &sealed_pair(&sealed), &[]),
        Err(tpm::Error::Empty(0x8100_0f0f))
    ));
}

/// `TPM2_PolicyGetDigest`'s command code (TPM 2.0 Part 2, §6.5.2).
const POLICY_GET_DIGEST: u32 = 0x0000_0189;

/// What a TPM answers that failed (`TPM_RC_FAILURE`): the header alone.
const FAILED: [u8; 10] = [0x80, 0x01, 0, 0, 0, 10, 0, 0, 0x01, 0x01];

/// A TPM in front of `tpm` that answers as it does, but for
/// `TPM2_PolicyGetDigest`, whose answer `answered` rewrites: a TPM that
/// works a policy out otherwise than here, or refuses to say. Its commands'
/// port is returned, its control channel's the next, as `swtpm`'s.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn interposed(tpm: &Emulator, answered: fn(&mut Vec<u8>)) -> u16 {
    let to = tpm.port();
    let (commands, control) = loop {
        let commands = TcpListener::bind(("127.0.0.1", 0)).expect("a port");
        let port = commands.local_addr().expect("its address").port();
        if let Some(control) = port
            .checked_add(1)
            .and_then(|next| TcpListener::bind(("127.0.0.1", next)).ok())
        {
            break (commands, control);
        }
    };
    let port = commands.local_addr().expect("its address").port();
    std::thread::spawn(move || {
        for client in control.incoming().flatten() {
            let tpm = TcpStream::connect(("127.0.0.1", to + 1)).expect("the control channel");
            let (mut there, mut back) = (
                tpm.try_clone().expect("the channel"),
                client.try_clone().expect("the client"),
            );
            let (mut client, mut tpm) = (client, tpm);
            // Each end passed on: `swtpm` serves one control connection at a
            // time, and takes the next only once the last is closed.
            std::thread::spawn(move || {
                let _copied = std::io::copy(&mut client, &mut there);
                let _closed = there.shutdown(Shutdown::Both);
            });
            std::thread::spawn(move || {
                let _copied = std::io::copy(&mut tpm, &mut back);
                let _closed = back.shutdown(Shutdown::Both);
            });
        }
    });
    std::thread::spawn(move || {
        for client in commands.incoming().flatten() {
            std::thread::spawn(move || relayed_rewriting_the_digest(client, to, answered));
        }
    });
    port
}

/// Each command `client` sends handed to the TPM at `port` and its answer
/// handed back -- `TPM2_PolicyGetDigest`'s rewritten by `answered` -- until
/// the client is gone.
fn relayed_rewriting_the_digest(mut client: TcpStream, port: u16, answered: fn(&mut Vec<u8>)) {
    let mut tpm = TcpStream::connect(("127.0.0.1", port)).expect("the TPM");
    while let Some(command) = message(&mut client) {
        let code = u32::from_be_bytes([command[6], command[7], command[8], command[9]]);
        tpm.write_all(&command).expect("handed to the TPM");
        let mut answer = message(&mut tpm).expect("the TPM answers");
        if code == POLICY_GET_DIGEST {
            answered(&mut answer);
        }
        client.write_all(&answer).expect("handed back");
    }
}

/// Verifies: REQ-TPM-17. Technique: fault-injection. Oracle: specification.
/// A TPM whose own digest of the moment's steps is another than the one
/// worked out here is sealed nothing by, and nothing is written; one that
/// refuses to say its digest is said by the command it refused.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_tpm_that_reckons_the_moment_otherwise_is_sealed_nothing_by_and_nothing_is_written() {
    let directory = atomos_testkit::shallow::directory("tpm-vault-otherwise").expect("a directory");
    let machine = Installation::new(directory.path());
    let moment = machine.next_start();
    let places = machine.places(2);
    let tpm = machine.in_setup();
    let flipped: fn(&mut Vec<u8>) = |answer| {
        if let Some(last) = answer.last_mut() {
            *last ^= 1;
        }
    };
    let mut otherwise = Tpm::open(tpm::Device::Emulator {
        port: interposed(&tpm, flipped),
    })
    .expect("the TPM answers");
    let parent = parent_of(&mut otherwise);
    let sealed = vault::seal(&mut otherwise, &parent, &moment, SECRET, &places);
    assert!(
        matches!(&sealed, Err(Error::Disagrees { computed, tpm })
            if *computed == hex::encode(moment.digest()) && computed != tpm),
        "{sealed:?}"
    );
    assert!(
        places.iter().all(|place| !place.exists()),
        "nothing written"
    );
    drop(otherwise);
    let refusing: fn(&mut Vec<u8>) = |answer| *answer = FAILED.to_vec();
    let mut refusing = Tpm::open(tpm::Device::Emulator {
        port: interposed(&tpm, refusing),
    })
    .expect("the TPM answers");
    let parent = parent_of(&mut refusing);
    let tried = refusing.trial(parent.handle(), &moment.trial());
    assert!(
        matches!(
            &tried,
            Err(tpm::Error::Refused {
                command: "TPM2_PolicyGetDigest",
                ..
            })
        ),
        "{tried:?}"
    );
}
