// SPDX-License-Identifier: Apache-2.0

//! The device signer held to its admissions and its operations (roadmap
//! M4.69, M4.123): on a `SOCK_SEQPACKET` socket of the test's own, its
//! callers judged by the kernel's pidfd and the control group a file of the
//! test's names for the test's own process -- as `/proc/<pid>/cgroup`
//! names a unit's --, its TPM a software one in its moment.
//!
//! What is judged before the TPM is asked -- who called, what they sent --
//! is held against a TPM that refuses every connection; what the TPM does,
//! by an oracle the mechanism stage runs, which needs `swtpm`, `tpm2-tools`
//! and `openssl`.

use std::cell::Cell;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, mpsc};
use std::time::Instant;

use atomos_cryptography::public_key::{Curve as KeyCurve, ecdsa_verified};
use atomos_cryptography::tls::{Clock, Monotonic};
use atomos_device_signer::operations::Machine;
use atomos_device_signer::serving::{Served, Signer};
use atomos_monotonic::{Moved, Now};
use atomos_signer::admission::{Admission, Admissions};
use atomos_signer::client::ask;
use atomos_signer::message;
use atomos_signer::protocol::{Answer, BootStart, CheckpointHead, Curve, Operation, Pcrs, Request};
use atomos_testkit::tpm::{
    Emulator, Interposed, PARENTS, PolicyKey as PolicyKeyFile, TPM_CC_SIGN, TPM_RC_PCR_CHANGED,
};
use atomos_tpm::policy::{PolicyKey, policed};

/// The unit the test's process stands in for, admitted to every operation:
/// Setup's installation unit, the one an operation that makes a key is
/// admitted to.
const CALLER: &str = atomos_signer::admission::INSTALLATION;

/// This boot, as the kernel would name it to the signer.
const BOOT: [u8; 16] = [0x5a; 16];

/// A machine in its moment and a signer for it, the test's process in the
/// unit `processes` names.
struct Fixture {
    _directory: atomos_testkit::shallow::Directory,
    tpm: Option<Emulator>,
    interposed: Option<Interposed>,
    _refusing: Option<std::os::fd::OwnedFd>,
    socket: PathBuf,
    processes: PathBuf,
    served: mpsc::Receiver<Served>,
}

/// The signer's clock where a test dates the TPM's work: atomos-monotonic's
/// moved clock, shared with the stand-in that moves it.
#[derive(Debug, Clone)]
struct Dated(Arc<Moved>);

impl Clock for Dated {
    fn now(&self) -> Instant {
        Now::now(&*self.0)
    }
}

impl Fixture {
    /// The signer at work for `admissions`, until it idles.
    fn started(admissions: Admissions) -> Self {
        let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
        let tpm = in_its_moment(directory.path());
        let machine = booted(tpm.port(), directory.path().join("root"));
        Self::serving(
            directory,
            (Some(tpm), None),
            None,
            admissions,
            machine,
            Monotonic,
        )
    }

    /// The signer at work for `admissions` as [`Self::started`], its TPM
    /// asked through a stand-in whose answers the test chooses, and its
    /// waits on a caller reckoned on `clock`, which the stand-in may move.
    fn through_a_stand_in(admissions: Admissions, clock: &Arc<Moved>) -> Self {
        let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
        let tpm = in_its_moment(directory.path());
        let interposed = Interposed::before(&tpm);
        let machine = booted(interposed.port(), directory.path().join("root"));
        let dated = Dated(Arc::clone(clock));
        Self::serving(
            directory,
            (Some(tpm), Some(interposed)),
            None,
            admissions,
            machine,
            dated,
        )
    }

    /// The signer at work for `admissions` on a machine whose TPM refuses
    /// every connection: what is judged before the TPM is asked.
    fn without_a_tpm(admissions: Admissions) -> Self {
        let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
        let (refusing, machine) = refusing_tpm(directory.path());
        Self::serving(
            directory,
            (None, None),
            Some(refusing),
            admissions,
            machine,
            Monotonic,
        )
    }

    /// The signer serving `machine` for `admissions` on a socket in
    /// `directory`, its waits reckoned on `clock`, the test's process in the
    /// admitted unit.
    fn serving<C: Clock + Clone + Send + 'static>(
        directory: atomos_testkit::shallow::Directory,
        (tpm, interposed): (Option<Emulator>, Option<Interposed>),
        refusing: Option<std::os::fd::OwnedFd>,
        admissions: Admissions,
        machine: Machine,
        clock: C,
    ) -> Self {
        let processes = directory.path().join("processes");
        let socket = directory.path().join("socket");
        let listener = listening(&socket);
        let signer =
            Signer::new(listener, admissions, processes.clone(), machine).with_clock(clock);
        let (said, served) = mpsc::channel();
        std::thread::spawn(move || {
            signer
                .serve(
                    atomos_testkit::timeout::Timeout::Answer.duration(),
                    &mut |line| {
                        let _gone = said.send(line);
                    },
                    &mut atomos_journal::notify::Systemd::default(),
                )
                .expect("served");
        });
        let fixture = Self {
            _directory: directory,
            tpm,
            interposed,
            _refusing: refusing,
            socket,
            processes,
            served,
        };
        placed_in(&fixture.processes, &format!("0::/system.slice/{CALLER}"));
        fixture
    }

    /// The machine's software TPM, where it has one.
    fn tpm(&self) -> &Emulator {
        self.tpm.as_ref().expect("a machine with a TPM")
    }

    /// The stand-in the signer asks its TPM through, where it has one.
    fn interposed(&self) -> &Interposed {
        self.interposed
            .as_ref()
            .expect("a TPM asked through a stand-in")
    }

    /// The test's process placed where `cgroup` says, as its
    /// `/proc/<pid>/cgroup` would.
    fn placed_in(&self, cgroup: &str) {
        placed_in(&self.processes, cgroup);
    }

    /// `request` asked, its answer, and what the signer said of it.
    fn asked(&self, request: &Request) -> (Answer, Served) {
        let answer = ask(&self.socket, request).expect("answered");
        (answer, self.said())
    }

    /// What the signer said of the next connection.
    fn said(&self) -> Served {
        self.served
            .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("said")
    }
}

/// A software TPM in its moment under `directory` -- the storage parent
/// made, PCR 7 and 11 measured -- and the image's key and its signature of
/// PCR 11 handed on under `directory/root`, as atomos-init hands them on.
fn in_its_moment(directory: &Path) -> Emulator {
    let at = |path: &str| directory.join(path);
    let tpm = Emulator::started(directory);
    tpm.with_parent(PARENTS[0], directory);
    tpm.extend(7, b"secure boot, with the project's db");
    tpm.extend(11, b"the image");
    let image = PolicyKeyFile::made(directory, "image");
    let key = PolicyKey::read(&std::fs::read(image.public()).expect("read")).expect("a key");
    let pcr_11 = atomos_cryptography::tpm::Tpm::open(atomos_cryptography::tpm::Device::Emulator {
        port: tpm.port(),
    })
    .expect("opened")
    .pcrs(&[11])
    .expect("read")[0];
    let signature = image.signed(&policed(&pcr_11), &key.fingerprint(), directory);
    std::fs::create_dir_all(at("root/run/systemd")).expect("a directory");
    std::fs::copy(
        image.public(),
        at("root/run/systemd/tpm2-pcr-public-key.pem"),
    )
    .expect("copied");
    std::fs::write(at("root/run/systemd/tpm2-pcr-signature.json"), signature).expect("written");
    tpm
}

/// The machine whose TPM is asked at `port`, its files under `root`, in
/// [`BOOT`].
fn booted(port: u16, root: PathBuf) -> Machine {
    Machine::new(
        atomos_cryptography::tpm::Device::Emulator { port },
        root,
        Some(atomos_hexadecimal::encode(BOOT)),
    )
}

/// A machine whose TPM refuses every connection, its files under
/// `directory/root` -- the image's key handed on --, and the port held
/// refusing.
fn refusing_tpm(directory: &Path) -> (std::os::fd::OwnedFd, Machine) {
    let (refusing, at) = atomos_testkit::listening::refusing();
    let root = directory.join("root");
    let handed = root.join("run/systemd");
    std::fs::create_dir_all(&handed).expect("a directory");
    std::fs::write(
        handed.join("tpm2-pcr-public-key.pem"),
        include_bytes!("fixtures/policy-key/image.pem"),
    )
    .expect("written");
    (refusing, booted(at.port(), root))
}

/// The test's process placed where `cgroup` says under `processes`, as its
/// `/proc/<pid>/cgroup` would.
fn placed_in(processes: &Path, cgroup: &str) {
    let own = processes.join(std::process::id().to_string());
    std::fs::create_dir_all(&own).expect("a directory");
    std::fs::write(own.join("cgroup"), format!("{cgroup}\n")).expect("written");
}

/// A `SOCK_SEQPACKET` socket listening at `path`, as systemd's socket unit
/// hands the signer one.
fn listening(path: &Path) -> UnixListener {
    use atomos_syscall::net::{AddressFamily, SocketAddrUnix, SocketType};
    let socket = atomos_syscall::net::socket(AddressFamily::UNIX, SocketType::SEQPACKET, None)
        .expect("a socket");
    atomos_syscall::net::bind(&socket, &SocketAddrUnix::new(path).expect("an address"))
        .expect("bound");
    atomos_syscall::net::listen(&socket, 8).expect("listening");
    UnixListener::from(socket)
}

/// Every operation, admitted to [`CALLER`].
fn every_operation() -> Admissions {
    Admissions::of(
        Operation::ALL
            .into_iter()
            .map(|operation| Admission::new(CALLER, operation).expect("a unit")),
    )
}

/// Verifies: REQ-TPM-8, REQ-TPM-4, REQ-TPM-39. Technique: scenario.
/// Oracle: reference (OpenSSL's verifier; the one reader of the TPM's
/// public areas, `atomos_attestation::public`).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_admitted_unit_has_the_anchor_key_made_checked_and_a_boot_s_start_signed_in_the_moment() {
    let fixture = Fixture::started(every_operation());
    let (answer, served) = fixture.asked(&Request::CreateJournalAnchor);
    let Answer::Anchor { public, area } = answer.clone() else {
        panic!("made: {answer:?}");
    };
    assert_eq!(public.curve, Curve::P384);
    // Its public area is the anchor key's, named as answered.
    let read = atomos_attestation::public::Public::read_sized(&area).expect("an area");
    assert_eq!(read.attributes, atomos_tpm::key::ATTRIBUTES);
    assert_eq!(read.name().expect("its name"), public.name);
    assert!(
        served
            .line
            .starts_with(&format!("{CALLER} (process {})", std::process::id()))
            && served
                .line
                .ends_with("asked for journal-anchor.create: done"),
        "{served:?}"
    );
    assert_eq!(served.message.id, "device-signer-operation-done");

    // Made again, it is the same key; asked again to make it, too.
    let name = public.name.clone();
    let (checked, _) = fixture.asked(&Request::CheckJournalAnchor { name: name.clone() });
    assert_eq!(checked, answer);
    assert_eq!(fixture.asked(&Request::CreateJournalAnchor).0, answer);

    let start = BootStart {
        boot: BOOT,
        count: 7,
        epoch_key: b"the epoch's public half".to_vec(),
    };
    let (answer, served) = fixture.asked(&Request::SignBootStart {
        name: name.clone(),
        start: start.clone(),
    });
    let Answer::Signed(signature) = answer else {
        panic!("signed: {answer:?}");
    };
    // What the signer signed is the message it built from the typed
    // fields, under the key it answered.
    assert!(
        ecdsa_verified(
            KeyCurve::P384,
            &public.spki,
            &message::boot_start(&start).expect("a message"),
            &signature
        )
        .expect("checked")
    );
    assert!(
        served
            .line
            .ends_with("asked for journal-anchor.sign-boot-start: done"),
        "{served:?}"
    );

    // Another boot's start is no start of this boot's.
    let (answer, served) = fixture.asked(&Request::SignBootStart {
        name,
        start: BootStart {
            boot: [1; 16],
            ..start
        },
    });
    let Answer::Refused(why) = answer else {
        panic!("refused: {answer:?}");
    };
    assert!(
        why.contains("this boot is 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a"),
        "{why}"
    );
    assert!(served.line.contains("refused"), "{served:?}");
    assert_eq!(served.message.id, "device-signer-operation-refused");
}

/// The curve the protocol answers, as a key's.
fn curve_of(curve: Curve) -> KeyCurve {
    match curve {
        Curve::P256 => KeyCurve::P256,
        Curve::P384 => KeyCurve::P384,
    }
}

/// The brake log's verifier key of the public half the signer answered,
/// as the log's reader holds it: a verifier alone, which signs nothing.
struct Answered(Vec<u8>);

impl atomos_ledger::key::Signer for Answered {
    fn name(&self) -> &str {
        atomos_tpm::checkpoint::ORIGIN
    }

    fn key(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn sign(
        &mut self,
        _: atomos_cryptography::signature::Namespace,
        _: &[u8],
    ) -> Result<Vec<u8>, atomos_ledger::key::Refused> {
        Err(atomos_ledger::key::Refused::Device {
            why: "a verifier signs nothing".to_owned(),
        })
    }
}

/// Verifies: REQ-TPM-32. Technique: scenario. Oracle: reference (the brake
/// log's reader: `atomos_ledger::checkpoint::verified` of the note of the
/// checkpoint and the signature, under the public half the signer
/// answered).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_admitted_unit_has_the_brake_log_s_key_made_and_a_checkpoint_signed_outside_the_moment() {
    let fixture = Fixture::started(every_operation());
    let (answer, _) = fixture.asked(&Request::CreateBrakeCheckpoint);
    let Answer::Created { kept, public } = answer else {
        panic!("made: {answer:?}");
    };
    assert_eq!(public.curve, Curve::P384);
    // The moment ends; the brake's key signs on, as the log is written
    // whenever an update is judged.
    fixture.tpm().extend(11, b"sysinit");
    let checkpoint = CheckpointHead {
        size: 9,
        root: [3; 32],
        anchored: Some(2),
        pruned: Some(4),
    };
    let (answer, served) = fixture.asked(&Request::SignCheckpoint {
        kept: kept.clone(),
        checkpoint,
    });
    let Answer::Signed(signature) = answer else {
        panic!("signed: {answer:?}");
    };
    let verifier = atomos_ledger::key::Verifier::of(&Answered(atomos_ledger::key::ecdsa_key(
        curve_of(public.curve),
        &public.spki,
    )))
    .expect("a verifier");
    let text = atomos_ledger::checkpoint::Checkpoint {
        origin: atomos_tpm::checkpoint::ORIGIN.to_owned(),
        size: checkpoint.size,
        root: checkpoint.root,
        anchored: checkpoint.anchored,
        pruned: checkpoint.pruned,
    }
    .text();
    let note = atomos_ledger::note::Note {
        text,
        signatures: vec![atomos_ledger::note::Signature {
            name: verifier.name().to_owned(),
            id: verifier.id(),
            signature,
        }],
    }
    .write();
    let read = atomos_ledger::checkpoint::verified(
        &note,
        atomos_tpm::checkpoint::ORIGIN,
        std::slice::from_ref(&verifier),
    )
    .expect("the brake log's reader takes it");
    assert_eq!(
        (read.size, read.root, read.anchored, read.pruned),
        (9, [3; 32], Some(2), Some(4))
    );
    assert!(
        served
            .line
            .ends_with("asked for brake-checkpoint.sign-checkpoint: done"),
        "{served:?}"
    );
}

/// Verifies: REQ-TPM-32, REQ-TPM-5. Technique: partition. Oracle:
/// specification (TPM 2.0 Part 1 §27.2: an object without `fixedTPM` and
/// `fixedParent` may be duplicated out of the TPM). The breaker of
/// `signer:key-not-exported` on a software TPM, as the QEMU claim
/// `signer::no_key_of_the_signer_s_can_leave_the_tpm_and_one_made_to_is_refused_at_load`
/// asks it on a booted machine: a key made to the checkpoint key's template
/// but exportable is refused at load, naming its attributes; the same key
/// made to the template signs.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_key_made_exportable_is_refused_at_load_and_never_signs() {
    use atomos_cryptography::tpm::{Device, Template, Tpm, attribute};
    let fixture = Fixture::started(every_operation());
    let mut tpm = Tpm::open(Device::Emulator {
        port: fixture.tpm().port(),
    })
    .expect("opened");
    let parent = atomos_tpm::parent::take(&mut tpm).expect("the storage parent");
    let made = |attributes: u32, tpm: &mut Tpm| {
        let pair = tpm
            .create(
                parent.handle(),
                &Template {
                    attributes,
                    curve: atomos_cryptography::public_key::Curve::P384,
                    policy: None,
                },
            )
            .expect("made");
        [pair.public, pair.wrapped].concat()
    };
    let exportable = made(
        atomos_tpm::checkpoint::ATTRIBUTES & !(attribute::FIXED_TPM | attribute::FIXED_PARENT),
        &mut tpm,
    );
    let kept = made(atomos_tpm::checkpoint::ATTRIBUTES, &mut tpm);
    drop(tpm);
    let checkpoint = CheckpointHead {
        size: 1,
        root: [1; 32],
        anchored: None,
        pruned: None,
    };
    let (answer, served) = fixture.asked(&Request::SignCheckpoint {
        kept: exportable,
        checkpoint,
    });
    let Answer::Refused(why) = answer else {
        panic!("refused: {answer:?}");
    };
    assert!(
        why.contains("is not the brake log's checkpoint key: its attributes are"),
        "{why}"
    );
    assert_eq!(served.message.id, "device-signer-operation-refused");
    let (answer, _) = fixture.asked(&Request::SignCheckpoint { kept, checkpoint });
    assert!(matches!(answer, Answer::Signed(_)), "{answer:?}");
}

/// Verifies: REQ-TPM-5, REQ-TPM-31, REQ-TPM-32, REQ-TPM-39. Technique:
/// partition. Oracle: specification (each purpose's attributes and policy,
/// `atomos_tpm::key::ATTRIBUTES`, `atomos_tpm::attestation::ATTRIBUTES`,
/// `atomos_tpm::checkpoint::ATTRIBUTES`). The right caller with another
/// purpose's key: the two kept keys, made by the signer itself, each handed
/// to the other's operation, are refused at load naming the key they are
/// not; and the anchor key named by either's name is refused naming both
/// -- never signed with, never quoted by.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_key_of_one_purpose_is_refused_by_every_other_purpose_s_operation() {
    let fixture = Fixture::started(every_operation());
    let made = |request: &Request| match fixture.asked(request).0 {
        Answer::Created { kept, .. } | Answer::Attesting { kept, .. } => kept,
        other => panic!("made: {other:?}"),
    };
    let checkpoint_key = made(&Request::CreateBrakeCheckpoint);
    let attesting = made(&Request::CreateAttestation);
    // A kept key's name: the digest of its public area, its first half.
    let named = |kept: &[u8]| {
        let length = 2 + usize::from(u16::from_be_bytes([kept[0], kept[1]]));
        atomos_attestation::public::Public::read_sized(&kept[..length])
            .and_then(|area| area.name())
            .expect("a kept key's name")
    };
    let checkpoint = CheckpointHead {
        size: 2,
        root: [2; 32],
        anchored: None,
        pruned: None,
    };
    let start = BootStart {
        boot: BOOT,
        count: 1,
        epoch_key: b"the epoch's public half".to_vec(),
    };
    let quote = |kept: &[u8]| Request::Quote {
        kept: kept.to_vec(),
        pcrs: Pcrs::of(&[7]).expect("a selection"),
        qualifying: vec![0x42; 32],
    };
    let sign = |kept: &[u8]| Request::SignCheckpoint {
        kept: kept.to_vec(),
        checkpoint,
    };
    let anchored = |kept: &[u8]| Request::SignBootStart {
        name: named(kept),
        start: start.clone(),
    };
    for (request, not) in [
        (sign(&attesting), "the brake log's checkpoint key"),
        (quote(&checkpoint_key), "the attestation key"),
        (anchored(&checkpoint_key), "the journal's anchor key"),
        (anchored(&attesting), "the journal's anchor key"),
        (
            Request::CheckJournalAnchor {
                name: named(&attesting),
            },
            "the journal's anchor key",
        ),
    ] {
        let (answer, served) = fixture.asked(&request);
        let Answer::Refused(why) = answer else {
            panic!("{} answered: {answer:?}", request.operation());
        };
        assert!(
            why.contains(&format!("the key is not {not}: ")),
            "{}: {why}",
            request.operation()
        );
        assert_eq!(served.message.id, "device-signer-operation-refused");
    }
}

/// Verifies: REQ-TPM-31, REQ-TPM-27. Technique: scenario. Oracle:
/// specification (TPM 2.0 Part 2 §10.12.12; the one reader of the TPM's
/// structures).
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_admitted_unit_has_the_attestation_key_made_and_pcrs_quoted_over_its_data() {
    use atomos_attestation::attest::{Attest, Attested, PcrSelection, Signature};
    use atomos_attestation::public::Public;
    let fixture = Fixture::started(every_operation());
    let (answer, _) = fixture.asked(&Request::CreateAttestation);
    let Answer::Attesting { kept, area } = answer else {
        panic!("made: {answer:?}");
    };
    let area = Public::read_sized(&area).expect("a public area");
    let (answer, served) = fixture.asked(&Request::Quote {
        kept,
        pcrs: Pcrs::of(&[7, 11]).expect("a selection"),
        qualifying: vec![0x42; 32],
    });
    let Answer::Quoted {
        attested,
        signature,
    } = answer
    else {
        panic!("quoted: {answer:?}");
    };
    let (attest, signed) = Attest::read_sized(&attested).expect("an attestation");
    let signature = Signature::read(&signature).expect("a signature");
    assert!(signature.verifies(&area, signed));
    assert_eq!(attest.extra_data, vec![0x42; 32]);
    let Attested::Quote { selection, .. } = attest.attested else {
        panic!("no quote: {:?}", attest.attested);
    };
    assert_eq!(selection, [PcrSelection::of(0x000B, &[7, 11])]);
    assert!(
        served.line.ends_with("asked for attestation.quote: done"),
        "{served:?}"
    );
}

/// Verifies: REQ-TPM-9. Technique: partition. Oracle: specification.
/// Over (caller, operation): the admitted unit for its operation, which
/// reaches the TPM -- here one that does not answer, so that what is judged
/// before it is seen alone --; the same unit for one it is not admitted
/// to; another unit of the system's; root's shell in a login session's
/// scope; a process in a group below the admitted unit's.
#[test]
fn a_caller_is_answered_for_the_operations_its_unit_is_admitted_to_and_refused_by_name_otherwise() {
    let fixture = Fixture::without_a_tpm(Admissions::of([Admission::new(
        CALLER,
        Operation::CreateJournalAnchor,
    )
    .expect("a unit")]));
    let (answer, served) = fixture.asked(&Request::CreateJournalAnchor);
    let Answer::Refused(why) = answer else {
        panic!("refused: {answer:?}");
    };
    assert!(
        why.contains("no TPM could be reached") && !why.contains("not admitted"),
        "{why}"
    );
    assert!(
        served
            .line
            .starts_with(&format!("{CALLER} (process {})", std::process::id()))
            && served
                .line
                .contains("asked for journal-anchor.create: refused, "),
        "{served:?}"
    );
    assert_eq!(served.message.id, "device-signer-operation-refused");

    let refused = |cgroup: &str, request: &Request, named: &str| {
        fixture.placed_in(cgroup);
        let (answer, served) = fixture.asked(request);
        let Answer::Refused(why) = answer else {
            panic!("refused: {answer:?}");
        };
        assert!(why.contains(named) && why.contains("not admitted"), "{why}");
        assert_eq!(why, served.line);
        assert_eq!(served.message.id, "device-signer-caller-refused");
    };
    let check = Request::CheckJournalAnchor { name: vec![0; 4] };
    refused(&format!("0::/system.slice/{CALLER}"), &check, CALLER);
    refused(
        "0::/system.slice/sshd.service",
        &Request::CreateJournalAnchor,
        "sshd.service",
    );
    refused(
        "0::/user.slice/user-0.slice/session-1.scope",
        &Request::CreateJournalAnchor,
        "session-1.scope",
    );
    // A group below the admitted unit's own -- one a delegating unit made
    // -- is no unit's own: fail closed.
    refused(
        &format!("0::/system.slice/{CALLER}/payload"),
        &Request::CreateJournalAnchor,
        "in no unit of the system's manager",
    );

    // A caller whose group cannot be read is told nothing, and said.
    std::fs::remove_dir_all(fixture.processes.join(std::process::id().to_string()))
        .expect("removed");
    assert!(ask(&fixture.socket, &Request::CreateJournalAnchor).is_err());
    let served = fixture
        .served
        .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
        .expect("said");
    assert!(
        served
            .line
            .starts_with("a caller who could not be told was refused: "),
        "{served:?}"
    );
    assert_eq!(served.message.id, "device-signer-caller-refused");
}

/// Verifies: REQ-TPM-7. Technique: syntax. Oracle: specification.
#[test]
fn a_record_that_is_no_request_is_refused_as_none_and_said() {
    use std::io::Write as _;
    let fixture = Fixture::without_a_tpm(every_operation());
    let socket = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::SEQPACKET,
        None,
    )
    .expect("a socket");
    atomos_syscall::net::connect(
        &socket,
        &atomos_syscall::net::SocketAddrUnix::new(&fixture.socket).expect("an address"),
    )
    .expect("connected");
    let within = atomos_testkit::timeout::Timeout::Answer.duration();
    let mut connection = atomos_cryptography::tls::Uninterrupted::new(
        std::os::unix::net::UnixStream::from(socket),
        within,
    );
    connection.set_deadline(Some(std::time::Instant::now() + within));
    connection.write_all(&[9, 9, 9]).expect("sent");
    let record = atomos_signer::client::record_of(&mut connection).expect("answered");
    let answer = Answer::read(&record, Operation::CreateJournalAnchor).expect("an answer");
    let Answer::Refused(why) = answer else {
        panic!("refused: {answer:?}");
    };
    assert!(why.contains("sent no request"), "{why}");
    let served = fixture
        .served
        .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
        .expect("said");
    assert_eq!(served.line, why);
    assert_eq!(served.message.id, "device-signer-caller-refused");
}

/// Verifies: REQ-TPM-9. Technique: fault-injection. Oracle: specification.
#[test]
fn a_caller_admitted_to_nothing_is_refused_before_its_request_is_read() {
    // A unit the image admits to no operation connects and sends nothing:
    // it is answered at once, its request never awaited -- not after the
    // signer's patience, as one that sent no request -- and said so.
    let fixture = Fixture::without_a_tpm(every_operation());
    fixture.placed_in("0::/system.slice/sshd.service");
    let socket = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::SEQPACKET,
        None,
    )
    .expect("a socket");
    atomos_syscall::net::connect(
        &socket,
        &atomos_syscall::net::SocketAddrUnix::new(&fixture.socket).expect("an address"),
    )
    .expect("connected");
    let within = atomos_testkit::timeout::Timeout::Answer.duration();
    let mut connection = atomos_cryptography::tls::Uninterrupted::new(
        std::os::unix::net::UnixStream::from(socket),
        within,
    );
    connection.set_deadline(Some(std::time::Instant::now() + within));
    let record = atomos_signer::client::record_of(&mut connection).expect("answered");
    let answer = Answer::read(&record, Operation::CreateJournalAnchor).expect("an answer");
    let Answer::Refused(why) = answer else {
        panic!("refused: {answer:?}");
    };
    assert_eq!(
        why,
        format!(
            "sshd.service (process {}) is not admitted to any operation: refused, unread",
            std::process::id()
        )
    );
    let served = fixture
        .served
        .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
        .expect("said");
    assert_eq!(served.line, why);
    assert_eq!(served.message.id, "device-signer-caller-refused");
}

/// A request's record sent on a `SOCK_SEQPACKET` connection of its own:
/// the caller's end and the signer's, as the signer accepts one.
fn sent(
    request: &Request,
) -> (
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
) {
    use std::io::Write as _;
    let (caller, signer) = atomos_syscall::net::socketpair(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::SEQPACKET,
        None,
    )
    .expect("a pair");
    let mut caller = std::os::unix::net::UnixStream::from(caller);
    caller
        .write_all(&request.encoded().expect("encoded"))
        .expect("sent");
    (caller, signer.into())
}

/// A signer admitting [`CALLER`] to every operation on a machine whose TPM
/// refuses every connection, the test's process in that unit, its files
/// under `directory`; and the TPM's port, held refusing.
fn answering(directory: &Path) -> (std::os::fd::OwnedFd, Signer) {
    let (refusing, machine) = refusing_tpm(directory);
    let processes = directory.join("processes");
    placed_in(&processes, &format!("0::/system.slice/{CALLER}"));
    let listener = listening(&directory.join("socket"));
    let signer = Signer::new(listener, every_operation(), processes, machine);
    (refusing, signer)
}

/// The signer's clock for a caller that says nothing past the signer's
/// patience: its first reading, at the accept, and every later one twice
/// the patience on.
#[derive(Debug, Clone, Default)]
struct SilentPast(Rc<Cell<Option<Instant>>>);

impl Clock for SilentPast {
    fn now(&self) -> Instant {
        let first = self.0.get().unwrap_or_else(Instant::now);
        let later = self.0.replace(Some(first)).is_some();
        if later {
            first + atomos_device_signer::serving::PATIENCE * 2
        } else {
            first
        }
    }
}

/// Verifies: REQ-TPM-37, REQ-TPM-9. Technique: fault-injection. Oracle:
/// specification. A caller that sends nothing within the signer's patience
/// -- past it on the signer's clock, which the test moves -- is refused,
/// and reads the refusal: the answer's write waits on its own, never within
/// what the request's wait left, which was nothing.
#[test]
fn a_caller_that_sent_nothing_in_time_reads_its_refusal() {
    let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
    let (_refusing, signer) = answering(directory.path());
    let signer = signer.with_clock(SilentPast::default());
    let (caller, stream) = atomos_syscall::net::socketpair(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::SEQPACKET,
        None,
    )
    .expect("a pair");
    let refused = signer.answered(stream.into());
    assert_eq!(refused.message.id, "device-signer-caller-refused");
    let within = atomos_testkit::timeout::Timeout::Answer.duration();
    let mut caller = atomos_cryptography::tls::Uninterrupted::new(
        std::os::unix::net::UnixStream::from(caller),
        within,
    );
    let record = atomos_signer::client::record_of(&mut caller).expect("answered");
    let answer = Answer::read(&record, Operation::CreateJournalAnchor).expect("an answer");
    let Answer::Refused(why) = answer else {
        panic!("refused: {answer:?}");
    };
    assert_eq!(why, refused.line);
    assert_eq!(
        why,
        format!(
            "{CALLER} (process {}) sent no request: nothing could be received: nothing \
             arrived within 0ns",
            std::process::id()
        )
    );
}

/// Verifies: REQ-TPM-37. Technique: fault-injection. Oracle: specification.
/// Over the caller's end once its request is sent: a caller that left is
/// said to have lost its answer -- the act, here the TPM's refusal, named,
/// and why --, never said answered; one that stays and does not read yet is
/// answered at once all the same, as its answer takes no room it must
/// make, and reads it after.
#[test]
fn an_answer_whose_caller_left_is_said_lost_and_one_it_does_not_read_yet_given() {
    let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
    let (_refusing, signer) = answering(directory.path());
    let asked = format!(
        "{CALLER} (process {}) asked for journal-anchor.create: refused, ",
        std::process::id()
    );

    let (caller, stream) = sent(&Request::CreateJournalAnchor);
    drop(caller);
    let lost = signer.answered(stream);
    assert_eq!(lost.message.id, "device-signer-answer-lost");
    assert_eq!(lost.priority, atomos_journal::Priority::Warning);
    assert!(
        lost.line.starts_with(&asked)
            && lost
                .line
                .contains(", and the answer could not be given: the caller did not take it: "),
        "{lost:?}"
    );

    let (caller, stream) = sent(&Request::CreateJournalAnchor);
    let given = signer.answered(stream);
    assert_eq!(given.message.id, "device-signer-operation-refused");
    let within = atomos_testkit::timeout::Timeout::Answer.duration();
    let mut caller = atomos_cryptography::tls::Uninterrupted::new(caller, within);
    let record = atomos_signer::client::record_of(&mut caller).expect("answered");
    let answer = Answer::read(&record, Operation::CreateJournalAnchor).expect("an answer");
    let Answer::Refused(why) = answer else {
        panic!("refused: {answer:?}");
    };
    assert_eq!(given.line, format!("{asked}{why}"));
}

/// Verifies: REQ-TPM-37, REQ-TPM-6. Technique: fault-injection. Oracle:
/// specification (the signature verified under the public half the signer
/// answered). Escape: ESC-73. The TPM refuses each session of the signature
/// as one a measurement broke (`TPM_RC_PCR_CHANGED`), each refusal a fifth
/// of the patience later on the signer's clock, until past the signer's
/// patience, as a slow start's retries took on a machine: the session
/// started again signs, and the signature reaches its caller, said done
/// once it was answered. Its breaker: the answer written within the
/// deadline set at the accept, as before 2027-01-01 -- the caller then
/// reads no answer.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_signature_whose_sessions_outlast_the_signer_s_patience_still_reaches_its_caller() {
    let clock = Arc::new(Moved::new());
    let fixture = Fixture::through_a_stand_in(every_operation(), &clock);
    let (answer, _) = fixture.asked(&Request::CreateJournalAnchor);
    let Answer::Anchor { public, .. } = answer else {
        panic!("made: {answer:?}");
    };
    let patience = atomos_device_signer::serving::PATIENCE;
    // Each refused session dated a fifth of the patience on: the sixth
    // passes it, well within the TPM's 30 attempts.
    let step = patience / 5;
    let moved = Arc::clone(&clock);
    let _forgotten = fixture.interposed().asked(TPM_CC_SIGN);
    fixture.interposed().answering(move |code| {
        (code == TPM_CC_SIGN && moved.passed() <= patience).then(|| {
            moved.advance(step);
            TPM_RC_PCR_CHANGED
        })
    });
    let start = BootStart {
        boot: BOOT,
        count: 3,
        epoch_key: b"the epoch's public half".to_vec(),
    };
    let (answer, served) = fixture.asked(&Request::SignBootStart {
        name: public.name.clone(),
        start: start.clone(),
    });
    assert_eq!(clock.passed(), patience + step);
    // Six sessions refused, the seventh signed.
    assert_eq!(fixture.interposed().asked(TPM_CC_SIGN), 7);
    let Answer::Signed(signature) = answer else {
        panic!("signed: {answer:?}");
    };
    assert!(
        ecdsa_verified(
            curve_of(public.curve),
            &public.spki,
            &message::boot_start(&start).expect("a message"),
            &signature
        )
        .expect("checked")
    );
    assert_eq!(served.message.id, "device-signer-operation-done");
    assert!(
        served
            .line
            .ends_with("asked for journal-anchor.sign-boot-start: done"),
        "{served:?}"
    );
}

/// Verifies: REQ-TPM-37. Technique: fault-injection. Oracle: specification
/// (`tpm2_getcap`'s lists of the TPM's persistent objects and NV indices).
/// A caller that left once its request was sent, before the TPM signed:
/// the signature is said lost, naming the caller, the operation and why,
/// and never done; the caller asking again is signed for; and what the TPM
/// keeps -- its persistent objects and its NV indices -- stands as it
/// stood before the signer was first asked: nothing of the lost answer,
/// nor of the key's making, is kept to be done twice.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn a_signature_whose_caller_left_is_said_lost_and_asking_again_leaves_the_tpm_as_it_was() {
    let clock = Arc::new(Moved::new());
    let fixture = Fixture::through_a_stand_in(every_operation(), &clock);
    let kept_by_the_tpm = || {
        ["handles-persistent", "handles-nv-index"]
            .map(|kind| fixture.tpm().asked("tpm2_getcap", &[kind]).stdout)
    };
    let before = kept_by_the_tpm();
    let (answer, _) = fixture.asked(&Request::CreateJournalAnchor);
    let Answer::Anchor { public, .. } = answer else {
        panic!("made: {answer:?}");
    };
    // The TPM signs only once the caller has left.
    let (left, leaving) = mpsc::channel::<()>();
    fixture.interposed().answering(move |code| {
        if code == TPM_CC_SIGN {
            let _left = leaving.recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration());
        }
        None
    });
    let request = Request::SignBootStart {
        name: public.name,
        start: BootStart {
            boot: BOOT,
            count: 4,
            epoch_key: b"the epoch's public half".to_vec(),
        },
    };
    let caller = atomos_syscall::net::socket(
        atomos_syscall::net::AddressFamily::UNIX,
        atomos_syscall::net::SocketType::SEQPACKET,
        None,
    )
    .expect("a socket");
    atomos_syscall::net::connect(
        &caller,
        &atomos_syscall::net::SocketAddrUnix::new(&fixture.socket).expect("an address"),
    )
    .expect("connected");
    let mut caller = std::os::unix::net::UnixStream::from(caller);
    std::io::Write::write_all(&mut caller, &request.encoded().expect("encoded")).expect("sent");
    drop(caller);
    // Every signing from here on goes at once.
    drop(left);
    let lost = fixture.said();
    assert_eq!(lost.message.id, "device-signer-answer-lost");
    assert!(
        lost.line.starts_with(&format!(
            "{CALLER} (process {}) asked for journal-anchor.sign-boot-start, which the TPM did, \
             and the answer could not be given: the caller did not take it: ",
            std::process::id()
        )),
        "{lost:?}"
    );
    let (answer, served) = fixture.asked(&request);
    assert!(matches!(answer, Answer::Signed(_)), "{answer:?}");
    assert_eq!(served.message.id, "device-signer-operation-done");
    assert_eq!(kept_by_the_tpm(), before);
}
