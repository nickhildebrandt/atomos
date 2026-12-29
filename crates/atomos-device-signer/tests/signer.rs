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

use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::mpsc;

use atomos_cryptography::public_key::{Curve as KeyCurve, ecdsa_verified};
use atomos_device_signer::operations::Machine;
use atomos_device_signer::serving::Signer;
use atomos_journal::{Recorded, Sending};
use atomos_signer::admission::{Admission, Admissions};
use atomos_signer::client::ask;
use atomos_signer::message;
use atomos_signer::protocol::{Answer, BootStart, Curve, Operation, Request};
use atomos_testkit::tpm::{Emulator, PARENTS, PolicyKey as PolicyKeyFile};
use atomos_tpm::policy::{PolicyKey, policy_pcr};

/// The unit the test's process stands in for, admitted to every operation.
const CALLER: &str = "atomos-journal-sealer.service";

/// This boot, as the kernel would name it to the signer.
const BOOT: [u8; 16] = [0x5a; 16];

/// A machine in its moment and a signer for it, the test's process in the
/// unit `processes` names.
struct Fixture {
    _directory: tempfile::TempDir,
    _tpm: Option<Emulator>,
    _refusing: Option<std::os::fd::OwnedFd>,
    socket: PathBuf,
    processes: PathBuf,
    served: mpsc::Receiver<Recorded>,
}

impl Fixture {
    /// The signer at work for `admissions`, until it idles.
    fn started(admissions: Admissions) -> Self {
        let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
        let at = |path: &str| directory.path().join(path);
        let tpm = Emulator::started(directory.path());
        tpm.with_parent(PARENTS[0], directory.path());
        tpm.extend(7, b"secure boot, with the project's db");
        tpm.extend(11, b"the image");
        // The image's key and its signature, as atomos-init hands them on.
        let image = PolicyKeyFile::made(directory.path(), "image");
        let key = PolicyKey::read(&std::fs::read(image.public()).expect("read")).expect("a key");
        let pcr_11 =
            atomos_cryptography::tpm::Tpm::open(atomos_cryptography::tpm::Device::Emulator {
                port: tpm.port(),
            })
            .expect("opened")
            .pcrs(&[11])
            .expect("read")[0];
        let signature = image.signed(
            &policy_pcr(&[0u8; 32], &[11], &[pcr_11]),
            &key.fingerprint(),
            directory.path(),
        );
        std::fs::create_dir_all(at("root/run/systemd")).expect("a directory");
        std::fs::copy(
            image.public(),
            at("root/run/systemd/tpm2-pcr-public-key.pem"),
        )
        .expect("copied");
        std::fs::write(at("root/run/systemd/tpm2-pcr-signature.json"), signature).expect("written");
        let machine = Machine::new(
            atomos_cryptography::tpm::Device::Emulator { port: tpm.port() },
            at("root"),
            Some(hex::encode(BOOT)),
        );
        Self::serving(directory, Some(tpm), None, admissions, machine)
    }

    /// The signer at work for `admissions` on a machine whose TPM refuses
    /// every connection: what is judged before the TPM is asked.
    fn without_a_tpm(admissions: Admissions) -> Self {
        let directory = atomos_testkit::shallow::directory("signer").expect("a directory");
        let (refusing, at) = atomos_testkit::listening::refusing();
        let root = directory.path().join("root");
        let handed = root.join("run/systemd");
        std::fs::create_dir_all(&handed).expect("a directory");
        std::fs::write(
            handed.join("tpm2-pcr-public-key.pem"),
            include_bytes!("fixtures/policy-key/image.pem"),
        )
        .expect("written");
        let machine = Machine::new(
            atomos_cryptography::tpm::Device::Emulator { port: at.port() },
            root,
            Some(hex::encode(BOOT)),
        );
        Self::serving(directory, None, Some(refusing), admissions, machine)
    }

    /// The signer serving `machine` for `admissions` on a socket in
    /// `directory`, the test's process in the admitted unit.
    fn serving(
        directory: tempfile::TempDir,
        tpm: Option<Emulator>,
        refusing: Option<std::os::fd::OwnedFd>,
        admissions: Admissions,
        machine: Machine,
    ) -> Self {
        let processes = directory.path().join("processes");
        let socket = directory.path().join("socket");
        let listener = listening(&socket);
        let signer = Signer::new(listener, admissions, processes.clone(), machine);
        let (said, served) = mpsc::channel();
        std::thread::spawn(move || {
            signer
                .serve(
                    atomos_testkit::timeout::Timeout::Answer.duration(),
                    &mut Sending(said),
                )
                .expect("served");
        });
        let fixture = Self {
            _directory: directory,
            _tpm: tpm,
            _refusing: refusing,
            socket,
            processes,
            served,
        };
        fixture.placed_in("0::/system.slice/atomos-journal-sealer.service");
        fixture
    }

    /// The test's process placed where `cgroup` says, as its
    /// `/proc/<pid>/cgroup` would.
    fn placed_in(&self, cgroup: &str) {
        let own = self.processes.join(std::process::id().to_string());
        std::fs::create_dir_all(&own).expect("a directory");
        std::fs::write(own.join("cgroup"), format!("{cgroup}\n")).expect("written");
    }

    /// `request` asked, its answer, and what the signer said of it.
    fn asked(&self, request: &Request) -> (Answer, Recorded) {
        let answer = ask(&self.socket, request).expect("answered");
        let served = self
            .served
            .recv_timeout(atomos_testkit::timeout::Timeout::Answer.duration())
            .expect("said");
        (answer, served)
    }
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

/// Verifies: REQ-TPM-8, REQ-TPM-4. Technique: scenario. Oracle: reference.
#[test]
#[ignore = "an oracle: needs swtpm, tpm2-tools and openssl, and the mechanism stage runs it"]
fn an_admitted_unit_has_the_anchor_key_made_checked_and_a_boot_s_start_signed_in_the_moment() {
    let fixture = Fixture::started(every_operation());
    let (answer, served) = fixture.asked(&Request::CreateJournalAnchor);
    let Answer::Created { kept: key, public } = answer else {
        panic!("made: {answer:?}");
    };
    assert_eq!(public.curve, Curve::P384);
    assert!(
        served
            .text
            .starts_with(&format!("{CALLER} (process {})", std::process::id()))
            && served
                .text
                .ends_with("asked for journal-anchor.create: done"),
        "{served:?}"
    );
    assert_eq!(
        served.message.map(|message| message.name),
        Some("device-signer-operation-done")
    );

    let (answer, _) = fixture.asked(&Request::CheckJournalAnchor { kept: key.clone() });
    assert_eq!(answer, Answer::Checked(public.clone()));

    let start = BootStart {
        boot: BOOT,
        count: 7,
        epoch_key: b"the epoch's public half".to_vec(),
    };
    let (answer, served) = fixture.asked(&Request::SignBootStart {
        kept: key.clone(),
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
            .text
            .ends_with("asked for journal-anchor.sign-boot-start: done"),
        "{served:?}"
    );

    // Another boot's start is no start of this boot's.
    let (answer, served) = fixture.asked(&Request::SignBootStart {
        kept: key,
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
    assert!(served.text.contains("refused"), "{served:?}");
    assert_eq!(
        served.message.map(|message| message.name),
        Some("device-signer-operation-refused")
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
            .text
            .starts_with(&format!("{CALLER} (process {})", std::process::id()))
            && served
                .text
                .contains("asked for journal-anchor.create: refused, "),
        "{served:?}"
    );
    assert_eq!(
        served.message.map(|message| message.name),
        Some("device-signer-operation-refused")
    );

    let refused = |cgroup: &str, request: &Request, named: &str| {
        fixture.placed_in(cgroup);
        let (answer, served) = fixture.asked(request);
        let Answer::Refused(why) = answer else {
            panic!("refused: {answer:?}");
        };
        assert!(why.contains(named) && why.contains("not admitted"), "{why}");
        assert_eq!(why, served.text);
        assert_eq!(
            served.message.map(|message| message.name),
            Some("device-signer-caller-refused")
        );
    };
    let check = Request::CheckJournalAnchor { kept: vec![0; 4] };
    refused(
        "0::/system.slice/atomos-journal-sealer.service",
        &check,
        CALLER,
    );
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
        "0::/system.slice/atomos-journal-sealer.service/payload",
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
            .text
            .starts_with("a caller who could not be told was refused: "),
        "{served:?}"
    );
    assert_eq!(
        served.message.map(|message| message.name),
        Some("device-signer-caller-refused")
    );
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
    assert_eq!(served.text, why);
    assert_eq!(
        served.message.map(|message| message.name),
        Some("device-signer-caller-refused")
    );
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
    assert_eq!(served.text, why);
    assert_eq!(
        served.message.map(|message| message.name),
        Some("device-signer-caller-refused")
    );
}
