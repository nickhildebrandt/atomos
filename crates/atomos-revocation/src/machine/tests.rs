// SPDX-License-Identifier: Apache-2.0

//! The machine's source, against the files as their writers lay them, and
//! against real handshakes of atomos-cryptography's clients and servers:
//! the end-to-end form of the check, the cryptography crate's own tests
//! asking a source of their own.

use std::ffi::OsString;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, mpsc};
use std::time::{Duration, SystemTime};

use atomos_cryptography::certificate::{
    self, Certificate as Issued, ExtendedKeyUsage, Issuer, Verification,
};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::tls::revocation::{
    Authority, Certificate, Checked, Description, Digest, Judgement, Late, Moment, Reason,
    Revocation, Roots, Source, Verdict,
};
use atomos_cryptography::tls::{Client, Error, Server};
use atomos_journal::message::revocation::{
    REVOCATION_LIST_CURRENT, REVOCATION_LIST_LATE, REVOCATION_LIST_MISSING,
    REVOCATION_LIST_UNREADABLE, REVOCATION_PART_UNREAD,
};
use atomos_journal::{Recorded, Sending};
use atomos_pki::domain::ProjectDomain;
use atomos_pki::profile::{self, Profile, Usage};
use atomos_pki::verification::{self, Expected, Subject};
use atomos_syscall::fs::inotify::{self, EventFlags};
use atomos_syscall_process::Errno;
use proptest::prelude::*;

use super::reader::{EVENTS_READ, MOST_EVENTS, READS, Reader, drained};
use super::{Ended, Machine, Own, OwnChain, Place, Renewal, Unopened, Unread};
use crate::list::{self, Contents};
use crate::standing::{Standing, Table};
use crate::{Anchor, Chain, Leaf};

/// The name the world's servers are asked by.
const HOST: &str = "revoked.test";

/// The project domain the world's root permits, [`HOST`] below it.
const DOMAIN: &str = "test";

/// The world's list's moment: the filters' and OneCRL's.
const LISTED: Moment = Moment(1_767_312_000_000);

/// `LISTED`, as a clock reads it.
fn listed_now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_millis(LISTED.0)
}

/// A certificate of the world: its key, and itself.
struct Minted {
    key: PrivateKey,
    certificate: Issued,
}

impl Minted {
    /// Its key digest, as the register names it.
    fn key(&self) -> Digest {
        self.certificate.key_digest().expect("its key")
    }

    /// Its private key's PEM.
    fn key_pem(&self) -> Vec<u8> {
        self.key
            .pem()
            .expect("its key")
            .expose_secret()
            .as_bytes()
            .to_vec()
    }

    /// Its PEM.
    fn pem(&self) -> Vec<u8> {
        self.certificate.pem().expect("its PEM").into_bytes()
    }

    /// Its hashes, as OneCRL lists it by issuer and serial.
    fn issuer_serial(&self) -> Digest {
        Description::presented(&self.pem(), &Roots::default())
            .expect("described")
            .certificates()[0]
            .issuer_serial
    }
}

/// A certificate named `name`, issued by `issuer` -- itself where none --
/// by its profile (decision 0346): the project's root, signed by itself,
/// or an intermediate below it where `authority`; else a server's for
/// [`HOST`] where it has an issuer, or a certificate of no authority
/// signed by its own key where it has none.
fn minted(name: &str, issuer: Option<&Minted>, authority: bool) -> Minted {
    let key = PrivateKey::made(KeyKind::probe(Kind::EcdsaP384)).expect("a key");
    let now = i64::try_from(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("a moment");
    let domain = ProjectDomain::read(DOMAIN).expect("a domain");
    let profile = match (issuer, authority) {
        (None, true) => Profile::Root {
            domain: &domain,
            name,
        },
        (Some(_), true) => Profile::Intermediate {
            domain: &domain,
            name,
            usage: Usage::Serving,
        },
        (Some(_), false) => Profile::WorldServer {
            name,
            names: &[HOST],
        },
        (None, false) => Profile::Pinned { name },
    };
    let public = key.public().expect("its public half");
    let signer = match issuer {
        Some(issuer) => Issuer::Authority(&issuer.certificate, &issuer.key),
        None => Issuer::Itself(&key),
    };
    let certificate =
        profile::issue(&profile, &public, signer, now - 3_600, now + 86_400).expect("issued");
    Minted { key, certificate }
}

/// Where the parts of a world in `directory` lie: the list's directory,
/// the table's and the floor, each in it.
fn place_in(directory: &Path) -> Place {
    Place {
        lists: directory.join("revocation"),
        standing: directory.join("standing"),
        floor: directory.join("floor"),
        root: None,
    }
}

/// The place of a world in `directory`, its two directories made, as the
/// image lays them.
fn laid_in(directory: &Path) -> Place {
    let place = place_in(directory);
    for directory in [&place.lists, &place.standing] {
        std::fs::create_dir_all(directory).expect("the directory");
    }
    place
}

/// `bytes` written beside `path`, then renamed onto it: the one event the
/// directory tells of it.
fn replaced(path: &Path, bytes: &[u8]) {
    use std::io::Write as _;

    use atomos_syscall_process::replacement::{Attributes, Existing, replace};
    replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(bytes),
    )
    .expect("replaced");
}

/// A source over a place, renewed as a loop renews it, and what it said.
struct Tested {
    machine: Arc<Machine>,
    renewal: Renewal,
    said: mpsc::Receiver<Recorded>,
}

impl Tested {
    /// The source of `place`, chains to `organisation` an organisation's.
    fn of(place: Place, organisation: Roots) -> Self {
        let (told, said) = mpsc::channel();
        let reader = Reader::new(place, organisation);
        let machine = Arc::new(Machine::over(&reader, Box::new(Sending(told))));
        Self {
            renewal: Renewal {
                reader,
                machine: Arc::clone(&machine),
            },
            machine,
            said,
        }
    }

    /// The source of `place`, no roots told apart.
    fn at(place: Place) -> Self {
        Self::of(place, Roots::default())
    }

    /// The source renewed by what its directories told, as a loop renews
    /// it at their event.
    fn renewed(&mut self) -> &Arc<Machine> {
        self.renewal.renew();
        &self.machine
    }

    /// Its list's moment and lateness at `now`, renewed first.
    fn list(&mut self, now: SystemTime) -> Option<(Moment, bool)> {
        self.renewed().list(now)
    }

    /// What did not read, renewed first.
    fn unread(&mut self) -> Vec<Unread> {
        self.renewed().unread()
    }

    /// The standing of `key`, renewed first.
    fn standing_of(&mut self, key: &Digest) -> Verdict {
        self.renewed().standing_of(key, SystemTime::now()).verdict
    }

    /// The names of the messages it said since last asked.
    fn said(&self) -> Vec<&'static str> {
        self.said
            .try_iter()
            .map(|said| said.message.map_or("-", |message| message.name))
            .collect()
    }
}

/// The world: a root, an intermediate under it, and two servers under
/// that, in a directory of its own.
struct World {
    root: Minted,
    intermediate: Minted,
    standing: Minted,
    other: Minted,
    directory: tempfile::TempDir,
}

impl World {
    fn new() -> Self {
        let root = minted("a root", None, true);
        let intermediate = minted("an intermediate", Some(&root), true);
        let standing = minted("standing", Some(&intermediate), false);
        let other = minted("other", Some(&intermediate), false);
        let directory = tempfile::tempdir().expect("a directory");
        laid_in(directory.path());
        Self {
            root,
            intermediate,
            standing,
            other,
            directory,
        }
    }

    /// Where its parts lie.
    fn place(&self) -> Place {
        place_in(self.directory.path())
    }

    /// The table of standing at `moment` holding `subjects`, renamed into
    /// place.
    fn table(&self, moment: Moment, subjects: &[Digest]) {
        let table = Table::new(moment, subjects).expect("a table");
        replaced(&self.place().project(), &table.write());
    }

    /// The place of the world, its root the project's where `project`:
    /// laid where the machine keeps it.
    fn place_of(&self, project: bool) -> Place {
        let root = self.directory.path().join("root.crt");
        if project {
            replaced(&root, &self.root.pem());
        }
        Place {
            root: Some(root),
            ..self.place()
        }
    }

    /// The source of the world, chains to the root its project's where
    /// `project`.
    fn source(&self, project: bool) -> Tested {
        Tested::at(self.place_of(project))
    }

    /// `server`'s chain as it presents it: itself and the intermediate.
    fn chain(&self, server: &Minted) -> Vec<u8> {
        let mut chain = server.pem();
        chain.extend(self.intermediate.pem());
        chain
    }

    /// A handshake with the server presenting `server`, its client asking
    /// `machine`: the client's outcome -- the open connection -- and the
    /// server's.
    fn handshake(
        &self,
        server: &Minted,
        machine: &Arc<Machine>,
    ) -> (
        Result<atomos_cryptography::tls::Stream<UnixStream>, Error>,
        Result<(), Error>,
    ) {
        let serving = Server::presenting(&self.chain(server), &server.key_pem()).expect("a server");
        let client = Client::trusting_only(
            &self.root.pem(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::By(Arc::clone(machine) as Arc<dyn Revocation>),
        )
        .expect("a client");
        let (near, far) = UnixStream::pair().expect("a pair");
        let accepted = std::thread::spawn(move || serving.accept(far).map(|_| ()));
        let connected = client.connect(HOST, near);
        (connected, accepted.join().expect("the server"))
    }

    /// The verdict a handshake with `server` came to.
    fn verdict(&self, server: &Minted, machine: &Arc<Machine>) -> Option<Verdict> {
        match self.handshake(server, machine).0 {
            Ok(stream) => stream.revocation().map(|judged| judged.verdict),
            Err(Error::Revoked {
                authority, as_of, ..
            }) => Some(Verdict::Revoked {
                source: authority,
                as_of,
            }),
            Err(other) => panic!("{}", atomos_error::said(&other)),
        }
    }
}

/// The list at `moment`, OneCRL listing `onecrl`'s certificates by
/// issuer and serial, written as the fetcher writes it at `path`.
fn write_list(path: &Path, moment: Moment, onecrl: &[&Minted]) {
    let bytes = list::write(&Contents {
        crlite_moment: moment,
        onecrl_moment: moment,
        issuer_serial: onecrl.iter().map(|minted| minted.issuer_serial()).collect(),
        subject_and_key: Vec::new(),
        filters: Vec::new(),
    })
    .expect("a list");
    replaced(path, &bytes);
}

/// Verifies: REQ-REVOCATION-20. Technique: partition. Oracle: specification.
///
/// End to end, by decision 0415 item 5 and RFC 8446 section 6.2: a client
/// of atomos-cryptography's asking the machine's source refuses, over a
/// real handshake, a server whose intermediate OneCRL lists, with
/// `certificate_revoked` heard by the server and the error naming who said
/// so and as of when; the same source takes a chain the list does not name.
#[test]
fn a_handshake_asking_the_machine_s_source_refuses_a_chain_onecrl_lists() {
    let world = World::new();
    write_list(&world.place().list(), LISTED, &[&world.intermediate]);
    let mut source = world.source(false);
    let machine = Arc::clone(source.renewed());
    let (client, server) = world.handshake(&world.standing, &machine);
    match client {
        Err(Error::Revoked {
            peer,
            subject,
            authority,
            as_of,
        }) => {
            assert_eq!((peer.as_str(), subject.as_str()), (HOST, "standing"));
            assert_eq!((authority, as_of), (Source::OneCrl, LISTED));
        }
        other => panic!("refused as revoked, not {:?}", other.map(|_| ())),
    }
    let alert = server.expect_err("the server heard it").to_string();
    assert!(alert.contains("certificate revoked"), "{alert}");
    write_list(&world.place().list(), Moment(LISTED.0 + 1), &[]);
    source.renewed();
    assert_eq!(
        world.verdict(&world.standing, &machine),
        Some(Verdict::Unknown {
            reason: Reason::NoTimestamp
        }),
        "a leaf of no Certificate Transparency timestamp is not known to CRLite"
    );
}

/// Verifies: REQ-REVOCATION-23. Technique: state-transition. Oracle: specification.
///
/// End to end, by decision 0415 item 6 and 0379 item 6: a chain to the
/// project's root stands while the register's table holds every key of it.
/// A certificate revoked while a connection stands -- a table carried in by
/// hand withdraws the leaf -- is found revoked when the open connection is
/// judged again, at once, though the carried table grants nothing; and one
/// revoked while the program runs is refused at its next handshake, the
/// parts renewed on the source's own thread at the table's event.
#[test]
fn a_certificate_revoked_while_a_connection_stands_and_while_the_program_runs() {
    let world = World::new();
    let (root, intermediate, leaf, other) = (
        world.root.key(),
        world.intermediate.key(),
        world.standing.key(),
        world.other.key(),
    );
    world.table(LISTED, &[root, intermediate, leaf, other]);
    let reader = Reader::new(world.place_of(true), Roots::default());
    let (told, _said) = mpsc::channel::<Recorded>();
    let machine = Arc::new(Machine::over(&reader, Box::new(Sending(told))));
    let renewal = Renewal {
        reader,
        machine: Arc::clone(&machine),
    };
    std::thread::spawn(move || renewal.renewing());
    let (connected, server) = world.handshake(&world.standing, &machine);
    server.expect("accepted");
    let mut open = connected.expect("connected");
    assert_eq!(
        open.revocation().map(|judged| judged.verdict),
        Some(Verdict::NotRevoked {
            source: Source::Register,
            as_of: LISTED
        })
    );
    // Carried in by hand, of the same moment: the leaf withdrawn, a key
    // granted that no table held.
    let mut seen = machine.renewals();
    world.table(LISTED, &[root, intermediate, other, [9; 32]]);
    while machine.standing_of(&leaf, listed_now()).verdict
        == (Verdict::NotRevoked {
            source: Source::Register,
            as_of: LISTED,
        })
    {
        seen = machine.changed_since(seen).expect("renewed");
    }
    assert_eq!(
        open.judged_again().map(|judged| judged.verdict),
        Some(Verdict::Revoked {
            source: Source::Register,
            as_of: LISTED
        })
    );
    assert!(matches!(
        machine.standing_of(&[9; 32], listed_now()).verdict,
        Verdict::Revoked { .. }
    ));
    // Connected, later: the other server withdrawn while the program runs.
    let later = Moment(LISTED.0 + 1);
    world.table(later, &[root, intermediate, [9; 32]]);
    while machine.standing_of(&[9; 32], listed_now()).verdict
        != (Verdict::NotRevoked {
            source: Source::Register,
            as_of: later,
        })
    {
        seen = machine.changed_since(seen).expect("renewed");
    }
    assert_eq!(
        world.verdict(&world.other, &machine),
        Some(Verdict::Revoked {
            source: Source::Register,
            as_of: later
        })
    );
}

/// Verifies: REQ-REVOCATION-37. Technique: partition. Oracle: specification.
///
/// End to end, by decision 0415 items 5 and 6: a chain verified outside a
/// handshake -- by atomos-cryptography's one chain verifier, and by
/// atomos-pki's over it -- asks the machine's source as a handshake asks a
/// peer's. A chain of the public web whose intermediate OneCRL lists is
/// refused by both, naming the certificate, OneCRL and its moment; a chain
/// to the project's root is judged by the register's standing, taken while
/// the table holds every key of it and refused by both, naming the
/// register and the table's moment, once the leaf's key is withdrawn.
#[test]
fn a_chain_verified_outside_a_handshake_asks_the_machine_s_source_as_one_inside() {
    let world = World::new();
    let read = |minted: &Minted| Issued::read_pem(&minted.pem()).expect("a certificate");
    let (root, intermediate, leaf) = (
        read(&world.root),
        read(&world.intermediate),
        read(&world.standing),
    );
    let domain = ProjectDomain::read(DOMAIN).expect("a domain");
    let both = |machine: &Arc<Machine>, authority: Authority| {
        let checked = Checked::By(Arc::clone(machine) as Arc<dyn Revocation>);
        let verified = certificate::verify(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &Verification {
                usage: Some(ExtendedKeyUsage::Server),
                host: Some(HOST),
                ..Verification::default()
            },
            authority,
            &checked,
        );
        let profiled = verification::verify(
            &leaf,
            std::slice::from_ref(&intermediate),
            std::slice::from_ref(&root),
            &Expected {
                domain: &domain,
                usage: Usage::Serving,
                subject: Subject::Host(HOST),
                at: None,
            },
            &checked,
        );
        (verified, profiled)
    };
    let refused = |verified: Result<Option<Judgement>, certificate::Unverified>| match verified {
        Err(certificate::Unverified::Revoked {
            subject,
            authority,
            as_of,
            ..
        }) => (subject, authority, as_of),
        other => panic!("refused as revoked, not {other:?}"),
    };
    let profiled_refused =
        |profiled: Result<Option<Judgement>, verification::Unverified>| match profiled {
            Err(verification::Unverified::Chain(chain)) => refused(Err(chain)),
            other => panic!("refused as revoked, not {other:?}"),
        };
    // The public web's: OneCRL lists the intermediate.
    write_list(&world.place().list(), LISTED, &[&world.intermediate]);
    let mut public = world.source(false);
    let (verified, profiled) = both(public.renewed(), Authority::Public);
    let listed = ("standing".to_owned(), Source::OneCrl, LISTED);
    assert_eq!(refused(verified), listed);
    assert_eq!(profiled_refused(profiled), listed);
    // The project's: every key held, then the leaf's withdrawn.
    let keys = [
        world.root.key(),
        world.intermediate.key(),
        world.standing.key(),
    ];
    world.table(LISTED, &keys);
    let mut project = world.source(true);
    let standing = Some(Verdict::NotRevoked {
        source: Source::Register,
        as_of: LISTED,
    });
    let (verified, profiled) = both(project.renewed(), Authority::Project);
    let verdict = |judged: Option<Judgement>| judged.map(|judged| judged.verdict);
    assert_eq!(verdict(verified.expect("held")), standing);
    assert_eq!(verdict(profiled.expect("held")), standing);
    let later = Moment(LISTED.0 + 1);
    world.table(later, &keys[..2]);
    let (verified, profiled) = both(project.renewed(), Authority::Project);
    let withdrawn = ("standing".to_owned(), Source::Register, later);
    assert_eq!(refused(verified), withdrawn);
    assert_eq!(profiled_refused(profiled), withdrawn);
}

/// Verifies: REQ-REVOCATION-21. Technique: state-transition. Oracle: specification.
///
/// The case by name, the block's decision on decision 0415 item 7: a list
/// missing, or late, refuses nothing for its absence or its age -- a chain
/// of the public web is taken, not known or late, so that a machine is
/// never cut off from the server it would fetch a newer list from -- and
/// is said in the journal once, with the way out; a current list taken is
/// said once too, and nothing again while nothing changes. A chain of the
/// project's says nothing of the list.
#[test]
fn a_missing_or_late_list_refuses_nothing_and_is_said_once_with_its_way_out() {
    let world = World::new();
    let mut source = world.source(false);
    let machine = Arc::clone(source.renewed());
    for _ in 0..2 {
        assert_eq!(
            world.verdict(&world.standing, &machine),
            Some(Verdict::Unknown {
                reason: Reason::NoList
            })
        );
    }
    assert_eq!(source.said(), ["revocation-list-missing"]);
    assert_ne!(REVOCATION_LIST_MISSING.remedy, "");
    // A list signed two days ago: late, still used, nothing refused.
    let old = Moment(Moment::at(SystemTime::now()).0 - 2 * 86_400_000);
    write_list(&world.place().list(), old, &[]);
    source.renewed();
    let (connected, server) = world.handshake(&world.standing, &machine);
    server.expect("accepted");
    assert_eq!(
        connected
            .expect("taken")
            .revocation()
            .map(|judged| judged.late),
        Some(Some(Late::List { as_of: old }))
    );
    world.handshake(&world.standing, &machine).0.expect("taken");
    assert_eq!(source.said(), [REVOCATION_LIST_LATE.name]);
    // Current again: said once.
    write_list(&world.place().list(), Moment::at(SystemTime::now()), &[]);
    source.renewed();
    for _ in 0..2 {
        world.handshake(&world.standing, &machine).0.expect("taken");
    }
    assert_eq!(source.said(), [REVOCATION_LIST_CURRENT.name]);
    // A chain to the project's root is the table's: nothing of the list.
    let mut project = world.source(true);
    world.table(LISTED, &[[1; 32]]);
    let machine = Arc::clone(project.renewed());
    assert_eq!(
        world.verdict(&world.standing, &machine),
        Some(Verdict::Revoked {
            source: Source::Register,
            as_of: LISTED
        })
    );
    assert_eq!(project.said(), Vec::<&str>::new());
}

/// Verifies: REQ-REVOCATION-31. Technique: state-transition. Oracle: specification.
///
/// The case by name, the coordinator's ruling on form D (2026-12-30): the
/// list's file is read once and asked in pieces for as long as the program
/// runs. Cut short after its reading, or written over in place -- here by
/// a list of its own length, which would read --, it answers a chain of the
/// public web not known for that reason, never not revoked, what OneCRL
/// lists staying revoked from the tables in memory; it is said once, with
/// its way out; a list renamed over it is taken at the next renewal, and
/// said current again.
#[test]
fn a_list_cut_short_or_written_over_after_its_reading_answers_not_known_once_said() {
    use std::os::unix::fs::FileExt as _;

    let world = World::new();
    let place = world.place();
    let mut source = world.source(false);
    let machine = Arc::clone(source.renewed());
    let unreadable = Some(Verdict::Unknown {
        reason: Reason::Unreadable,
    });
    let read = Some(Verdict::Unknown {
        reason: Reason::NoTimestamp,
    });
    let revoked = |verdict: Option<Verdict>| {
        matches!(
            verdict,
            Some(Verdict::Revoked {
                source: Source::OneCrl,
                ..
            })
        )
    };
    let current = Moment::at(SystemTime::now());
    write_list(&place.list(), current, &[&world.other]);
    source.renewed();
    assert_eq!(world.verdict(&world.standing, &machine), read);
    assert_eq!(source.said(), Vec::<&str>::new());
    // Cut short in place, the renewal not yet come.
    let length = std::fs::metadata(place.list()).expect("the list").len();
    std::fs::OpenOptions::new()
        .write(true)
        .open(place.list())
        .and_then(|file| file.set_len(length / 2))
        .expect("cut short");
    for _ in 0..2 {
        assert_eq!(world.verdict(&world.standing, &machine), unreadable);
        assert!(revoked(world.verdict(&world.other, &machine)));
    }
    assert_eq!(source.said(), [REVOCATION_LIST_UNREADABLE.name]);
    assert_ne!(REVOCATION_LIST_UNREADABLE.remedy, "");
    // A list renamed over it: taken, current again.
    write_list(&place.list(), current, &[&world.other]);
    source.renewed();
    assert_eq!(world.verdict(&world.standing, &machine), read);
    assert_eq!(source.said(), [REVOCATION_LIST_CURRENT.name]);
    // Written over in place by a list of the same length. The file
    // system's clock is coarse: the write is stamped apart from the
    // reading's moment -- at the epoch --, as a write after the clock's
    // next tick is (`Opened::intact`).
    let other = list::write(&Contents {
        crlite_moment: Moment(current.0 + 1),
        onecrl_moment: Moment(current.0 + 1),
        issuer_serial: vec![world.other.issuer_serial()],
        subject_and_key: Vec::new(),
        filters: Vec::new(),
    })
    .expect("a list");
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(place.list())
        .expect("the list");
    assert_eq!(
        u64::try_from(other.len()).ok(),
        Some(file.metadata().expect("its length").len())
    );
    file.write_all_at(&other, 0).expect("written over");
    file.set_modified(SystemTime::UNIX_EPOCH).expect("stamped");
    drop(file);
    for _ in 0..2 {
        assert_eq!(world.verdict(&world.standing, &machine), unreadable);
        assert!(revoked(world.verdict(&world.other, &machine)));
    }
    assert_eq!(source.said(), [REVOCATION_LIST_UNREADABLE.name]);
}

/// Verifies: REQ-REVOCATION-31. Technique: scenario. Oracle: specification.
///
/// The coordinator's ruling on form D (2026-12-30): a program that runs
/// for weeks takes each new list renamed over the old at its next renewal,
/// without a restart, and closes the file it held -- one file of the
/// list's directory open, however many lists came.
#[test]
fn a_replaced_list_is_taken_without_a_restart_and_the_old_file_closed() {
    let world = World::new();
    let place = world.place();
    let mut source = world.source(false);
    let machine = Arc::clone(source.renewed());
    let now = listed_now();
    for round in 0..6 {
        let moment = Moment(LISTED.0 + round);
        write_list(&place.list(), moment, &[]);
        assert_eq!(source.list(now), Some((moment, false)));
        assert_eq!(
            world.verdict(&world.standing, &machine),
            Some(Verdict::Unknown {
                reason: Reason::NoTimestamp
            })
        );
        assert_eq!(open_beneath(&place.lists), 1, "round {round}");
    }
    drop(source);
    drop(machine);
    assert_eq!(open_beneath(&place.lists), 0);
}

/// The issuer whose every key the filters of [`revoking`] revoke.
const ISSUER: Digest = [0x15; 32];

/// The log the filters of [`revoking`] cover, every moment of it.
const LOGGED: Digest = [0x4c; 32];

/// A CRLite filter in Mozilla's encoding 3 covering every moment of
/// [`LOGGED`], of no columns, with a block for each of `issuers` -- in
/// their order -- of no width and inverted, so that it answers every key
/// of them revoked (REQ-REVOCATION-9), each block listing `exceptions`
/// exceptions of no octets, which no serial is.
fn revoking(issuers: &[Digest], exceptions: usize) -> Vec<u8> {
    let long = |bytes: &mut Vec<u8>, value: u64| bytes.extend_from_slice(&value.to_le_bytes());
    let count = |count: usize| u64::try_from(count).expect("a count");
    let mut bytes = vec![3, 0];
    long(&mut bytes, 1);
    bytes.extend_from_slice(&LOGGED);
    long(&mut bytes, 0);
    long(&mut bytes, u64::MAX);
    long(&mut bytes, count(issuers.len()));
    for issuer in issuers {
        long(&mut bytes, 32);
        bytes.extend_from_slice(issuer);
        bytes.extend_from_slice(&[0; 5 * 8]);
        bytes.push(1);
        long(&mut bytes, count(exceptions));
        for _ in 0..exceptions {
            long(&mut bytes, 0);
        }
    }
    // No approximate column, and an exact column of no word.
    long(&mut bytes, 0);
    long(&mut bytes, 0);
    bytes
}

/// The list at `moment` of `filters`, OneCRL listing nothing, written as
/// the fetcher writes it at `path`: renamed over what lay there.
fn write_filters(path: &Path, moment: Moment, filters: &[&[u8]]) {
    replaced(path, &filtered(moment, filters));
}

/// The list at `moment` of `filters`, OneCRL listing nothing, laid out and
/// not read: one a reader may refuse.
fn filtered(moment: Moment, filters: &[&[u8]]) -> Vec<u8> {
    list::laid(&Contents {
        crlite_moment: moment,
        onecrl_moment: moment,
        issuer_serial: Vec::new(),
        subject_and_key: Vec::new(),
        filters: filters.to_vec(),
    })
}

/// What `machine` answers, as it is published now, of a chain of the
/// public web whose leaf [`ISSUER`] issued, logged in [`LOGGED`]: the
/// chain as a handshake's description makes it, judged by the one
/// function every path judges by, the list said as it says it.
fn crlite_verdict(machine: &Machine) -> Verdict {
    let leaf = Certificate {
        subject_key: [0x1e; 32],
        issuer_serial: [0x1f; 32],
        subject_and_key: [0x20; 32],
    };
    let timestamps = [(LOGGED, 5)];
    let chain = Chain {
        anchor: Anchor::Public,
        leaf: Leaf::new(ISSUER, [0x21; 32], &[1, 2, 3], &timestamps),
        certificates: std::slice::from_ref(&leaf),
    };
    machine
        .described(&machine.view(), &chain, SystemTime::now())
        .verdict
}

/// CRLite's revocation as of `moment`.
const fn by_crlite(moment: Moment) -> Verdict {
    Verdict::Revoked {
        source: Source::Crlite,
        as_of: moment,
    }
}

/// Verifies: REQ-REVOCATION-31. Technique: state-transition. Oracle:
/// specification.
///
/// Review R1 (2026-12-30): a list renamed over the one a program holds
/// unlinks the held file, which moves its inode's moment; the held list is
/// still the list that was read, and CRLite answers by it, unsaid, until
/// the renewal takes the new one -- never not known in between.
#[test]
fn a_list_renamed_over_the_one_held_answers_on_by_crlite_until_the_renewal() {
    let world = World::new();
    let place = world.place();
    let mut source = world.source(false);
    let machine = Arc::clone(source.renewed());
    let current = Moment::at(SystemTime::now());
    let filter = revoking(&[ISSUER], 0);
    write_filters(&place.list(), current, &[filter.as_slice()]);
    source.renewed();
    assert_eq!(crlite_verdict(&machine), by_crlite(current));
    source.said();
    let next = Moment(current.0 + 1);
    write_filters(&place.list(), next, &[filter.as_slice()]);
    for _ in 0..2 {
        assert_eq!(crlite_verdict(&machine), by_crlite(current));
    }
    assert_eq!(source.said(), Vec::<&str>::new());
    source.renewed();
    assert_eq!(crlite_verdict(&machine), by_crlite(next));
    assert_eq!(source.said(), Vec::<&str>::new());
}

/// Verifies: REQ-REVOCATION-31. Technique: state-transition. Oracle:
/// specification.
///
/// Review R1 (2026-12-30): a file renamed over the list held that does not
/// read leaves the list held answering for good -- the part said unread,
/// never the list said unreadable, and CRLite's revocation kept.
#[test]
fn a_list_renamed_over_by_one_that_does_not_read_leaves_crlite_answering() {
    let world = World::new();
    let place = world.place();
    let mut source = world.source(false);
    let machine = Arc::clone(source.renewed());
    let current = Moment::at(SystemTime::now());
    write_filters(&place.list(), current, &[revoking(&[ISSUER], 0).as_slice()]);
    source.renewed();
    assert_eq!(crlite_verdict(&machine), by_crlite(current));
    source.said();
    replaced(&place.list(), b"not a list");
    assert_eq!(crlite_verdict(&machine), by_crlite(current));
    assert_eq!(source.unread().len(), 1);
    for _ in 0..2 {
        assert_eq!(crlite_verdict(&machine), by_crlite(current));
    }
    assert_eq!(source.said(), [REVOCATION_PART_UNREAD.name]);
}

/// A list renamed over the one `source` holds at `list`, `filters` its
/// filters, refused at the renewal for `why`: said unread, and the list
/// held -- CRLite revoking [`ISSUER`]'s keys as of `held` -- answering on.
fn refused_and_the_last_answers(
    source: &mut Tested,
    list: &Path,
    held: Moment,
    filters: &[&[u8]],
    why: &str,
) {
    let machine = Arc::clone(&source.machine);
    write_filters(list, Moment(held.0 + 1), filters);
    let unread = source.unread();
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert_eq!(unread[0].path, list);
    assert!(unread[0].why.contains(why), "{unread:?}");
    assert_eq!(source.said(), [REVOCATION_PART_UNREAD.name]);
    for _ in 0..2 {
        assert_eq!(crlite_verdict(&machine), by_crlite(held));
    }
    assert_eq!(source.said(), Vec::<&str>::new());
}

/// Verifies: REQ-REVOCATION-12. Technique: boundary. Oracle:
/// specification.
///
/// Review R2 (2026-12-30), one bound over what a list has its reader hold:
/// each filter keeps a place for every issuer of all the list's filters,
/// and a block's exceptions are each read at a question. A list at the
/// bound -- by places alone, or by exceptions alone -- is read; one more
/// of either, and the list is refused as a whole, said unread, and the
/// list held answers on.
#[test]
fn a_list_holding_more_than_the_bound_is_refused_whole_and_the_last_answers() {
    let world = World::new();
    let mut source = world.source(false);
    let current = Moment::at(SystemTime::now());
    write_filters(
        &world.place().list(),
        current,
        &[revoking(&[ISSUER], 0).as_slice()],
    );
    source.renewed();
    source.said();
    let most = usize::try_from(list::MOST_HELD).expect("a count");
    let issuers: Vec<Digest> = (0..=most / list::MOST_FILTERS)
        .map(|index| {
            let mut issuer = [0; 32];
            issuer[..8].copy_from_slice(&u64::try_from(index).expect("an index").to_be_bytes());
            issuer
        })
        .collect();
    let empty = revoking(&[], 0);
    let by_places = |issuers: &[Digest]| {
        let many = revoking(issuers, 0);
        let mut filters = vec![empty.clone(); list::MOST_FILTERS - 1];
        filters.push(many);
        filters
    };
    let at_bound = by_places(&issuers[1..]);
    let over = by_places(&issuers);
    for (at_bound, over) in [
        (at_bound, over),
        (
            vec![revoking(&[ISSUER], most - 1)],
            vec![revoking(&[ISSUER], most)],
        ),
    ] {
        let read = |filters: &[Vec<u8>]| {
            let filters: Vec<&[u8]> = filters.iter().map(Vec::as_slice).collect();
            list::List::read(filtered(current, &filters))
        };
        assert!(read(&at_bound).is_ok());
        assert!(read(&over).is_err());
        let over: Vec<&[u8]> = over.iter().map(Vec::as_slice).collect();
        refused_and_the_last_answers(
            &mut source,
            &world.place().list(),
            current,
            &over,
            "places and exceptions, more than a list may hold",
        );
    }
}

/// How many of this process's open files lie beneath `directory`, a file
/// removed or renamed over since counted too: by the links of
/// `/proc/self/fd`, which name each file where it was opened.
fn open_beneath(directory: &Path) -> usize {
    let directory = directory.canonicalize().expect("the directory");
    std::fs::read_dir("/proc/self/fd")
        .expect("the process's files")
        .filter_map(|entry| std::fs::read_link(entry.ok()?.path()).ok())
        .filter(|target| target.starts_with(&directory))
        .count()
}

/// Verifies: REQ-REVOCATION-21. Technique: partition. Oracle: specification.
///
/// Its classes are the reasons the source knows of itself. By decision 0415
/// item 7: no list, a chain ending at an organisation's root, and a key
/// asked where no table is, each said with its reason.
#[test]
fn what_the_source_cannot_answer_is_said_with_its_reason() {
    let world = World::new();
    let machine = Arc::clone(world.source(false).renewed());
    let presented = machine
        .presented(&world.chain(&world.standing))
        .expect("judged");
    assert_eq!(
        presented.verdict,
        Verdict::Unknown {
            reason: Reason::NoList
        }
    );
    assert_eq!(
        machine.standing_of(&[1; 32], SystemTime::now()).verdict,
        Verdict::Unknown {
            reason: Reason::NoList
        }
    );
    let mut whole = world.chain(&world.standing);
    whole.extend(world.root.pem());
    let mut organisation = Tested::of(
        world.place(),
        Roots::read(&world.root.pem()).expect("the root"),
    );
    assert_eq!(
        organisation
            .renewed()
            .presented(&whole)
            .expect("judged")
            .verdict,
        Verdict::Unknown {
            reason: Reason::PrivateAnchor
        }
    );
}

/// Verifies: REQ-REVOCATION-27. Technique: state-transition. Oracle: specification.
///
/// By decision 0415 item 5 as the coordinator ruled on 2026-12-29: a
/// server's own chain is judged as its clients judge it, at its load and
/// again at each renewal of the parts, and said once at each change of how
/// it stands -- revoked, no longer revoked, not to be asked -- and nothing
/// where it stands at its load or has not changed. A chain the project's
/// root issued is completed by it.
#[test]
fn a_server_s_own_chain_is_judged_at_its_load_and_each_change_and_said_once() {
    let world = World::new();
    write_list(&world.place().list(), LISTED, &[&world.intermediate]);
    let mut source = world.source(false);
    let machine = Arc::clone(source.renewed());
    let mut revoked =
        OwnChain::of(Arc::clone(&machine), &world.chain(&world.standing)).expect("read");
    let (now, said) = revoked.judged().expect("said at its load");
    assert_eq!(now, Own::Revoked);
    assert_eq!(
        said,
        format!(
            "the server's own certificate of standing is revoked, as Mozilla's OneCRL said, as \
             of {} (milliseconds since 1970): it is still served, and its clients refuse it",
            LISTED.0
        )
    );
    assert_eq!(revoked.judged(), None);
    write_list(&world.place().list(), Moment(LISTED.0 + 1), &[]);
    source.renewal.renew();
    revoked.wait().expect("told");
    assert_eq!(
        revoked.judged(),
        Some((
            Own::Standing,
            "the server's own certificate of standing stands again: not revoked, or not known \
             to be"
                .to_owned()
        ))
    );
    // Standing at its load: nothing said.
    let mut standing =
        OwnChain::of(Arc::clone(&machine), &world.chain(&world.other)).expect("read");
    assert_eq!(standing.judged(), None);
    // A chain that cannot be asked of the list is said so, once.
    let mut broken = world.chain(&world.other);
    broken.extend(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n");
    let mut unjudged = OwnChain::of(Arc::clone(&machine), &broken).expect("read");
    let (now, said) = unjudged.judged().expect("said");
    assert_eq!(now, Own::Unjudged);
    assert!(
        said.starts_with(
            "the server's own certificate of other could not be asked of the revocation list: "
        ),
        "{said}"
    );
    assert_eq!(unjudged.judged(), None);
    assert!(OwnChain::of(Arc::clone(&machine), b"").is_err());
    // The reader ended: the wait says so.
    machine.end(Ended {
        why: "a test's".to_owned(),
    });
    assert_eq!(
        standing.wait().map_err(|ended| ended.to_string()),
        Err("the revocation list's reader ended: a test's".to_owned())
    );
    // The project's own chain, its root left out, completed by the root.
    let project = minted("a project server", Some(&world.root), false);
    world.table(LISTED, &[world.root.key(), project.key()]);
    let mut own = world.source(true);
    assert_eq!(
        own.renewed()
            .presented(&project.pem())
            .expect("judged")
            .verdict,
        Verdict::NotRevoked {
            source: Source::Register,
            as_of: LISTED
        }
    );
}

/// Verifies: REQ-REVOCATION-22. Technique: state-transition. Oracle: specification.
///
/// The image's floor cannot change while the machine runs: it is read at
/// the start alone. No list older than the one taken is taken -- the
/// floor's, or the machine's -- so that nothing rolls the check back: it is
/// said, and the list taken answers.
#[test]
fn the_floor_is_read_once_and_no_list_older_than_the_one_taken_is_taken() {
    let world = World::new();
    let place = world.place();
    let floor = Moment(LISTED.0 - 1);
    write_list(&place.floor, floor, &[]);
    let mut source = world.source(false);
    let now = listed_now();
    assert_eq!(source.list(now), Some((floor, false)));
    replaced(&place.floor, b"not a list");
    write_list(&place.list(), LISTED, &[]);
    assert_eq!(source.list(now), Some((LISTED, false)));
    assert_eq!(source.unread(), []);
    for older in [Moment(LISTED.0 - 1), Moment(LISTED.0 - 2)] {
        write_list(&place.list(), older, &[]);
        assert_eq!(source.list(now), Some((LISTED, false)));
        let unread = source.unread();
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert_eq!(unread[0].path, place.list());
        assert_eq!(
            unread[0].why,
            format!(
                "older than the list taken, of {} (milliseconds since 1970): not taken",
                LISTED.0
            )
        );
    }
    for newer in [LISTED, Moment(LISTED.0 + 1)] {
        write_list(&place.list(), newer, &[]);
        assert_eq!(source.list(now), Some((newer, false)));
        assert_eq!(source.unread(), []);
    }
}

/// An event of the watch `watch`, `mask`, of `name` where it has one.
fn event(watch: i32, mask: EventFlags, name: Option<&str>) -> inotify::Event {
    inotify::Event {
        watch,
        mask,
        cookie: 0,
        name: name.map(Into::into),
    }
}

/// Verifies: REQ-REVOCATION-22. Technique: boundary. Oracle: specification.
///
/// A renewal reads the directories' events into one buffer of a fixed
/// size, every read into the same, never one that grows with what waits;
/// each event is handed on in the kernel's order.
#[test]
fn a_renewal_reads_its_events_into_one_fixed_buffer() {
    let mut buffer = [0_u8; EVENTS_READ];
    let fixed = (buffer.as_ptr(), EVENTS_READ);
    let mut reads = Vec::new();
    let mut handed = Vec::new();
    let anew = drained(
        |read| {
            reads.push((read.as_ptr(), read.len()));
            match reads.len() {
                1 => Ok(vec![event(1, EventFlags::CLOSE_WRITE, Some("a"))]),
                2 => Ok(vec![event(1, EventFlags::MOVED_TO, Some("b"))]),
                _ => Err(Errno::AGAIN.into()),
            }
        },
        &mut buffer,
        |event| handed.push(event.name.clone()),
    );
    assert!(!anew);
    assert_eq!(
        handed,
        [Some(OsString::from("a")), Some(OsString::from("b"))]
    );
    assert_eq!(reads, [fixed; 3]);
}

/// Verifies: REQ-REVOCATION-22. Technique: boundary. Oracle: specification.
///
/// A renewal reads at most K events, `MOST_EVENTS`, by at most `READS`
/// reads, however many wait; where the last read still found events, every
/// part is read anew. A queue read empty within the bound is read whole,
/// and nothing more is due.
#[test]
fn a_renewal_reads_at_most_k_events_and_a_full_k_reads_every_part_anew() {
    assert_eq!(MOST_EVENTS, 1_024);
    let mut buffer = [0_u8; EVENTS_READ];
    for (full, anew) in [(READS, true), (READS - 1, false)] {
        let (mut reads, mut handed) = (0, 0);
        let read_anew = drained(
            |read| {
                reads += 1;
                assert!(reads <= READS, "a read past the bound");
                if reads > full {
                    return Err(Errno::AGAIN.into());
                }
                Ok(vec![
                    event(1, EventFlags::CLOSE_WRITE, None);
                    read.len() / 16
                ])
            },
            &mut buffer,
            |_| handed += 1,
        );
        assert_eq!(handed, full * EVENTS_READ / 16);
        assert_eq!(read_anew, anew, "{full} full reads");
    }
}

/// Verifies: REQ-REVOCATION-22. Technique: fault-injection. Oracle: specification.
///
/// By inotify(7): the kernel's word that events were lost
/// (`IN_Q_OVERFLOW`) reads every part anew, as a read the kernel refuses
/// for another reason than that nothing is there; a queue read empty with
/// no such word reads only what was named.
#[test]
fn a_lost_event_reads_every_part_anew_and_a_queue_read_empty_does_not() {
    let mut buffer = [0_u8; EVENTS_READ];
    for (first, anew) in [
        (event(1, EventFlags::CLOSE_WRITE, Some("other")), false),
        (event(-1, EventFlags::Q_OVERFLOW, None), true),
    ] {
        let mut waiting = Some(first);
        let read_anew = drained(
            |_| {
                waiting
                    .take()
                    .map(|event| vec![event])
                    .ok_or(Errno::AGAIN.into())
            },
            &mut buffer,
            |_| {},
        );
        assert_eq!(read_anew, anew);
    }
    assert!(drained(|_| Err(Errno::INVAL.into()), &mut buffer, |_| {}));
}

/// Verifies: REQ-REVOCATION-22. Technique: boundary. Oracle: specification.
///
/// More events wait in the list's directory than a renewal reads, the list
/// renamed into place after them: the renewal that finds its bound full
/// reads every part anew, and takes the list then, not at some later one.
#[test]
fn a_list_renamed_past_the_bound_of_a_renewal_is_taken_at_that_renewal() {
    let world = World::new();
    let place = world.place();
    let mut source = world.source(false);
    let now = listed_now();
    assert_eq!(source.list(now), None);
    for number in 0..=MOST_EVENTS {
        std::fs::write(place.lists.join(format!("other-{number}")), b"").expect("written");
    }
    write_list(&place.list(), LISTED, &[]);
    assert_eq!(source.list(now), Some((LISTED, false)));
}

/// Verifies: REQ-REVOCATION-22. Technique: fault-injection. Oracle: specification.
///
/// A part removed is said, the last that read answering; a part that is no
/// regular file -- a FIFO, which would hold the reader on its open -- is
/// refused at once and said.
#[test]
fn a_part_removed_or_no_file_is_said_and_the_last_that_read_answers() {
    let world = World::new();
    let place = world.place();
    let now = listed_now();
    write_list(&place.list(), LISTED, &[]);
    world.table(LISTED, &[[1; 32]]);
    let mut source = world.source(false);
    assert_eq!(source.unread(), []);
    let standing = Verdict::NotRevoked {
        source: Source::Register,
        as_of: LISTED,
    };
    for path in [place.list(), place.project()] {
        std::fs::remove_file(&path).expect("removed");
    }
    assert_eq!(source.list(now), Some((LISTED, false)));
    assert_eq!(source.standing_of(&[1; 32]), standing);
    let unread = source.unread();
    assert_eq!(
        unread
            .iter()
            .map(|unread| (unread.path.clone(), unread.why.as_str()))
            .collect::<Vec<_>>(),
        [
            (
                place.list(),
                "not there any more: the last that read answers"
            ),
            (
                place.project(),
                "not there any more: the last that read answers"
            ),
        ]
    );
    for path in [place.list(), place.project()] {
        let beside = path.with_extension("fifo");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            beside.as_path(),
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a FIFO");
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&beside),
            atomos_syscall_process::replacement::Name::path(&path),
            atomos_syscall_process::replacement::Existing::Replaced,
        )
        .expect("renamed into place");
    }
    assert_eq!(source.list(now), Some((LISTED, false)));
    assert_eq!(source.standing_of(&[1; 32]), standing);
    let unread = source.unread();
    assert_eq!(unread.len(), 2, "{unread:?}");
    assert!(
        unread
            .iter()
            .all(|unread| unread.why == "not a regular file"),
        "{unread:?}"
    );
}

/// Verifies: REQ-REVOCATION-22. Technique: state-transition. Oracle: specification.
///
/// The project's root is read again at each change of it: a process that
/// started before its machine was given one tells chains to it apart from
/// then on -- by the register's standing, not the list's --, without
/// starting again; a root removed is none again; one that does not read --
/// a certificate that does not decode, a directory -- is said, and no root
/// taken.
#[test]
fn a_project_root_given_after_the_start_is_taken_at_its_event() {
    let world = World::new();
    let roots = world.directory.path().join("roots");
    std::fs::create_dir(&roots).expect("the roots' directory");
    let root = roots.join("root.crt");
    let place = Place {
        root: Some(root.clone()),
        ..world.place()
    };
    world.table(LISTED, &[world.root.key(), world.intermediate.key()]);
    let mut source = Tested::at(place);
    let chain = world.chain(&world.standing);
    let unknown = Verdict::Unknown {
        reason: Reason::NoList,
    };
    let withdrawn = Verdict::Revoked {
        source: Source::Register,
        as_of: LISTED,
    };
    let verdict = |source: &mut Tested| source.renewed().presented(&chain).expect("judged").verdict;
    assert_eq!(verdict(&mut source), unknown);
    replaced(&root, &world.root.pem());
    assert_eq!(verdict(&mut source), withdrawn);
    assert_eq!(source.unread(), []);
    std::fs::remove_file(&root).expect("removed");
    assert_eq!(verdict(&mut source), unknown);
    replaced(
        &root,
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    );
    let unread = source.unread();
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert_eq!(unread[0].path, root);
    assert_eq!(verdict(&mut source), unknown);
    std::fs::remove_file(&root).expect("removed");
    std::fs::create_dir(&root).expect("a directory by the root's name");
    replaced(&roots.join("other"), b"");
    let unread = source.unread();
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert_eq!(unread[0].path, root);
}

/// Verifies: REQ-REVOCATION-22. Technique: state-transition. Oracle: specification.
///
/// By decision 0415 item 4: a list renamed into place is taken at the next
/// renewal, by the directory's event; one that does not read leaves the
/// last that did, and is said, as one that cannot be read at all -- a
/// directory by its name -- is, by the system's word.
#[test]
fn a_new_list_is_taken_at_the_next_renewal_and_one_that_does_not_read_is_said() {
    let world = World::new();
    let place = world.place();
    let mut source = world.source(false);
    let now = listed_now();
    write_list(&place.list(), LISTED, &[]);
    assert_eq!(source.list(now), Some((LISTED, false)));
    replaced(&place.list(), b"not a list");
    let late = now + Duration::from_millis(list::LATE + 1);
    assert_eq!(source.list(late), Some((LISTED, true)));
    let unread = source.unread();
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert_eq!(
        unread[0].to_string(),
        format!(
            "{}: at byte 0: not atomos-revocation-list, whose first line is its name",
            place.list().display()
        )
    );
    write_list(&place.list(), LISTED, &[]);
    assert_eq!(source.unread(), []);
    let odd = laid_in(&world.directory.path().join("odd"));
    std::fs::create_dir_all(odd.list()).expect("a directory by the list's name");
    let unread = Tested::at(odd.clone()).unread();
    assert_eq!(unread.len(), 1, "{unread:?}");
    assert_eq!(unread[0].path, odd.list());
    assert!(unread[0].why.contains("directory"), "{unread:?}");
}

/// Verifies: REQ-REVOCATION-22. Technique: partition. Oracle: specification.
///
/// By inotify(7): a directory that is not there is said, not watched, and
/// the part in it is none; once it is made, the next renewal watches it and
/// takes its part -- each directory on its own; moved away, the watch
/// ends, the last list that read stands, and the directory made again is
/// watched again.
#[test]
fn a_directory_that_is_not_there_is_said_and_holds_nothing() {
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    let world = World::new();
    let above = world.directory.path().join("absent");
    let place = place_in(&above);
    let mut source = Tested::at(place.clone());
    assert!(
        format!("{:?}", source.machine).starts_with("Machine { unread: ["),
        "{:?}",
        source.machine
    );
    let unwatched = |source: &mut Tested, waited: bool| -> Vec<PathBuf> {
        let unread = source.unread();
        assert!(
            unread
                .iter()
                .all(|unread| unread.why.starts_with("not watched: ")
                    && unread.why.ends_with("through the directory above it") == waited),
            "{unread:?}"
        );
        unread.into_iter().map(|unread| unread.path).collect()
    };
    assert_eq!(
        unwatched(&mut source, false),
        [place.lists.clone(), place.standing.clone()]
    );
    assert_eq!(source.list(SystemTime::now()), None);
    std::fs::create_dir(&above).expect("the directory above");
    assert_eq!(
        unwatched(&mut source, true),
        [place.lists.clone(), place.standing.clone()]
    );
    let now = listed_now();
    let made = |moment: Moment| {
        std::fs::create_dir(&place.lists).expect("the directory");
        write_list(&place.list(), moment, &[]);
    };
    made(LISTED);
    assert_eq!(source.list(now), Some((LISTED, false)));
    assert_eq!(
        unwatched(&mut source, true),
        std::slice::from_ref(&place.standing)
    );
    std::fs::create_dir(&place.standing).expect("the directory");
    replaced(
        &place.project(),
        &Table::new(LISTED, &[[1; 32]]).expect("a table").write(),
    );
    assert_eq!(
        source.standing_of(&[1; 32]),
        Verdict::NotRevoked {
            source: Source::Register,
            as_of: LISTED
        }
    );
    assert_eq!(source.unread(), []);
    let away = world.directory.path().join("away");
    moved(
        Name::path(&place.lists),
        Name::path(&away),
        Existing::Refused,
    )
    .expect("moved away");
    assert_eq!(source.list(now), Some((LISTED, false)));
    let newer = Moment(LISTED.0 + 1);
    made(newer);
    assert_eq!(source.list(now), Some((newer, false)));
    let newest = Moment(LISTED.0 + 2);
    write_list(&place.list(), newest, &[]);
    assert_eq!(source.list(now), Some((newest, false)));
    assert_eq!(source.unread(), []);
}

/// Verifies: REQ-REVOCATION-22. Technique: partition. Oracle: specification.
///
/// By the coordinator's ruling of 2026-12-29 23:52: each part is read in its
/// own directory alone, which its own writer alone writes -- a table put in
/// the list's directory, by its name, is never read, nor a list in the
/// table's, whatever their events say.
#[test]
fn a_part_in_the_other_part_s_directory_is_not_read() {
    let world = World::new();
    let place = world.place();
    let now = listed_now();
    let planted = Table::new(LISTED, &[[1; 32]]).expect("a table").write();
    replaced(&place.lists.join("project"), &planted);
    write_list(&place.standing.join("list"), LISTED, &[]);
    let mut source = world.source(false);
    let no_table = Verdict::Unknown {
        reason: Reason::NoList,
    };
    assert_eq!(source.standing_of(&[1; 32]), no_table);
    assert_eq!(source.list(now), None);
    replaced(&place.lists.join("project"), &planted);
    write_list(&place.standing.join("list"), LISTED, &[]);
    assert_eq!(source.standing_of(&[1; 32]), no_table);
    assert_eq!(source.list(now), None);
    assert_eq!(source.unread(), []);
    world.table(LISTED, &[[1; 32]]);
    write_list(&place.list(), LISTED, &[]);
    assert_eq!(
        source.standing_of(&[1; 32]),
        Verdict::NotRevoked {
            source: Source::Register,
            as_of: LISTED
        }
    );
    assert_eq!(source.list(now), Some((LISTED, false)));
}

/// Verifies: REQ-REVOCATION-27. Technique: fault-injection. Oracle: specification.
///
/// The process's one source, by decision 0415 item 6: a program makes it
/// once, so that one standing is followed from table to table; a second
/// is refused, said as such.
#[test]
fn a_program_makes_its_source_once() {
    let first = Machine::open().map(|_| ());
    let second = Machine::open_in_loop().map(|_| ());
    assert!(first.is_ok(), "{first:?}");
    match second {
        Err(Unopened::Twice) => {}
        other => panic!("refused as made before, not {other:?}"),
    }
    assert_eq!(
        Unopened::Twice.to_string(),
        "the machine's revocation source is made once a program, and was made before"
    );
    assert_eq!(
        Unread {
            path: "/a".into(),
            why: "why".to_owned()
        }
        .to_string(),
        "/a: why"
    );
}

proptest! {
    // Each case makes a handshake for each table, up to four: 32 cases
    // draw every pattern of three keys held many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(32))]

    /// Verifies: REQ-REVOCATION-23. Technique: property. Oracle: invariant.
    ///
    /// Its inputs are drawn sequences of tables, each connected or carried,
    /// each holding a drawn part of the chain's keys. By decision 0415 item
    /// 6 as the coordinator ruled on 2026-12-28 (D3, D4): the form outside a
    /// handshake answers each key as the verification callback answers the
    /// chain -- a chain stands exactly where each of its keys does, as of
    /// the same moment -- whatever the tables before.
    #[test]
    fn the_form_outside_a_handshake_answers_as_the_callback(
        tables in prop::collection::vec((any::<bool>(), prop::collection::vec(any::<bool>(), 3)), 1..5)
    ) {
        agrees_with_the_callback(&tables, |_, machine, key| {
            machine.standing_of(key, SystemTime::now()).verdict
        })?;
    }
}

/// Whether, the tables `tables` written one after another, each key of the
/// world's chain to the project's root asked by `outside` answers as the
/// verification callback answers the chain after each: the property above,
/// and what its breaker breaks.
fn agrees_with_the_callback(
    tables: &[(bool, Vec<bool>)],
    outside: impl Fn(&World, &Machine, &Digest) -> Verdict,
) -> Result<(), TestCaseError> {
    let world = World::new();
    let keys = [
        world.root.key(),
        world.intermediate.key(),
        world.standing.key(),
    ];
    let mut moment = LISTED.0;
    let mut source = world.source(true);
    for (connected, held) in tables {
        if *connected {
            moment += 1;
        }
        let mut subjects: Vec<Digest> = keys
            .iter()
            .zip(held)
            .filter(|(_, held)| **held)
            .map(|(key, _)| *key)
            .collect();
        subjects.push([0xee; 32]);
        world.table(Moment(moment), &subjects);
        let machine = Arc::clone(source.renewed());
        let outside: Vec<Verdict> = keys
            .iter()
            .map(|key| outside(&world, &machine, key))
            .collect();
        let inside = world.verdict(&world.standing, &machine);
        let as_of = match outside[0] {
            Verdict::Revoked { as_of, .. } | Verdict::NotRevoked { as_of, .. } => as_of,
            Verdict::Unknown { .. } => panic!("a table is held"),
        };
        let standing = outside
            .iter()
            .all(|verdict| matches!(verdict, Verdict::NotRevoked { .. }));
        let expected = if standing {
            Verdict::NotRevoked {
                source: Source::Register,
                as_of,
            }
        } else {
            Verdict::Revoked {
                source: Source::Register,
                as_of,
            }
        };
        prop_assert_eq!(inside, Some(expected));
    }
    Ok(())
}

/// Verifies: REQ-REVOCATION-23. Technique: fault-injection. Oracle: invariant.
///
/// The breaker of the property above, by decision 0415 item 6: the form
/// outside a handshake given a table read of its own -- a second reader
/// beside the source the callback asks, which reads the table file as it
/// lies -- answers otherwise than the callback once a table carried in by
/// hand grants what the connected one before it did not: the second reader
/// grants it, the one standing withholds it. So the property tells one
/// reader from two.
#[test]
fn a_second_reader_of_the_table_would_grant_what_a_carried_table_adds() {
    let tables = [(true, vec![false; 3]), (false, vec![true; 3])];
    let second = |world: &World, _: &Machine, key: &Digest| {
        let bytes = std::fs::read(world.place().project()).expect("the table");
        Standing::new(Table::read(&bytes).expect("a table")).judge([key])
    };
    assert!(agrees_with_the_callback(&tables, second).is_err());
    agrees_with_the_callback(&tables, |_, machine, key| {
        machine.standing_of(key, SystemTime::now()).verdict
    })
    .expect("the one source agrees");
}

/// The judgement a test's source of no parts gives: what a source with
/// nothing read answers, the same through either form.
#[test]
fn a_source_of_no_parts_answers_not_known_through_either_form() {
    let directory = tempfile::tempdir().expect("a directory");
    let machine = Arc::clone(Tested::at(laid_in(directory.path())).renewed());
    let chain = Description::presented(&minted("alone", None, false).pem(), &Roots::default())
        .expect("described");
    let unknown = Judgement {
        verdict: Verdict::Unknown {
            reason: Reason::NoList,
        },
        late: None,
    };
    assert_eq!(machine.judge(&chain, SystemTime::now()), unknown);
    assert_eq!(machine.standing_of(&[1; 32], SystemTime::now()), unknown);
    assert_eq!(machine.list(SystemTime::now()), None);
}

/// Verifies: REQ-REVOCATION-22. Technique: fault-injection. Oracle: specification.
///
/// The source's own thread renews the parts at each event until its wait
/// fails or it has nothing to wait on -- the kernel gave no inotify
/// instance --; then it ends, and every waiter is told why. A wait a signal
/// interrupted, or one told of events, goes on renewing.
#[test]
fn the_renewing_thread_ends_where_it_has_nothing_to_wait_on_and_says_why() {
    let directory = tempfile::tempdir().expect("a directory");
    let mut source = Tested::at(laid_in(directory.path()));
    source.renewal.reader.without_events();
    assert!(source.renewal.events().is_none());
    let machine = Arc::clone(&source.machine);
    let seen = machine.renewals();
    source.renewal.renewing();
    assert_eq!(
        machine.changed_since(seen),
        Err(Ended {
            why: "the kernel gave no inotify instance to wait on".to_owned()
        })
    );
    assert_eq!(super::ended_by(Ok(1)), None);
    assert_eq!(super::ended_by(Err(Errno::INTR)), None);
    assert_eq!(
        super::ended_by(Err(Errno::BADF)),
        Some(format!(
            "its wait failed: {}",
            atomos_error::said(&Errno::BADF)
        ))
    );
}
