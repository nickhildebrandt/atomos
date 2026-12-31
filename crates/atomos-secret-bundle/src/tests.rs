// SPDX-License-Identifier: Apache-2.0

//! The secret bundle: written to its administrators' keys, opened by each
//! of them as it was written, and by nobody else; read strictly, so that a
//! bundle of another project or machine, one cut short and one changed
//! anywhere never opens; and its register's state judged as Setup judges
//! it -- its age, and the key that may sign an admission.

use std::collections::BTreeSet;

use atomos_cryptography::hpke;
use atomos_ledger::key::Composite;
use atomos_register::act::{Act, ActId, Body, Kind, Person, Signed};
use atomos_register::checkpoint::origin;
use atomos_register::identity::{Id, Subject};
use atomos_register::kept::Kept;
use atomos_register::standing::{Register, Standing};
use atomos_secret::Key;
use atomos_vault::administrator::rights::{Grant, Grants, Place, Right, Scope};
use atomos_vault::administrator::{PrivateKey, PublicKey};
use proptest::prelude::*;

use super::{
    Age, Contents, Enrolling, LARGEST, Malformed, RECIPIENTS, STALE, Sealed, State, Unopened,
    Unread, Unwritten, enrolling, read, sealed,
};

/// The tests' project.
const PROJECT: &str = "office";

/// The machine its bundle installs.
const MACHINE: &str = "laptop-7";

/// When the tests' bundles are written: 2026-12-29 12:00 UTC.
const WRITTEN: u64 = 1_798_545_600;

/// The HPKE key pair of the administrator `number`, derived from key
/// material of their own.
fn holder(number: u8) -> hpke::PrivateKey {
    hpke::PrivateKey::derive(&atomos_secret::bytes(&[number; 32])).expect("a key pair")
}

/// An administrator's signing key.
fn key() -> PrivateKey {
    PrivateKey::generate().expect("a key")
}

/// Its public half.
fn public(key: &PrivateKey) -> PublicKey {
    key.public().expect("a public key")
}

/// `right` held where `scope` says.
fn grants(rights: &[(Right, Scope)]) -> Grants {
    Grants::new(
        rights
            .iter()
            .map(|(right, scope)| Grant {
                right: *right,
                scope: scope.clone(),
            })
            .collect(),
    )
    .expect("grants")
}

/// An act of the project, with a new id.
fn act(kind: Kind, subject: Subject, about: Id, body: Body) -> Act {
    Act {
        project: PROJECT.to_owned(),
        kind,
        id: ActId::new().expect("an id"),
        subject,
        about,
        body,
    }
}

/// `act` signed by each of `keys`, in order.
fn signed(act: Act, keys: &[&PrivateKey]) -> Signed {
    let (first, rest) = keys.split_first().expect("a signer");
    let mut signed = act.signed(first).expect("signed");
    for key in rest {
        signed.cosign(key).expect("cosigned");
    }
    signed
}

/// The grant of `key` to `person` with `rights`.
fn granted(register: &Register, key: &PrivateKey, person: Person, rights: Grants) -> Act {
    let key = public(key);
    act(
        Kind::Grant,
        Subject::Administrator,
        register.key_id(&key),
        Body::Grant {
            person,
            key,
            seeded: atomos_vault::administrator::seed::Seed::generate()
                .expect("a seed")
                .identity()
                .and_then(|identity| identity.public())
                .expect("its keys"),
            expires: "2027-12-25".parse().expect("a day"),
            rights: rights.into(),
        },
    )
}

/// The office's administrators and the register's state their acts make.
struct Office {
    /// Anna's key: `full`, the project's founder.
    anna: PrivateKey,
    /// Anna's enrolment key: `enrol` alone, on the whole project.
    enrolment: PrivateKey,
    /// Ben's key: `enrol` alone, at the site berlin.
    ben: PrivateKey,
    /// Carla's key: `enrol` and `lock`.
    carla: PrivateKey,
    /// Dora's key: `enrol` alone, removed.
    dora: PrivateKey,
    /// The administrator list's acts, in their order.
    listing: Vec<Signed>,
    /// The acts of the restrictions in force: a laptop locked, as its log
    /// holds them.
    restrictions: Vec<Signed>,
    /// The register's checkpoint, as its writer signed it.
    checkpoint: String,
    /// The register's state, as read from its log.
    state: State,
    /// The directory its log is kept in.
    _directory: tempfile::TempDir,
}

impl Office {
    /// The office as its register stands.
    fn new() -> Self {
        let (anna, recovery) = (key(), key());
        let (enrolment, ben, carla, dora) = (key(), key(), key(), key());
        let mut register = Register::new(PROJECT);
        let mut listing = Vec::new();
        let mut apply = |register: &mut Register, act: Act, keys: &[&PrivateKey]| {
            let signed = signed(act, keys);
            register.apply(&signed).expect("an act the rule takes");
            listing.push(signed);
        };
        let anna_ = Person([1; 16]);
        let founding = granted(&register, &anna, anna_, Grants::full());
        apply(&mut register, founding, &[&anna]);
        let recovered = act(
            Kind::Recovery,
            Subject::Administrator,
            register.key_id(&public(&recovery)),
            Body::Recovery(public(&recovery)),
        );
        apply(&mut register, recovered, &[&anna]);
        let project = Scope::Project;
        let berlin = Scope::Sites(BTreeSet::from(["berlin".to_owned()]));
        for (key, person, rights) in [
            (&ben, Person([2; 16]), grants(&[(Right::Enrol, berlin)])),
            (
                &enrolment,
                anna_,
                grants(&[(Right::Enrol, project.clone())]),
            ),
            (
                &carla,
                Person([3; 16]),
                grants(&[
                    (Right::Enrol, project.clone()),
                    (Right::Lock, project.clone()),
                ]),
            ),
            (&dora, Person([4; 16]), grants(&[(Right::Enrol, project)])),
        ] {
            let grant = granted(&register, key, person, rights);
            apply(&mut register, grant, &[&recovery]);
        }
        let removal = act(
            Kind::Removal,
            Subject::Administrator,
            register.key_id(&public(&dora)),
            Body::Bare,
        );
        apply(&mut register, removal, &[&dora]);
        // Every act logged by a register's own writer, and the state read
        // from its log: a laptop admitted and locked beside the list.
        let directory = tempfile::tempdir().expect("a directory");
        let signer = Composite::new(&origin(PROJECT), &Key::new(Box::new([1; 32])))
            .expect("a composite key");
        let mut kept = Kept::open(directory.path(), signer, PROJECT).expect("a register");
        let limits = atomos_brake::limits::Limits::default();
        let identity = vec![9; 32];
        let laptop = Id::of(PROJECT, Subject::Device, &identity);
        let admitted = act(
            Kind::Admit,
            Subject::Device,
            laptop,
            Body::Admission(atomos_register::act::Admission {
                identity,
                name: Some("laptop-9".to_owned()),
                site: None,
                class: None,
                owner: None,
                role: atomos_register::act::Role::Endpoint,
                checkpoint: None,
                device: None,
                keys: Vec::new(),
            }),
        );
        let lock = act(Kind::Lock, Subject::Device, laptop, Body::Bare);
        for each in listing
            .iter()
            .cloned()
            .chain([signed(admitted, &[&anna]), signed(lock, &[&anna])])
        {
            kept.offer(each, 1_798_545_600_000, &limits)
                .expect("an act the register logs");
        }
        let state = State::of(kept.read()).expect("its state");
        assert_eq!(state.restrictions().len(), 1, "the laptop locked");
        Self {
            anna,
            enrolment,
            ben,
            carla,
            dora,
            listing,
            restrictions: state.restrictions().to_vec(),
            checkpoint: state.checkpoint().to_owned(),
            state,
            _directory: directory,
        }
    }

    /// The register's state it carries.
    fn state(&self) -> State {
        self.state.clone()
    }

    /// The keys Setup trusts a bundle's writer by: the image's list --
    /// Anna's alone, who writes the office's bundles.
    fn trusted(&self) -> Vec<PublicKey> {
        vec![public(&self.anna)]
    }

    /// The contents of a bundle of it, written at [`WRITTEN`].
    fn contents(&self) -> Contents {
        Contents {
            written: WRITTEN,
            contact: Key::new(Box::new([7; 32])),
            state: self.state(),
            erasable: vec!["S3R14L-1".to_owned()],
        }
    }
}

/// The bundle of the office's laptop, encrypted to the administrators
/// `numbers`.
fn bundle(office: &Office, numbers: &[u8]) -> Vec<u8> {
    let holders: Vec<hpke::PrivateKey> = numbers.iter().map(|number| holder(*number)).collect();
    let recipients: Vec<&hpke::PublicKey> =
        holders.iter().map(hpke::PrivateKey::public_key).collect();
    sealed(
        (PROJECT, MACHINE),
        &office.contents(),
        &recipients,
        &office.anna,
    )
    .expect("a bundle")
}

/// A forger's signature, made of the header of the bundle it is put in.
type Signing<'a> = &'a dyn Fn(&[u8]) -> String;

/// What `contents` carry, comparable: every part as written.
type Carried = (u64, [u8; 32], String, Vec<String>, Vec<String>, Vec<String>);

/// What `contents` carry, comparable: every part as written.
fn carried(contents: &Contents) -> Carried {
    let texts = |acts: &[Signed]| acts.iter().map(Signed::text).collect::<Vec<_>>();
    (
        contents.written,
        *contents.contact.expose_secret(),
        contents.state.checkpoint().to_owned(),
        texts(contents.state.administrators()),
        texts(contents.state.restrictions()),
        contents.erasable.clone(),
    )
}

#[test]
fn a_bundle_opens_for_each_administrator_it_is_encrypted_to_as_it_was_written() {
    // Requirement: the bundle is encrypted to the administrators' keys and
    // opened by one of them (REQ-INSTALL-132, Q-484). Technique: every
    // recipient of a bundle of three. Oracle: the contents as written.
    let office = Office::new();
    let bytes = bundle(&office, &[1, 2, 3]);
    let read = read(&bytes).expect("a bundle");
    assert_eq!((read.project(), read.machine()), (PROJECT, MACHINE));
    assert_eq!(read.recipients(), 3);
    let written = carried(&office.contents());
    for number in [1, 2, 3] {
        let opened = read
            .open((PROJECT, MACHINE), &holder(number), &office.trusted())
            .expect("its administrator's");
        assert_eq!(carried(&opened), written, "administrator {number}");
        assert_eq!(opened.state.head(), office.state().head());
    }
    // Its first lines say whose it is, and nothing of whom it is for.
    let names =
        format!("atomos-secret-bundle\nproject {PROJECT}\nmachine {MACHINE}\nrecipients 3\n");
    assert!(bytes.starts_with(names.as_bytes()));
    let opened = read
        .open((PROJECT, MACHINE), &holder(1), &office.trusted())
        .expect("opened");
    assert!(
        !bytes
            .windows(32)
            .any(|window| window == opened.contact.expose_secret()),
        "the contact key in clear"
    );
    // Two bundles of the same contents are two encryptions.
    assert_ne!(bytes, bundle(&office, &[1, 2, 3]));
}

#[test]
fn a_key_it_is_not_encrypted_to_opens_nothing() {
    // Requirement: a key the bundle was not encrypted to opens nothing.
    // Technique: keys that were never among its recipients. (A removed
    // administrator's own key waits for the administrators' key pairs of
    // roadmap M4.19; the roadmap row's Waits name it.) Oracle: the
    // refusal.
    let office = Office::new();
    let read = read(&bundle(&office, &[1, 2])).expect("a bundle");
    for stranger in [3, 4] {
        assert_eq!(
            read.open((PROJECT, MACHINE), &holder(stranger), &office.trusted())
                .expect_err("not its recipient"),
            Unopened::Recipient { recipients: 2 }
        );
    }
    let said = read
        .open((PROJECT, MACHINE), &holder(9), &office.trusted())
        .expect_err("not its recipient")
        .to_string();
    assert!(
        said.contains("none of its 2 administrators' wraps opens with it")
            && said.contains("one removed from the list before the bundle was written"),
        "{said}"
    );
}

#[test]
fn a_bundle_of_another_project_or_machine_never_opens_as_this_one_s() {
    // Requirement: a bundle of another project or another machine is
    // refused. Technique: the names compared first; and a bundle whose
    // names were rewritten to this one's, which its wraps and its seal
    // refuse. Oracle: the refusal.
    let office = Office::new();
    let bytes = bundle(&office, &[1]);
    let read_ = read(&bytes).expect("a bundle");
    assert_eq!(
        read_
            .open(("shop", MACHINE), &holder(1), &office.trusted())
            .expect_err("another project's"),
        Unopened::Project {
            found: PROJECT.to_owned(),
            expected: "shop".to_owned()
        }
    );
    let said = read_
        .open((PROJECT, "desk"), &holder(1), &office.trusted())
        .expect_err("another machine's")
        .to_string();
    assert_eq!(said, "the bundle is laptop-7's, and this machine is desk");
    // The desk's name written over the laptop's, of the same length: the
    // wraps were made for the laptop and open for nobody else.
    let renamed: Vec<u8> = String::from_utf8_lossy(&bytes[..60])
        .replacen("machine laptop-7", "machine laptop-8", 1)
        .into_bytes()
        .into_iter()
        .chain(bytes[60..].iter().copied())
        .collect();
    assert_eq!(renamed.len(), bytes.len());
    let renamed = read(&renamed).expect("it reads");
    assert_eq!(renamed.machine(), "laptop-8");
    assert_eq!(
        renamed
            .open((PROJECT, "laptop-8"), &holder(1), &office.trusted())
            .expect_err("made for another"),
        Unopened::Recipient { recipients: 1 }
    );
}

#[test]
fn a_bundle_opens_only_where_its_writer_is_one_setup_trusts() {
    // Requirement: a bundle is written by one of the project's
    // administrators, and Setup takes no other's -- encryption to the
    // administrators' public keys says nothing of who encrypted. Technique:
    // a bundle written by a key off the image's list, and by one on it.
    // Oracle: the refusal, before the contents are read.
    let office = Office::new();
    let one = holder(1);
    let recipients = [one.public_key()];
    let by_ben = sealed(
        (PROJECT, MACHINE),
        &office.contents(),
        &recipients,
        &office.ben,
    )
    .expect("a bundle");
    let refused = read(&by_ben)
        .expect("it reads")
        .open((PROJECT, MACHINE), &holder(1), &office.trusted())
        .expect_err("Ben is not trusted");
    let ben = public(&office.ben).fingerprint();
    assert_eq!(
        refused,
        Unopened::Untrusted {
            fingerprint: ben.clone()
        }
    );
    assert_eq!(
        refused.to_string(),
        format!(
            "the bundle was written by {ben}, a key not on the image's administrator list: Setup \
             opens a bundle written by one of the project's administrators alone"
        )
    );
    // Trusted, Ben's bundle opens.
    read(&by_ben)
        .expect("it reads")
        .open((PROJECT, MACHINE), &holder(1), &[public(&office.ben)])
        .expect("Ben trusted");
}

#[test]
fn a_bundle_whose_writer_s_signature_does_not_hold_never_opens() {
    // Requirement: as above. Technique: bundles written as anyone who
    // knows the recipients' public keys can write them -- no signature,
    // one that is no signature, one made for another use, one over other
    // contents, another machine's names or another bundle's wraps -- a key
    // wrapped anew by a recipient -- spliced in, one longer than a bundle
    // carries. Oracle: the refusal, before the contents are read.
    let office = Office::new();
    let one = holder(1);
    let recipients = [one.public_key()];
    let names = super::named(PROJECT, MACHINE);
    let body = office.contents().plain();
    let body = body.expose_secret();
    // The bundle whose signature `signature` makes of its header.
    let forged = |signature: &dyn Fn(&[u8]) -> String| {
        let bytes = super::wrapped(names.clone(), &recipients, |header| {
            let mut plain = atomos_secret::Buffer::new();
            super::put(&mut plain, &signature(header));
            plain.extend_from_slice(body);
            Ok(plain)
        })
        .expect("a bundle");
        read(&bytes)
            .expect("it reads")
            .open((PROJECT, MACHINE), &holder(1), &office.trusted())
    };
    let anna = |namespace: &str, message: &[u8]| {
        atomos_vault::administrator::Signature::made(&office.anna, namespace, message)
            .expect("signed")
            .to_string()
    };
    // The forger's bundle, made as the writer makes it, opens where its
    // signature is Anna's over it: what each case below changes is the
    // signature alone.
    forged(&|header: &[u8]| anna(super::FIRST_LINE, &super::written_by(header, body)))
        .expect("Anna's own");
    let other = Contents {
        erasable: vec!["S3R14L-2".to_owned()],
        ..office.contents()
    };
    let other = other.plain();
    let spliced = |header: &[u8]| {
        anna(
            super::FIRST_LINE,
            &super::written_by(header, other.expose_secret()),
        )
    };
    // The header of a bundle of the same names whose key was wrapped to
    // another holder.
    let rewrapped = |_: &[u8]| {
        let header = [names.as_bytes(), b"recipients 1\n", &[0; super::STANZA]].concat();
        anna(super::FIRST_LINE, &super::written_by(&header, body))
    };
    let laptop_8 = |header: &[u8]| {
        let header = String::from_utf8_lossy(header).replacen("laptop-7", "laptop-8", 1);
        anna(
            super::FIRST_LINE,
            &super::written_by(header.as_bytes(), body),
        )
    };
    let git = |header: &[u8]| anna("git", &super::written_by(header, body));
    let empty =
        |_: &[u8]| "-----BEGIN SSH SIGNATURE-----\n-----END SSH SIGNATURE-----\n".to_owned();
    let none = |_: &[u8]| String::new();
    let cases: [(Signing<'_>, &str); 6] = [
        (&spliced, "it is not"),
        (&rewrapped, "it is not"),
        (&laptop_8, "it is not"),
        (&git, "it was made for \"git\""),
        (&empty, "it does not start with `SSHSIG`"),
        (&none, "it does not begin with"),
    ];
    for (signature, why) in cases {
        let refused = forged(signature).expect_err("refused");
        assert!(
            matches!(&refused, Unopened::Unsigned { why: said } if said.contains(why)),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            refused
                .to_string()
                .starts_with("the bundle carries no signature of its writer over it that holds"),
            "{}",
            atomos_error::said(&refused)
        );
    }
    assert_eq!(
        forged(&|_: &[u8]| "x".repeat(super::SIGNATURE + 1)).expect_err("too long"),
        Unopened::Contents(Unread::Long {
            what: "the writer's signature",
            largest: super::SIGNATURE
        })
    );
    // Contents that end before the signature's length.
    let bytes = super::wrapped(names.clone(), &recipients, |_| {
        Ok(atomos_secret::Buffer::from(&[0_u8, 0][..]))
    })
    .expect("a bundle");
    let refused = read(&bytes)
        .expect("it reads")
        .open((PROJECT, MACHINE), &holder(1), &office.trusted())
        .expect_err("no signature");
    assert_eq!(
        refused,
        Unopened::Contents(Unread::Ends("the writer's signature"))
    );
    assert_eq!(
        atomos_error::said(&refused),
        "the bundle's contents are not what a bundle carries: they end before the writer's \
         signature"
    );
}

#[test]
fn a_bundle_opens_only_where_the_list_it_carries_holds_its_writer_admitted() {
    // Requirement: the image's list may be older than the bundle's; a
    // writer the bundle's own list removed, or never names, writes no
    // bundle, and a list the register never logged opens nothing.
    // Technique: Dora's key, removed on the office's list, trusted by an
    // older image; a key the list never named; a list without its
    // founding grant. Oracle: the list as the register's rule replays it.
    let office = Office::new();
    let one = holder(1);
    let recipients = [one.public_key()];
    let opened = |contents: &Contents, writer: &PrivateKey| {
        let bytes = sealed((PROJECT, MACHINE), contents, &recipients, writer).expect("a bundle");
        read(&bytes)
            .expect("it reads")
            .open((PROJECT, MACHINE), &holder(1), &[public(writer)])
    };
    let refused = opened(&office.contents(), &office.dora).expect_err("removed");
    assert_eq!(
        refused.to_string(),
        format!(
            "the bundle was written by {}, and the administrator list it carries holds that \
             key removed: only an administrator admitted on it writes a bundle",
            public(&office.dora).fingerprint()
        )
    );
    let stranger = key();
    assert_eq!(
        opened(&office.contents(), &stranger).expect_err("never listed"),
        Unopened::Writer {
            fingerprint: public(&stranger).fingerprint(),
            holds: "does not name that key".to_owned()
        }
    );
    let unfounded = Contents {
        state: State::new(
            PROJECT,
            office.checkpoint.clone(),
            office.listing[2..].to_vec(),
            Vec::new(),
        )
        .expect("a state"),
        ..office.contents()
    };
    let refused = opened(&unfounded, &office.anna).expect_err("no list");
    assert!(
        matches!(&refused, Unopened::Listed { .. })
            && refused
                .to_string()
                .starts_with("the bundle's administrator list is none the register logged: "),
        "{}",
        atomos_error::said(&refused)
    );
    opened(&office.contents(), &office.carla).expect("Carla, admitted");
}

#[test]
fn a_wrap_opens_for_its_holder_under_its_info_and_for_nothing_else() {
    // The bundle's one wrap and one unwrap, each a function of its own.
    // Technique: a wrap opened by its holder, by another, under another
    // `info`, and with its encapsulated key and its sealed key changed.
    // Oracle: the key wrapped.
    let key = Key::new(Box::new([0x42; 32]));
    let one = holder(1);
    let info = super::info(b"atomos-secret-bundle\nproject office\nmachine laptop-7\n");
    let stanza = super::wrap(&key, one.public_key(), &info).expect("wrapped");
    let stanza: [u8; super::STANZA] = stanza.try_into().expect("one stanza long");
    let opened = super::unwrap(&stanza, &one, &info).expect("its holder's");
    assert_eq!(opened.expose_secret(), key.expose_secret());
    assert!(
        super::unwrap(&stanza, &holder(2), &info).is_none(),
        "another's"
    );
    let other = super::info(b"atomos-secret-bundle\nproject office\nmachine laptop-8\n");
    assert!(
        super::unwrap(&stanza, &one, &other).is_none(),
        "another info"
    );
    for at in [0, super::STANZA - 1] {
        let mut changed = stanza;
        changed[at] ^= 1;
        assert!(super::unwrap(&changed, &one, &info).is_none(), "byte {at}");
    }
}

#[test]
fn a_bundle_cut_short_anywhere_is_refused_and_never_opened() {
    // Requirement: a stick taken out while the bundle is read leaves it cut
    // short, which is refused. Technique: every length short of the whole
    // (boundaries: within the lines, within the wraps, within the sealed
    // contents). Oracle: never opened; within the wraps and before the
    // seal's least, refused as cut short.
    let office = Office::new();
    let bytes = bundle(&office, &[1]);
    let lines = "atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients 1\n".len();
    let least =
        lines + super::STANZA + atomos_cryptography::seal::NONCE + atomos_cryptography::seal::TAG;
    for length in 0..bytes.len() {
        let cut = &bytes[..length];
        match read(cut) {
            Ok(read) => {
                assert!(length >= least, "{length}: read");
                assert_eq!(
                    read.open((PROJECT, MACHINE), &holder(1), &office.trusted())
                        .expect_err("cut short"),
                    Unopened::Changed,
                    "{length}"
                );
            }
            Err(Malformed::Short { size, recipients }) => {
                assert!((lines..least).contains(&length), "{length}");
                assert_eq!((size, recipients), (length, 1));
            }
            Err(Malformed::Line { line, .. }) => {
                assert!(length < lines, "{length}: line {line}");
            }
            Err(other) => panic!("{length}: {}", atomos_error::said(&other)),
        }
    }
    let said = read(&bytes[..lines + 10])
        .expect_err("cut short")
        .to_string();
    assert!(
        said.contains("before its 1 recipients' keys and its sealed contents: it was cut short"),
        "{said}"
    );
}

#[test]
fn a_bundle_changed_in_any_byte_never_opens_to_other_contents() {
    // Requirement: a tampered bundle is refused. Technique: every byte of a
    // bundle flipped, one at a time. Oracle: refused at reading or at
    // opening -- never opened to contents other than those written.
    let office = Office::new();
    let bytes = bundle(&office, &[1]);
    let written = carried(&office.contents());
    // Every byte of the lines and the wrap, and a stride of the contents.
    let lines = "atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients 1\n".len();
    let wrapped = lines + super::STANZA;
    let flipped: Vec<usize> = (0..wrapped)
        .chain((wrapped..bytes.len()).step_by(97))
        .chain([bytes.len() - 1])
        .collect();
    for at in flipped {
        let mut changed = bytes.clone();
        changed[at] ^= 0x20;
        let Ok(read) = read(&changed) else {
            continue;
        };
        match read.open((PROJECT, MACHINE), &holder(1), &office.trusted()) {
            Ok(opened) => panic!(
                "byte {at} changed opened: {:?}",
                carried(&opened) == written
            ),
            Err(
                Unopened::Changed
                | Unopened::Recipient { .. }
                | Unopened::Project { .. }
                | Unopened::Machine { .. },
            ) => {}
            Err(other) => panic!("byte {at}: {}", atomos_error::said(&other)),
        }
    }
}

#[test]
fn a_bundle_s_first_lines_read_only_in_their_one_writing() {
    // Technique: equivalence classes of each first line. Oracle: the line
    // the reader names.
    let office = Office::new();
    let bytes = bundle(&office, &[1]);
    let rest =
        &bytes["atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients 1\n".len()..];
    let with = |lines: &str| [lines.as_bytes(), rest].concat();
    for (lines, line, expected) in [
        (
            "atomos-secret-bundles\nproject office\nmachine laptop-7\nrecipients 1\n",
            1,
            "the format's name, `atomos-secret-bundle`",
        ),
        (
            "atomos-secret-bundle\nproject Office\nmachine laptop-7\nrecipients 1\n",
            2,
            "the project's name, `project <name>`",
        ),
        (
            "atomos-secret-bundle\nproject\nmachine laptop-7\nrecipients 1\n",
            2,
            "the project's name, `project <name>`",
        ),
        (
            "atomos-secret-bundle\nproject office\nmachine -laptop\nrecipients 1\n",
            3,
            "the machine's name, `machine <name>`",
        ),
        (
            "atomos-secret-bundle\nproject office\nhost laptop-7\nrecipients 1\n",
            3,
            "the machine's name, `machine <name>`",
        ),
        (
            "atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients 01\n",
            4,
            "how many recipients it is encrypted to, `recipients <1 to 64>`",
        ),
        (
            "atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients 0\n",
            4,
            "how many recipients it is encrypted to, `recipients <1 to 64>`",
        ),
        (
            "atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients 65\n",
            4,
            "how many recipients it is encrypted to, `recipients <1 to 64>`",
        ),
        (
            "atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients one\n",
            4,
            "how many recipients it is encrypted to, `recipients <1 to 64>`",
        ),
    ] {
        assert_eq!(
            read(&with(lines)).expect_err(lines),
            Malformed::Line { line, expected },
            "{lines}"
        );
    }
    // A first line that is no text, and none at all.
    assert_eq!(
        read(b"\xff\n").expect_err("no text"),
        Malformed::Line {
            line: 1,
            expected: "the format's name, `atomos-secret-bundle`"
        }
    );
    assert_eq!(
        read(b"atomos-secret-bundle").expect_err("no line"),
        Malformed::Line {
            line: 1,
            expected: "the format's name, `atomos-secret-bundle`"
        }
    );
    // More than a bundle is: refused by its size before a line is read.
    let large = vec![b'a'; LARGEST + 1];
    assert_eq!(
        read(&large).expect_err("large"),
        Malformed::Large { size: LARGEST + 1 }
    );
}

#[test]
fn a_bundle_is_written_to_one_to_sixty_four_keys_of_a_project_s_named_machine() {
    // Technique: boundary values of the recipients' count; names that are
    // none. Oracle: the refusal, and a bundle of the largest count.
    let office = Office::new();
    let contents = office.contents();
    let holders: Vec<hpke::PrivateKey> = (0..=RECIPIENTS)
        .map(|number| holder(u8::try_from(number).expect("small")))
        .collect();
    let keys: Vec<&hpke::PublicKey> = holders.iter().map(hpke::PrivateKey::public_key).collect();
    for count in [0, RECIPIENTS + 1] {
        let refused = sealed((PROJECT, MACHINE), &contents, &keys[..count], &office.anna)
            .expect_err("refused");
        assert!(matches!(refused, Unwritten::Recipients { count: given } if given == count));
    }
    let largest = sealed(
        (PROJECT, MACHINE),
        &contents,
        &keys[..RECIPIENTS],
        &office.anna,
    )
    .expect("64");
    let read = read(&largest).expect("it reads");
    assert_eq!(read.recipients(), RECIPIENTS);
    read.open(
        (PROJECT, MACHINE),
        &holders[RECIPIENTS - 1],
        &office.trusted(),
    )
    .expect("its last recipient's");
    for names in [("Office", MACHINE), (PROJECT, "laptop 7"), (PROJECT, "")] {
        let refused = sealed(names, &contents, &keys[..1], &office.anna).expect_err("no name");
        assert!(
            matches!(refused, Unwritten::Name(_)),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // The office's register's state in a bundle of the shop's.
    let refused =
        sealed(("shop", MACHINE), &contents, &keys[..1], &office.anna).expect_err("another's");
    assert_eq!(
        refused.to_string(),
        "the register's state is the project office's, and the bundle is shop's"
    );
}

#[test]
fn contents_that_are_not_what_a_bundle_carries_are_refused_by_their_part() {
    // Requirement: what the seal opens is read strictly too. Technique:
    // each part cut short, a part that is no text, bytes after the last,
    // an act that does not read. Oracle: the part named.
    let office = Office::new();
    let plain = office.contents().plain();
    let plain = plain.expose_secret();
    assert_eq!(
        carried(&Contents::read(PROJECT, plain).expect("as written")),
        carried(&office.contents())
    );
    for length in [0, 39] {
        assert_eq!(
            Contents::read(PROJECT, &plain[..length]).expect_err("short"),
            Unread::Ends("the time written and the contact key")
        );
    }
    assert_eq!(
        Contents::read(PROJECT, &plain[..42]).expect_err("short"),
        Unread::Ends("the checkpoint")
    );
    assert_eq!(
        Contents::read(PROJECT, &[plain, b"x"].concat()).expect_err("after"),
        Unread::After { bytes: 1 }
    );
    // The checkpoint's first byte made no text.
    let mut garbled = plain.to_vec();
    garbled[44] = 0xff;
    assert_eq!(
        Contents::read(PROJECT, &garbled).expect_err("no text"),
        Unread::Text("the checkpoint")
    );
    // An act of the list that does not read: its first line changed.
    let checkpoint = office.checkpoint.len();
    let first_act = 40 + 4 + checkpoint + 4 + 4;
    let mut garbled = plain.to_vec();
    garbled[first_act] = b'A';
    assert!(
        matches!(
            Contents::read(PROJECT, &garbled).expect_err("no act"),
            Unread::Act {
                list: "the administrator list's acts",
                index: 0,
                ..
            }
        ),
        "an act that does not read"
    );
    // Of another project: the checkpoint names the office.
    assert_eq!(
        Contents::read("shop", plain).expect_err("another project's"),
        Unread::Project {
            what: "the checkpoint".to_owned(),
            found: PROJECT.to_owned(),
            expected: "shop".to_owned()
        }
    );
}

#[test]
fn the_disks_named_to_be_erased_are_each_a_serial_named_once_at_most_sixty_four() {
    // Technique: boundary values of their count and of a serial's length;
    // a serial named twice, one with a space, an empty one; a serial cut
    // short. Oracle: the refusal the reader names.
    let office = Office::new();
    let plain = office.contents().plain();
    let plain = plain.expose_secret();
    // The disks named to be erased: the last part, each serial once and a
    // serial's own characters, at most sixty-four of them.
    let erasing = |serials: &[&[u8]]| {
        let mut changed = plain[..plain.len() - 4 - 4 - 8].to_vec();
        changed.extend_from_slice(&u32::try_from(serials.len()).expect("few").to_be_bytes());
        for serial in serials {
            changed.extend_from_slice(&u32::try_from(serial.len()).expect("short").to_be_bytes());
            changed.extend_from_slice(serial);
        }
        Contents::read(PROJECT, &changed)
    };
    assert_eq!(
        erasing(&[b"S1", b"S2"]).expect("two disks").erasable,
        ["S1", "S2"]
    );
    for (serials, refused) in [
        (&[&b"S1"[..], b"S1"][..], Unread::Serial("S1".to_owned())),
        (&[&b"S 1"[..]][..], Unread::Serial("S 1".to_owned())),
        (&[&b""[..]][..], Unread::Serial(String::new())),
        (
            &[&[b'S'; 129][..]][..],
            Unread::Long {
                what: "the disks named to be erased",
                largest: 128,
            },
        ),
    ] {
        assert_eq!(erasing(serials).expect_err("refused"), refused);
    }
    let many: Vec<Vec<u8>> = (0..=super::ERASABLE)
        .map(|disk| format!("S{disk}").into_bytes())
        .collect();
    let many: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
    let refused = erasing(&many).expect_err("too many");
    assert_eq!(
        refused,
        Unread::Many {
            what: "the disks named to be erased",
            most: 64
        }
    );
    assert_eq!(
        refused.to_string(),
        "the disks named to be erased are more than a bundle names: at most 64"
    );
    // A serial whose length says more than follows: the contents end
    // within it.
    let mut cut = plain[..plain.len() - 4 - 4 - 8].to_vec();
    cut.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 9, b'S']);
    assert_eq!(
        Contents::read(PROJECT, &cut).expect_err("cut within"),
        Unread::Ends("the disks named to be erased")
    );
    assert_eq!(
        Unread::Long {
            what: "the checkpoint",
            largest: 1
        }
        .to_string(),
        "the checkpoint is longer than a bundle writes it: at most 1 bytes"
    );
}

#[test]
fn a_state_carries_acts_of_its_project_each_in_its_own_list() {
    // Technique: an act put in the other list, an act of another project,
    // a checkpoint that is none. Oracle: the refusal.
    let office = Office::new();
    let new = |administrators: Vec<Signed>, restrictions: Vec<Signed>| {
        State::new(
            PROJECT,
            office.checkpoint.clone(),
            administrators,
            restrictions,
        )
    };
    let lock = office.restrictions[0].clone();
    let founding = office.listing[0].clone();
    assert_eq!(
        new(vec![founding.clone(), lock.clone()], Vec::new()).expect_err("a lock in the list"),
        Unread::Kind {
            index: 1,
            kind: "lock".to_owned(),
            subject: Subject::Device,
            list: "the administrator list's acts: a grant, a renewal, a scope, a removal, a \
                   suspension or a release of an administrator's key, or the recovery key's \
                   naming",
        }
    );
    assert!(matches!(
        new(vec![founding.clone()], vec![founding.clone()]).expect_err("a grant restricts"),
        Unread::Kind { index: 0, .. }
    ));
    let admit = signed(
        Act {
            project: "shop".to_owned(),
            ..lock.act().clone()
        },
        &[&office.anna],
    );
    assert_eq!(
        new(Vec::new(), vec![admit]).expect_err("another project's"),
        Unread::Project {
            what: "act 0 of the restrictions' acts".to_owned(),
            found: "shop".to_owned(),
            expected: PROJECT.to_owned()
        }
    );
    assert!(matches!(
        State::new(PROJECT, "a checkpoint".to_owned(), Vec::new(), Vec::new())
            .expect_err("no checkpoint"),
        Unread::Checkpoint(_)
    ));
    // The list as its acts make it, replayed by the register's rule; and a
    // list no register logged -- a grant without the founding -- refused.
    // An act past the form's bounds -- signed over and over -- which no
    // reader would take: refused where the state is made.
    let mut long = lock.clone();
    for _ in 0..atomos_statement::SIGNATURES {
        long.cosign(&office.anna).expect("cosigned");
    }
    let refused = new(Vec::new(), vec![lock.clone(), long]).expect_err("too many");
    assert!(
        matches!(
            &refused,
            Unread::Act { list: "the restrictions' acts", index: 1, why }
                if why.ends_with("the statement carries 9 signatures, and a statement carries at most 8")
        ),
        "{}",
        atomos_error::said(&refused)
    );
    let listed = office.state().listed().expect("the list");
    assert_eq!(listed.administrators().count(), 5);
    let unfounded = new(office.listing[2..].to_vec(), Vec::new()).expect("a state");
    unfounded.listed().expect_err("no register logged it");
}

#[test]
fn the_register_s_state_is_stale_once_older_than_a_day() {
    // Requirement: Setup warns when the register's state is older than a
    // day (decision 0379 item 16), and judges no age by a clock that reads
    // before the bundle's writing -- Setup's clock is not trusted.
    // Technique: boundary values around a day and around the writing.
    // Oracle: 0379 item 16.
    for (now, age) in [
        (WRITTEN, Age::Fresh),
        (WRITTEN + STALE - 1, Age::Fresh),
        (WRITTEN + STALE, Age::Fresh),
        (WRITTEN + STALE + 1, Age::Stale { seconds: STALE + 1 }),
        (WRITTEN + 3 * STALE, Age::Stale { seconds: 3 * STALE }),
        (WRITTEN - 1, Age::Unjudged { seconds: 1 }),
        (0, Age::Unjudged { seconds: WRITTEN }),
    ] {
        assert_eq!(Age::of(WRITTEN, now), age, "{now}");
    }
    let office = Office::new();
    assert_eq!(
        office.contents().age(WRITTEN + STALE + 3600),
        Age::Stale {
            seconds: STALE + 3600
        }
    );
    assert_eq!(Age::Fresh.to_string(), "a day old or less");
    let said = Age::Unjudged { seconds: 90 }.to_string();
    assert!(
        said.starts_with("this machine's clock reads 90 seconds before the bundle was written")
            && said.contains("no disk the bundle names is erased without its word typed out"),
        "{said}"
    );
    let said = Age::Stale { seconds: 30 * 3600 }.to_string();
    assert!(
        said.starts_with("the register's state the bundle carries was written 30 hours ago")
            && said.contains("write the medium again"),
        "{said}"
    );
}

#[test]
fn a_named_disk_is_erased_once_by_a_fresh_bundle_and_never_by_a_clock_before_it() {
    // Requirement: the disk the administrator names is taken in place of
    // its word typed out for one installation alone -- one confirmation,
    // never a standing one (the setupkeepsdata addendum of roadmap M8.14).
    // Technique: decision table over the disk named or not, holding this
    // machine's installation or not, and the bundle's age fresh, stale or
    // unjudged by a clock behind its writing (a firmware clock that lost
    // its battery). Oracle: the addendum's one confirmation; Setup's clock
    // is not trusted.
    use super::Consent;
    let contents = Office::new().contents();
    let named = "S3R14L-1";
    for (now, serial, this, consent) in [
        (WRITTEN, named, false, Consent::Given),
        (WRITTEN + STALE, named, false, Consent::Given),
        (WRITTEN, "S3R14L-9", false, Consent::Unnamed),
        (WRITTEN, "S3R14L-9", true, Consent::Unnamed),
        // The installation it allowed holds the disk now: the same medium
        // booted again asks.
        (WRITTEN, named, true, Consent::Spent),
        (
            WRITTEN + STALE + 1,
            named,
            false,
            Consent::Aged(Age::Stale { seconds: STALE + 1 }),
        ),
        (
            946_684_800,
            named,
            false,
            Consent::Aged(Age::Unjudged {
                seconds: WRITTEN - 946_684_800,
            }),
        ),
    ] {
        assert_eq!(
            contents.consent(now, serial, this),
            consent,
            "{now} {serial} {this}"
        );
    }
    assert_eq!(
        Consent::Given.to_string(),
        "the bundle names this disk to be erased"
    );
    for (consent, said) in [
        (Consent::Unnamed, "does not name this disk"),
        (Consent::Spent, "allowed once: its word is typed out"),
        (
            Consent::Aged(Age::Unjudged { seconds: 5 }),
            "its word is typed out -- this machine's clock reads 5 seconds",
        ),
    ] {
        assert!(consent.to_string().contains(said), "{consent}");
    }
}

#[test]
fn setup_takes_a_key_that_holds_enrol_alone_where_the_machine_is() {
    // Requirement: Setup refuses every key with a right beyond `enrol`, a
    // key outside its scope, and a key the list does not hold admitted
    // (roadmap M8.14). Technique: decision table over the list's keys --
    // `full`, `enrol` alone on the project, `enrol` at a site in and out of
    // it, `enrol` and `lock`, a key removed, a key never listed. Oracle:
    // M8.14's rule.
    let office = Office::new();
    let listed = office.state().listed().expect("the list");
    let at_berlin = Place {
        machine: MACHINE,
        site: Some("berlin"),
    };
    let at_hamburg = Place {
        machine: MACHINE,
        site: Some("hamburg"),
    };
    let fingerprint = |key: &PrivateKey| public(key).fingerprint();
    enrolling(&listed, &public(&office.enrolment), at_hamburg).expect("enrol on the project");
    enrolling(&listed, &public(&office.ben), at_berlin).expect("enrol at its site");
    for (key, place, refused) in [
        (
            &office.anna,
            at_berlin,
            Enrolling::Beyond {
                fingerprint: fingerprint(&office.anna),
                rights: "`full`".to_owned(),
            },
        ),
        (
            &office.carla,
            at_berlin,
            Enrolling::Beyond {
                fingerprint: fingerprint(&office.carla),
                rights: "`lock`".to_owned(),
            },
        ),
        (
            &office.ben,
            at_hamburg,
            Enrolling::Elsewhere {
                fingerprint: fingerprint(&office.ben),
                machine: MACHINE.to_owned(),
            },
        ),
        (
            &office.dora,
            at_berlin,
            Enrolling::Standing {
                fingerprint: fingerprint(&office.dora),
                standing: Standing::Removed,
            },
        ),
    ] {
        assert_eq!(
            enrolling(&listed, &public(key), place).expect_err("refused"),
            refused
        );
    }
    // The bundle is written for exactly the keys that may sign: at berlin
    // Anna's enrolment key and Ben's, at hamburg the enrolment key alone.
    let fingerprints = |place| {
        let mut keys: Vec<String> = super::recipients(&listed, place)
            .into_iter()
            .map(|administrator| administrator.key.fingerprint())
            .collect();
        keys.sort();
        keys
    };
    let mut both = vec![fingerprint(&office.enrolment), fingerprint(&office.ben)];
    both.sort();
    assert_eq!(fingerprints(at_berlin), both);
    assert_eq!(fingerprints(at_hamburg), [fingerprint(&office.enrolment)]);
    let stranger = key();
    assert_eq!(
        enrolling(&listed, &public(&stranger), at_berlin).expect_err("never listed"),
        Enrolling::Unlisted {
            fingerprint: fingerprint(&stranger)
        }
    );
    let said = Enrolling::Beyond {
        fingerprint: "SHA256:x".to_owned(),
        rights: "`full`".to_owned(),
    }
    .to_string();
    assert!(
        said.contains("Setup takes a key that holds `enrol` alone")
            && said.contains("sign with your enrolment key"),
        "{said}"
    );
}

#[test]
fn setup_counts_a_right_this_version_does_not_know_beyond_enrol() {
    // Requirement: a right a later version granted, which this version
    // holds nowhere, is still a right beside `enrol` for Setup, as the
    // version that knows it honours it (roadmap M8.14; decision 0379 item
    // 3). Technique: decision table over the grant's `right` lines --
    // `enrol` and a right this version does not know, that right alone,
    // `enrol` on a kind of scope it does not know. Oracle: M8.14's rule,
    // the unknown right named by its right; `enrol` on a kind of place this
    // version does not know reaches no machine here.
    let (anna, recovery) = (key(), key());
    let at_berlin = Place {
        machine: MACHINE,
        site: Some("berlin"),
    };
    for (lines, beyond) in [
        ("right enrol\nright administer images laptops\n", true),
        ("right administer\n", true),
        ("right enrol images laptops\n", false),
    ] {
        let mut register = Register::new(PROJECT);
        let founding = granted(&register, &anna, Person([1; 16]), Grants::full());
        register
            .apply(&signed(founding, &[&anna]))
            .expect("founded");
        let recovered = act(
            Kind::Recovery,
            Subject::Administrator,
            register.key_id(&public(&recovery)),
            Body::Recovery(public(&recovery)),
        );
        register.apply(&signed(recovered, &[&anna])).expect("named");
        let eve = key();
        let enrol = grants(&[(Right::Enrol, Scope::Project)]);
        let text = signed(granted(&register, &eve, Person([5; 16]), enrol), &[&anna]).text();
        let first = text.find("\nright ").expect("a right line") + 1;
        let signature = text.find("signature ").expect("a signature");
        let later = format!("{}{lines}{}", &text[..first], &text[signature..]);
        let later = atomos_register::act::read(later.as_bytes()).expect("it reads");
        register
            .apply(&signed(later.act().clone(), &[&recovery]))
            .expect("granted");
        let fingerprint = public(&eve).fingerprint();
        let refused = if beyond {
            Enrolling::Beyond {
                fingerprint,
                rights: "`administer`".to_owned(),
            }
        } else {
            Enrolling::Elsewhere {
                fingerprint,
                machine: MACHINE.to_owned(),
            }
        };
        assert_eq!(
            enrolling(&register, &public(&eve), at_berlin).expect_err(lines),
            refused,
            "{lines:?}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn no_input_makes_the_reader_fail_but_by_refusing(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        // Oracle: whatever reads names the recipients its length holds.
        if let Ok(read) = read(&bytes) {
            prop_assert!((1..=RECIPIENTS).contains(&read.recipients()));
            let opened = read.open((read.project(), read.machine()), &holder(1), &[]);
            prop_assert!(
                matches!(opened, Err(Unopened::Recipient { .. } | Unopened::Changed)),
                "{opened:?}"
            );
        }
    }

    #[test]
    fn any_bytes_after_a_bundle_s_first_lines_never_open(
        tail in proptest::collection::vec(any::<u8>(), 0..4096),
    ) {
        // Technique: inputs past the first lines, where a reader of random
        // bytes seldom comes. Oracle: read where long enough for one wrap
        // and its sealed contents, refused as cut short otherwise, and
        // opened never.
        let lines = b"atomos-secret-bundle\nproject office\nmachine laptop-7\nrecipients 1\n";
        let least = super::STANZA + atomos_cryptography::seal::NONCE + atomos_cryptography::seal::TAG;
        match read(&[&lines[..], &tail].concat()) {
            Ok(read) => {
                prop_assert!(tail.len() >= least);
                let opened = read.open((PROJECT, MACHINE), &holder(1), &[]);
                prop_assert!(
                    matches!(opened, Err(Unopened::Recipient { .. } | Unopened::Changed)),
                    "{opened:?}"
                );
            }
            Err(refused) => prop_assert_eq!(
                refused,
                Malformed::Short { size: lines.len() + tail.len(), recipients: 1 }
            ),
        }
    }

    #[test]
    fn what_any_contents_are_written_as_opens_as_them(
        written in any::<u64>(),
        contact in any::<[u8; 32]>(),
        restricted in 0..4_usize,
        erasable in proptest::collection::btree_set("[!-~]{1,128}", 0..4),
    ) {
        let office = Office::new();
        let contents = Contents {
            written,
            contact: Key::new(Box::new(contact)),
            state: State::new(
                PROJECT,
                office.checkpoint.clone(),
                office.listing.clone(),
                office.restrictions.iter().cycle().take(restricted).cloned().collect(),
            )
            .expect("a state"),
            erasable: erasable.into_iter().collect(),
        };
        let bytes = sealed((PROJECT, MACHINE), &contents, &[holder(5).public_key()], &office.anna)
            .expect("a bundle");
        let opened: Sealed = read(&bytes).expect("it reads");
        let opened = opened.open((PROJECT, MACHINE), &holder(5), &office.trusted()).expect("it opens");
        prop_assert_eq!(carried(&opened), carried(&contents));
    }
}

#[test]
fn a_register_s_state_is_its_head_its_list_and_the_restrictions_still_in_force() {
    // Requirement: the bundle carries the newest certified checkpoint, the
    // restrictions in force with their acts and the administrator list,
    // never the device inventory (decision 0379 item 16). Technique: state
    // transitions of two machines through lock, unlock, wipe, revoke and
    // lift, read from the register's own log. Oracle: 0379 items 1 and 16 --
    // a restriction is in force from its act until the act that ends it.
    let directory = tempfile::tempdir().expect("a directory");
    let anna = key();
    let recovery = key();
    let signer =
        Composite::new(&origin(PROJECT), &Key::new(Box::new([1; 32]))).expect("a composite key");
    let mut kept = Kept::open(directory.path(), signer, PROJECT).expect("a register");
    let limits = atomos_brake::limits::Limits::default();
    let offer = |kept: &mut Kept<Composite>, act: Act| {
        kept.offer(signed(act, &[&anna]), 1_798_545_600_000, &limits)
            .expect("logged");
    };
    let founding = granted(kept.register(), &anna, Person([1; 16]), Grants::full());
    offer(&mut kept, founding);
    let named = act(
        Kind::Recovery,
        Subject::Administrator,
        kept.register().key_id(&public(&recovery)),
        Body::Recovery(public(&recovery)),
    );
    offer(&mut kept, named);
    let mut machines = Vec::new();
    for (name, byte) in [("laptop-1", 1), ("desk-1", 2), ("tablet-1", 3)] {
        let identity = vec![byte; 32];
        let about = Id::of(PROJECT, Subject::Device, &identity);
        let admitted = atomos_register::act::Admission {
            identity,
            name: Some(name.to_owned()),
            site: None,
            class: None,
            owner: None,
            role: atomos_register::act::Role::Endpoint,
            checkpoint: None,
            device: None,
            keys: Vec::new(),
        };
        offer(
            &mut kept,
            act(
                Kind::Admit,
                Subject::Device,
                about,
                Body::Admission(admitted),
            ),
        );
        machines.push(about);
    }
    let [laptop, desk, tablet] = [machines[0], machines[1], machines[2]];
    for (kind, about) in [
        (Kind::Lock, laptop),
        (Kind::Unlock, laptop),
        (Kind::Lock, laptop),
        (Kind::Revoke, desk),
        (Kind::Lift, desk),
        (Kind::Wipe, laptop),
        (Kind::Revoke, desk),
        // A locked tablet revoked, then lifted: admitted again, neither
        // locked nor revoked.
        (Kind::Lock, tablet),
        (Kind::Revoke, tablet),
        (Kind::Lift, tablet),
    ] {
        offer(&mut kept, act(kind, Subject::Device, about, Body::Bare));
    }
    let read = kept.read();
    assert_eq!(
        read.register.subject(&tablet).map(|held| held.standing),
        Some(Standing::Admitted),
        "the register's own rule"
    );
    let state = State::of(read).expect("its state");
    assert_eq!(state.checkpoint(), read.note);
    assert_eq!(state.head().size, 15);
    assert_eq!(state.project(), PROJECT);
    let text = |index: usize| read.entries[index].act.text();
    let texts = |acts: &[Signed]| acts.iter().map(Signed::text).collect::<Vec<_>>();
    assert_eq!(texts(state.administrators()), [text(0), text(1)]);
    assert_eq!(
        texts(state.restrictions()),
        [text(7), text(10), text(11)],
        "the second lock, the wipe and the second revoke"
    );
    // The list replays as the register holds it.
    let listed = state.listed().expect("its list");
    assert_eq!(
        listed
            .administrator(&public(&anna))
            .map(|held| held.standing),
        Some(Standing::Admitted)
    );
    assert_eq!(listed.recovery(), Some(&public(&recovery)));
    // A register whose machines are all unrestricted carries none: the
    // wiped laptop, which no unlock takes back, revoked and lifted.
    for (kind, about) in [
        (Kind::Revoke, laptop),
        (Kind::Lift, laptop),
        (Kind::Lift, desk),
    ] {
        offer(&mut kept, act(kind, Subject::Device, about, Body::Bare));
    }
    assert!(
        State::of(kept.read())
            .expect("its state")
            .restrictions()
            .is_empty()
    );
}

/// The device's part of the laptop's admission, before Setup's quote.
fn device_part() -> atomos_register::device::Device {
    atomos_register::device::Device {
        machine: [0x11; 16],
        endorsement: atomos_register::device::Endorsement::Certified(vec![vec![0x30, 0x00]]),
        handle: 0x8100_0001,
        storage: vec![1; 8],
        attestation: vec![2; 8],
        under: Id([0; 32]),
        escrow: [3; 32],
        unlock: [4; 32],
        quote: Vec::new(),
        signature: Vec::new(),
    }
}

/// The facts of the laptop at berlin, serving `role`.
fn facts(role: atomos_register::act::Role) -> super::admission::Facts {
    super::admission::Facts {
        identity: vec![0x55; 64],
        name: MACHINE.to_owned(),
        site: Some("berlin".to_owned()),
        class: None,
        role,
        keys: vec![[5; 32]],
        device: device_part(),
    }
}

#[test]
fn setup_s_admission_names_its_checkpoint_and_key_and_is_quoted_then_signed_and_logged() {
    // Requirement: the admission is made against the register's state the
    // bundle carried, bound into the `enrol`-signed act (decision 0379 item
    // 16), quoted by the TPM over every other line and signed by the key
    // at the machine (roadmap M8.14); the register's writer logs it.
    // Technique: the act made from the state of a register's own log and
    // offered to that register's writer. Oracle: the writer's rule and its
    // log, and the digest handed to the quote.
    use atomos_register::act::Role;

    use super::admission::{Admits, made};
    let office = Office::new();
    let directory = tempfile::tempdir().expect("a directory");
    let signer =
        Composite::new(&origin(PROJECT), &Key::new(Box::new([1; 32]))).expect("a composite key");
    let mut kept = Kept::open(directory.path(), signer, PROJECT).expect("a register");
    let limits = atomos_brake::limits::Limits::default();
    for signed in &office.listing {
        kept.offer(signed.clone(), 1_798_545_600_000, &limits)
            .expect("the list logged");
    }
    let state = State::of(kept.read()).expect("its state");
    // The laptop by Anna's enrolment key, the desk by Ben's at berlin.
    for (key, byte, name) in [
        (&office.enrolment, 0x55, MACHINE),
        (&office.ben, 0x66, "desk-2"),
    ] {
        let mut digest = None;
        let made = made(
            &state,
            super::admission::Facts {
                identity: vec![byte; 64],
                name: name.to_owned(),
                ..facts(Role::Endpoint)
            },
            key,
            |quoted| {
                digest = Some(*quoted);
                Ok((vec![0xaa; 16], vec![0xbb; 16]))
            },
        )
        .expect("made");
        assert_eq!(made.admits, Admits::Itself);
        let act = made.signed.act();
        assert_eq!(
            digest,
            Some(act.quoted().expect("a statement")),
            "the quote is over every other line"
        );
        let Body::Admission(admission) = &act.body else {
            panic!("an admission");
        };
        assert_eq!(admission.checkpoint, Some(state.head()));
        let device = admission.device.as_ref().expect("its device");
        assert_eq!(
            (device.quote.as_slice(), device.signature.as_slice()),
            (&[0xaa; 16][..], &[0xbb; 16][..])
        );
        let listed = state.listed().expect("its list");
        assert_eq!(device.under, listed.key_id(&public(key)));
        assert_eq!(act.about, Id::of(PROJECT, Subject::Device, &[byte; 64]));
        // Logged by the register's writer as it was made, and once.
        let logged = kept
            .offer(made.signed.clone(), 1_798_545_600_000, &limits)
            .expect("logged");
        assert_eq!(
            kept.read().entries[usize::try_from(logged.index).expect("small")]
                .act
                .text(),
            made.signed.text()
        );
        kept.offer(made.signed, 1_798_545_600_000, &limits)
            .expect_err("an act is logged once");
    }
    // An infrastructure machine's act is made and signed as any other, and
    // counts by the admission a person with `full` makes from it; an
    // endpoint's counts itself.
    let made = made(&state, facts(Role::Infrastructure), &office.ben, |_| {
        Ok((vec![1], vec![2]))
    })
    .expect("made");
    assert_eq!(made.admits, Admits::Full);
    assert_eq!(made.signed.signatures().len(), 1);
}

#[test]
fn setup_quotes_and_signs_nothing_for_a_key_it_does_not_take() {
    // Requirement: Setup refuses every key with a right beyond `enrol`
    // before anything is quoted or signed (roadmap M8.14). Technique:
    // the list's keys a decision table refuses; a TPM that makes no quote.
    // Oracle: the refusal, and the quote never asked.
    use atomos_register::act::Role;

    use super::admission::{Unmade, made};
    let office = Office::new();
    let state = office.state();
    for key in [&office.anna, &office.carla, &office.dora, &key()] {
        let mut asked = false;
        let refused = made(&state, facts(Role::Endpoint), key, |_| {
            asked = true;
            Ok((Vec::new(), Vec::new()))
        })
        .expect_err("a key Setup does not take");
        assert!(
            matches!(refused, Unmade::Enrolling(_)),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(!asked, "nothing quoted");
    }
    let refused = made(&state, facts(Role::Endpoint), &office.enrolment, |_| {
        Err("the TPM is in lockout".into())
    })
    .expect_err("no quote");
    assert_eq!(
        atomos_error::said(&refused),
        "the TPM made no quote of the admission: the TPM is in lockout"
    );
    // A list no register logged: a grant without the founding.
    let unfounded = State::new(
        PROJECT,
        office.checkpoint.clone(),
        office.listing[2..].to_vec(),
        Vec::new(),
    )
    .expect("a state");
    let refused = made(&unfounded, facts(Role::Endpoint), &office.enrolment, |_| {
        Ok((Vec::new(), Vec::new()))
    })
    .expect_err("no list");
    assert!(
        matches!(refused, Unmade::Listed(_)),
        "{}",
        atomos_error::said(&refused)
    );
    // A machine's name no act writes: made, signed, and refused by the
    // register's reader before Setup hands it on.
    let refused = made(
        &state,
        super::admission::Facts {
            name: "Laptop 7".to_owned(),
            ..facts(Role::Endpoint)
        },
        &office.enrolment,
        |_| Ok((vec![1], vec![2])),
    )
    .expect_err("no name");
    assert!(
        matches!(refused, Unmade::Unwritable(_)),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).starts_with(
            "the admission made is none the register reads: line 7 of the act is not its name, \
             `name <name>`"
        ),
        "{}",
        atomos_error::said(&refused)
    );
}

#[test]
fn a_bundle_is_written_only_as_its_reader_reads_it() {
    // Requirement: the writer holds a bundle to every bound its reader
    // holds it to, so that what is written is read. Technique: boundary
    // values of the disks named to be erased and of the bundle's size.
    // Oracle: the reader's bounds -- each refusal before anything is
    // encrypted.
    let office = Office::new();
    let holders = [holder(1)];
    let keys = [holders[0].public_key()];
    let with = |erasable: Vec<String>| Contents {
        erasable,
        ..office.contents()
    };
    let most: Vec<String> = (0..super::ERASABLE)
        .map(|disk| format!("S{disk}"))
        .collect();
    let bytes = sealed((PROJECT, MACHINE), &with(most.clone()), &keys, &office.anna)
        .expect("sixty-four disks");
    let opened = read(&bytes)
        .expect("it reads")
        .open((PROJECT, MACHINE), &holders[0], &office.trusted())
        .expect("it opens");
    assert_eq!(opened.erasable, most);
    assert_eq!(
        opened.plain().len(),
        opened.length(),
        "its length as written"
    );
    let mut more = most;
    more.push("S64".to_owned());
    for (erasable, named) in [
        (vec!["S1".to_owned(), "S1".to_owned()], "S1"),
        (vec!["S 1".to_owned()], "S 1"),
        (vec![String::new()], ""),
        (vec!["S".repeat(super::SERIAL + 1)], "SSSS"),
        (more, "S64"),
    ] {
        let refused =
            sealed((PROJECT, MACHINE), &with(erasable), &keys, &office.anna).expect_err("refused");
        assert!(
            matches!(&refused, Unwritten::Erasable(serial) if serial.starts_with(named)),
            "{}",
            atomos_error::said(&refused)
        );
    }
    // Past the largest bundle: restrictions enough to fill it.
    let lock = office.restrictions[0].clone();
    let count = LARGEST / lock.text().len() + 1;
    let large = Contents {
        state: State::new(
            PROJECT,
            office.checkpoint.clone(),
            office.listing.clone(),
            vec![lock; count],
        )
        .expect("a state"),
        ..office.contents()
    };
    let refused = sealed((PROJECT, MACHINE), &large, &keys, &office.anna).expect_err("too large");
    assert!(
        matches!(refused, Unwritten::Large { size } if size > LARGEST),
        "{}",
        atomos_error::said(&refused)
    );
}
