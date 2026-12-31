// SPDX-License-Identifier: Apache-2.0

//! A right, or a kind of scope, this reader does not know, in a grant, a
//! renewal or a scope: read as held nowhere and named, the rest of the
//! register read; a line not of a right's form, and a rule of the catalogue
//! this reader can judge, refused as ever; and never written by this
//! version's writer (decision 0379 item 3 as the coordinator ruled on
//! finding unknownright-1, 2026-12-29: "an unknown right in a grant gives
//! nothing and is named, the rest of the register is read").

mod common;

use std::fmt::Write as _;

use atomos_brake::limits::Limits;
use atomos_ledger::key::{Composite, Verifier};
use atomos_ledger::log::Log;
use atomos_ledger::store::Directory;
use atomos_register::act::{self, Act, Body, Kind, Rights, Role, Unknown};
use atomos_register::checkpoint::origin;
use atomos_register::entry::FIRST_LINE;
use atomos_register::identity::{Id, Subject};
use atomos_register::kept::{self, Error, Kept, UnknownGrant};
use atomos_register::standing::{Refusal, Register, Standing};
use atomos_vault::administrator::rights::{Grant, Grants, Right, Scope};
use atomos_vault::administrator::{PrivateKey, Schemed, Signature};
use proptest::prelude::*;

use common::{
    ANNA, BEN, Office, PROJECT, act, admission, at_sites, bare, grant, key, on_project, person,
    public, renewal, signed, signer,
};

/// The tests' clock.
const NOW: u64 = 1_798_206_842_000;

/// What a refused `right` line is said as, after its line's number.
const NOT_A_RIGHT: &str = "of the act is not a right, `right <right>` and `machines` or `sites` \
                           and their names, one at least, each once and in the catalogue's order";

/// `act` -- a grant, a renewal or a scope -- as a later version writes it:
/// with the `right` lines `lines`, each `right <words>` and its line's end,
/// in place of its own, read by this reader.
fn later(act: Act, lines: &str) -> Result<Act, act::Error> {
    let text = signed(act, &[&key()]).text();
    let first = text.find("\nright ").expect("a right line") + 1;
    let signature = text.find("signature ").expect("a signature");
    let changed = format!("{}{lines}{}", &text[..first], &text[signature..]);
    act::read(changed.as_bytes()).map(|read| read.act().clone())
}

/// `act` -- a grant or a scope -- as a later version writes it, signed by
/// `keys`: with the `right` lines `lines` in place of its own, signed over
/// as written and never read on the way, so that a reader that refuses a
/// line refuses it where the register is read.
fn written(act: &Act, lines: &str, keys: &[&PrivateKey]) -> String {
    let statement = act.statement().expect("a statement").text();
    let first = statement.find("\nright ").expect("a right line") + 1;
    let mut text = format!("{}{lines}", &statement[..first]);
    let namespace = act.kind.namespace().expect("a namespace");
    let signatures: Vec<Schemed> = keys
        .iter()
        .map(|key| {
            let made = Signature::made(key, namespace.word(), text.as_bytes());
            Schemed::Ed25519(made.expect("signed"))
        })
        .collect();
    for signature in signatures {
        let _ = write!(text, "{signature}");
    }
    text
}

/// The words of each line of `act`'s rights this reader does not know.
fn unknown(act: &Act) -> Vec<String> {
    act.body
        .rights()
        .expect("rights")
        .unknown()
        .map(|right| right.words().to_owned())
        .collect()
}

/// What a `right` line comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Comes {
    /// A right of the catalogue, held where it says.
    Held,
    /// A right or a kind of scope this reader does not know: held nowhere.
    Nowhere,
    /// Not of a right's form, or against a rule this reader judges.
    Refused,
}

/// Verifies: decision 0379, decision 0096. Technique: decision-table. Oracle: specification.
///
/// The line (a known right; an unknown right; a known right on an unknown
/// kind of scope; an unknown right on an unknown kind; a word that is no
/// name; a kind with no names; names out of their order, twice, or no
/// name; two spaces) x where it stands (alone in its grant; beside a right
/// this reader knows; beside `full`), against 0379 item 3 as the
/// coordinator ruled on finding unknownright-1 -- an unknown right gives
/// nothing and nothing else is lost, malformed stays refused -- and 0096,
/// which every catalogue keeps: `full` beside any other line, a right this
/// reader knows or not, is refused by every reader alike (the coordinator,
/// 2026-12-31, on the review's finding 1).
#[test]
fn a_right_line_this_reader_does_not_know_gives_nothing_and_a_malformed_one_stays_refused() {
    use Comes::{Held, Nowhere, Refused};
    let template = grant(
        &Register::new(PROJECT),
        &key(),
        person(5),
        on_project(Right::Rollout),
    );
    let table: [(&str, [Comes; 3]); 10] = [
        ("lock", [Held, Held, Refused]),
        ("administer", [Nowhere, Nowhere, Refused]),
        ("lock images laptops", [Nowhere, Nowhere, Refused]),
        ("administer images laptops", [Nowhere, Nowhere, Refused]),
        ("Administer", [Refused; 3]),
        ("administer images", [Refused; 3]),
        ("administer images laptops desks", [Refused; 3]),
        ("administer images laptops laptops", [Refused; 3]),
        ("administer images Laptops", [Refused; 3]),
        ("administer  images laptops", [Refused; 3]),
    ];
    let besides = [
        ("", Grants::default()),
        ("right rollout\n", on_project(Right::Rollout)),
        ("right full\n", Grants::full()),
    ];
    for (line, comes) in table {
        for ((beside, kept), comes) in besides.iter().zip(comes) {
            let lines = format!("{beside}right {line}\n");
            let case = format!("{line:?} after {beside:?}");
            let read = later(template.clone(), &lines);
            if comes == Refused {
                let refused = read.expect_err(&case);
                let said = atomos_error::said(&refused);
                assert!(
                    said.starts_with("line ") && said.ends_with(NOT_A_RIGHT),
                    "{case}: {said}"
                );
                continue;
            }
            let read = read.unwrap_or_else(|error| {
                panic!("{case}: {}", atomos_error::said(&error));
            });
            let mut held: Vec<Grant> = kept.iter().cloned().collect();
            if comes == Held {
                held.push(Grant {
                    right: Right::Lock,
                    scope: Scope::Project,
                });
            }
            let rights = read.body.rights().expect("rights");
            assert_eq!(
                rights.known(),
                &Grants::new(held).expect("grants"),
                "{case}"
            );
            let words: Vec<String> = if comes == Nowhere {
                vec![line.to_owned()]
            } else {
                Vec::new()
            };
            assert_eq!(unknown(&read), words, "{case}");
            // Written again as read, the line where it stood.
            assert!(
                read.statement()
                    .expect("a statement")
                    .text()
                    .ends_with(&lines),
                "{case}"
            );
        }
    }
}

/// Verifies: decision 0096, decision 0379. Technique: partition. Oracle: specification.
///
/// A later catalogue's grant as this reader judges it: each right it knows
/// once and in the catalogue's order, a line it does not know anywhere
/// among them -- a later catalogue orders its own rights -- a word it does
/// not know once, `full` on the whole project and the one line, beside no
/// other, known or not.
#[test]
fn rights_this_reader_knows_keep_the_catalogue_s_order_and_rules_among_lines_it_does_not() {
    let template = grant(
        &Register::new(PROJECT),
        &key(),
        person(5),
        on_project(Right::Rollout),
    );
    for (lines, reads) in [
        ("right rollout\nright administer\nright lock\n", true),
        ("right administer\nright rollout\n", true),
        ("right rollout\nright lock\nright administer\n", true),
        ("right full\nright administer\n", false),
        ("right administer\nright full\n", false),
        ("right full\nright audit sites berlin\n", false),
        ("right lock\nright administer\nright rollout\n", false),
        ("right administer\nright administer machines gw\n", false),
        ("right lock images laptops\nright lock\n", false),
        (
            "right lock sites berlin\nright lock images laptops\n",
            false,
        ),
        ("right full images laptops\n", false),
        ("right full\nright lock images laptops\n", false),
    ] {
        let read = later(template.clone(), lines);
        assert_eq!(read.is_ok(), reads, "{lines:?}");
        if let Err(refused) = read {
            assert_eq!(
                atomos_error::said(&refused),
                format!("line 12 {NOT_A_RIGHT}"),
                "{lines:?}"
            );
        }
    }
    let read = later(
        template,
        "right rollout\nright administer\nright lock\nright audit\n",
    )
    .expect("it reads");
    assert_eq!(unknown(&read), ["administer", "audit"]);
    let rights = read.body.rights().expect("rights");
    assert_eq!(
        rights
            .known()
            .iter()
            .map(|grant| grant.right)
            .collect::<Vec<_>>(),
        [Right::Rollout, Right::Lock]
    );
    // Its right is its first word.
    let words: Vec<&str> = rights.unknown().map(Unknown::right).collect();
    assert_eq!(words, ["administer", "audit"]);
    assert_eq!(
        rights
            .unknown()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["administer", "audit"]
    );
}

/// The register `root` holds, read beside its writer by its verifier.
fn read(root: &std::path::Path) -> Result<kept::Read, Error> {
    kept::read(
        root,
        PROJECT,
        &[Verifier::of(&signer(1)).expect("a verifier")],
    )
}

/// `act` signed by `keys`, offered to `kept` at the tests' clock: the test
/// fails where it is refused.
fn offered(kept: &mut Kept<Composite>, act: Act, keys: &[&PrivateKey]) {
    kept.offer(signed(act, keys), NOW, &Limits::default())
        .unwrap_or_else(|error| panic!("refused: {}", atomos_error::said(&error)));
}

/// A register's keys and machine, and the acts a later version wrote in
/// it ([`laid`]).
struct Laid {
    /// Anna's key: `full`, the first administrator.
    anna: PrivateKey,
    /// The recovery key.
    recovery: PrivateKey,
    /// Dora's key: `lock` on the whole project, which the later scope adds
    /// `audit` to.
    dora: PrivateKey,
    /// Ben's key: granted `administer` on the images `laptops` alone.
    ben: PrivateKey,
    /// Carla's key: `lock` at berlin, granted after the later acts.
    carla: PrivateKey,
    /// The endpoint laptop-1 at berlin.
    laptop: Id,
    /// The later version's grant to Ben, as written.
    grant: String,
    /// The later version's scope of Dora's key, as written.
    scope: String,
}

/// A register in `root`: begun by this version -- Anna's founding grant,
/// the recovery key named, laptop-1 admitted, Dora granted `lock` --, a
/// later version's grant of `administer` on the images `laptops` to Ben
/// and its scope adding `audit` to Dora's `lock`, appended as its writer
/// appends them, and this version's lock of laptop-1 by Dora and grant of
/// `lock` at berlin to Carla after them.
fn laid(root: &std::path::Path) -> Laid {
    let (anna, recovery, dora, ben, carla) = (key(), key(), key(), key(), key());
    let mut kept = Kept::open(root, signer(1), PROJECT).expect("opened");
    let founding = grant(kept.register(), &anna, ANNA, Grants::full());
    offered(&mut kept, founding, &[&anna]);
    let named = common::recovery(kept.register(), &recovery);
    offered(&mut kept, named, &[&anna]);
    let (laptop, admitted) = admission(
        Subject::Device,
        "laptop-1",
        Some("berlin"),
        Role::Endpoint,
        None,
    );
    let admit = act(
        Kind::Admit,
        Subject::Device,
        laptop,
        Body::Admission(admitted),
    );
    offered(&mut kept, admit, &[&anna]);
    let granted = grant(kept.register(), &dora, person(4), on_project(Right::Lock));
    offered(&mut kept, granted, &[&recovery]);
    let grant_ = written(
        &grant(kept.register(), &ben, BEN, on_project(Right::Rollout)),
        "right administer images laptops\n",
        &[&anna, &recovery],
    );
    let dora_id = kept.register().key_id(&public(&dora));
    let scope = written(
        &act(
            Kind::Scope,
            Subject::Administrator,
            dora_id,
            Body::Scope(on_project(Right::Lock).into()),
        ),
        "right lock\nright audit\n",
        &[&anna, &recovery],
    );
    drop(kept);
    let mut log = Log::open(
        Directory::open(root).expect("a store"),
        signer(1),
        &origin(PROJECT),
    )
    .expect("the log");
    for later in [&grant_, &scope] {
        let text = format!("{FIRST_LINE}\nlogged {NOW}\n{later}");
        log.append(&[text.as_bytes()], None).expect("appended");
    }
    drop(log);
    // Its writer, reading the register anew, and every act after them,
    // read on.
    let mut kept = Kept::open(root, signer(1), PROJECT)
        .unwrap_or_else(|error| panic!("the register reads: {}", atomos_error::said(&error)));
    offered(
        &mut kept,
        bare(Kind::Lock, Subject::Device, laptop),
        &[&dora],
    );
    let granted = grant(
        kept.register(),
        &carla,
        person(3),
        at_sites(Right::Lock, &["berlin"]),
    );
    offered(&mut kept, granted, &[&anna, &recovery]);
    assert_eq!(kept.read().unknown.len(), 2);
    Laid {
        anna,
        recovery,
        dora,
        ben,
        carla,
        laptop,
        grant: grant_,
        scope,
    }
}

/// The right the act `later` -- as written -- grants that this reader
/// does not know, as a read names it: logged at `index`, granted to `key`.
fn named(later: &str, index: u64, key: &PrivateKey) -> UnknownGrant {
    let later = act::read(later.as_bytes()).expect("it reads");
    UnknownGrant {
        index,
        act: later.act().id,
        key: public(key),
        right: later
            .act()
            .body
            .rights()
            .and_then(|rights| rights.unknown().next())
            .cloned()
            .expect("the unknown right"),
    }
}

/// Verifies: decision 0379. Technique: scenario. Oracle: specification.
///
/// A log a later version wrote ([`laid`]) read as 0379 item 3 as the
/// coordinator ruled on finding unknownright-1 has it: every other entry
/// applied, each unknown grant named once, the grant's key an administrator
/// who holds nothing, the scope's key holding what this reader knows.
/// Breaker (run 2026-12-31 on a copy of the tree): `line_of` refusing a
/// right outside the catalogue, as develop 246ed522347's `right_of` did,
/// makes reading the register anew ([`laid`]'s `Kept::open`) fail with
/// "entry 4 of the register does not read: the entry's act does not read:
/// line 12 of the act is not a right, ..." and this test red.
#[test]
fn a_register_holding_a_grant_of_a_right_this_reader_does_not_know_is_read_whole() {
    let directory = tempfile::tempdir().expect("a directory");
    let laid = laid(directory.path());
    let read = read(directory.path()).expect("read whole");
    assert_eq!(read.entries.len(), 8);
    let register = &read.register;
    assert_eq!(
        register.subject(&laid.laptop).map(|held| held.standing),
        Some(Standing::Locked)
    );
    assert_eq!(
        register
            .administrator(&public(&laid.carla))
            .map(|administrator| administrator.rights.known().clone()),
        Some(at_sites(Right::Lock, &["berlin"]))
    );
    // Each named once, by its entry, its act, its key and its words.
    assert_eq!(
        read.unknown,
        [
            named(&laid.grant, 4, &laid.ben),
            named(&laid.scope, 5, &laid.dora)
        ]
    );
    assert_eq!(read.unknown[0].right.words(), "administer images laptops");
    assert_eq!(read.unknown[1].right.words(), "audit");
    // Dora's scope holds `lock` still, and the right it adds nowhere.
    assert!(
        register
            .administrator(&public(&laid.dora))
            .is_some_and(|administrator| administrator.holds(Right::Lock))
    );
    // Ben is an administrator who holds nothing here.
    let administrator = register.administrator(&public(&laid.ben)).expect("listed");
    assert_eq!(administrator.standing, Standing::Admitted);
    assert!(administrator.rights.known().is_empty());
    assert!(
        Right::ALL
            .into_iter()
            .all(|right| !administrator.holds(right))
    );
    assert_eq!(register.persons(), 4);
    let unlock = bare(Kind::Unlock, Subject::Device, laid.laptop);
    assert!(matches!(
        register.judge(&signed(unlock, &[&laid.ben])),
        Err(Refusal::Unsigned { .. })
    ));
}

/// Verifies: decision 0379. Technique: state-transition. Oracle: specification.
///
/// A right this reader does not know is named while a key on the list holds
/// it: once a scope takes it from Dora's key, and Ben's key is removed,
/// nothing is named -- by the writer that logged them, and by a reader.
#[test]
fn a_right_this_reader_does_not_know_is_named_while_a_key_holds_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    let laid = laid(root);
    let mut kept = Kept::open(root, signer(1), PROJECT).expect("reopened");
    let four = [&laid.anna, &laid.recovery];
    let dora = kept.register().key_id(&public(&laid.dora));
    let scope = act(
        Kind::Scope,
        Subject::Administrator,
        dora,
        Body::Scope(on_project(Right::Lock).into()),
    );
    offered(&mut kept, scope, &four);
    assert_eq!(kept.read().unknown, [named(&laid.grant, 4, &laid.ben)]);
    let ben = kept.register().key_id(&public(&laid.ben));
    offered(
        &mut kept,
        bare(Kind::Removal, Subject::Administrator, ben),
        &four,
    );
    assert_eq!(kept.read().unknown, []);
    assert_eq!(read(root).expect("it reads").unknown, []);
}

/// Verifies: decision 0379. Technique: partition. Oracle: specification.
///
/// Reading is narrow, writing exact: the writer logs no act carrying a
/// right it does not know -- a grant's, a scope's -- and says so naming its
/// version, the sentence whole; nothing is appended.
#[test]
fn the_writer_logs_no_act_granting_a_right_this_version_does_not_know() {
    let directory = tempfile::tempdir().expect("a directory");
    let (anna, ben) = (key(), key());
    let mut kept = Kept::open(directory.path(), signer(1), PROJECT).expect("opened");
    let founding = grant(kept.register(), &anna, ANNA, Grants::full());
    offered(&mut kept, founding, &[&anna]);
    let offers = [
        later(
            grant(kept.register(), &ben, BEN, on_project(Right::Rollout)),
            "right rollout\nright administer images laptops\n",
        ),
        later(
            act(
                Kind::Scope,
                Subject::Administrator,
                kept.register().key_id(&public(&anna)),
                Body::Scope(Grants::full().into()),
            ),
            "right lock\nright audit\n",
        ),
    ];
    for (offer, right) in offers
        .into_iter()
        .zip(["administer images laptops", "audit"])
    {
        let refused = kept
            .offer(
                signed(offer.expect("it reads"), &[&anna]),
                NOW,
                &Limits::default(),
            )
            .expect_err("never logged");
        assert!(matches!(refused, Error::Unknown { .. }));
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "atomos {} does not know the right `{right}` the act grants, and logs no act it \
                 cannot judge whole: a version that knows the right logs it",
                env!("CARGO_PKG_VERSION")
            )
        );
    }
    assert_eq!(kept.read().entries.len(), 1);
    assert_eq!(read(directory.path()).expect("it reads").entries.len(), 1);
}

/// Verifies: decision 0379, Q-389. Technique: metamorphic. Oracle: specification.
///
/// The same scenario with the right in question one this reader knows
/// (`diagnostics`: the reader that knows it) and one it does not
/// (`administer`) -- a grant, a renewal by the key alone with the same
/// rights and with one fewer, a scope to fewer and back -- judged alike, as
/// a renewal's "the same rights" and a scope compare the rights as written.
/// atomos has one catalogue, so the reader that knows the right is this
/// one, judging a word of its catalogue in its place.
#[test]
fn a_renewal_and_a_scope_compare_the_rights_as_written_whether_this_reader_knows_them_or_not() {
    let mut verdicts = Vec::new();
    for word in ["diagnostics", "administer"] {
        let mut office = Office::staffed();
        let (anna, ben) = (office.anna.clone(), office.ben.clone());
        let eve = key();
        let both = format!("right {word}\nright lock sites berlin\n");
        let fewer = "right lock sites berlin\n";
        let granted = later(
            grant(
                &office.register,
                &eve,
                person(9),
                on_project(Right::Rollout),
            ),
            &both,
        )
        .expect("it reads");
        office.apply(granted, &[&anna, &ben]);
        let about = office.register.key_id(&public(&eve));
        // Whether the key renews itself, alone, to `lines`.
        let judged = |register: &Register, lines: &str| {
            let renewed = later(
                renewal(
                    register,
                    (&eve, &key()),
                    person(9),
                    on_project(Right::Rollout),
                ),
                lines,
            )
            .expect("it reads");
            matches!(register.judge(&signed(renewed, &[&eve])), Ok(signers) if signers.own)
        };
        let mut seen = vec![
            judged(&office.register, &both),
            judged(&office.register, fewer),
        ];
        for (to, keys) in [(fewer, [&anna, &ben]), (both.as_str(), [&anna, &ben])] {
            let scope = later(
                act(
                    Kind::Scope,
                    Subject::Administrator,
                    about,
                    Body::Scope(on_project(Right::Rollout).into()),
                ),
                to,
            )
            .expect("it reads");
            office.apply(scope, &keys);
            seen.push(judged(&office.register, &both));
            seen.push(judged(&office.register, fewer));
        }
        verdicts.push(seen);
    }
    // The same rights renew alone, others not: after the grant, after the
    // scope to fewer, after the scope back.
    assert_eq!(verdicts[0], [true, false, false, true, true, false]);
    assert_eq!(verdicts[0], verdicts[1]);
}

/// The rights of the catalogue a key of the property is granted: `full`
/// alone, on the whole project; or the others, each optional, on the whole
/// project or at the site berlin.
fn granted_known() -> impl Strategy<Value = Vec<Grant>> {
    let full = Just(vec![Grant {
        right: Right::Full,
        scope: Scope::Project,
    }]);
    let others = proptest::collection::vec(any::<(bool, bool)>(), 4).prop_map(|chosen| {
        [
            Right::Rollout,
            Right::Enrol,
            Right::Diagnostics,
            Right::Lock,
        ]
        .into_iter()
        .zip(chosen)
        .filter(|(_, (granted, _))| *granted)
        .map(|(right, (_, berlin))| Grant {
            right,
            scope: if berlin {
                Scope::Sites(["berlin".to_owned()].into())
            } else {
                Scope::Project
            },
        })
        .collect()
    });
    prop_oneof![1 => full, 4 => others]
}

/// The lines of a later catalogue a key of the property is granted beside
/// them, each optional: a right this reader does not know, on a kind of
/// scope it does not know and on none, and a right it knows on a kind of
/// scope it does not know.
fn granted_unknown() -> impl Strategy<Value = Vec<&'static str>> {
    proptest::sample::subsequence(
        vec![
            "administer images laptops",
            "audit",
            "diagnostics images laptops",
        ],
        0..=3,
    )
}

/// `grants` -- each on the whole project or at berlin -- and `unknown` as
/// `right` lines, as a later catalogue writes them: each right this reader
/// knows in the catalogue's order, whatever its scope, the rights it does
/// not know after them.
fn lines(grants: &[Grant], unknown: &[&str]) -> String {
    let mut lines: Vec<String> = grants
        .iter()
        .map(|grant| match &grant.scope {
            Scope::Project => grant.right.word().to_owned(),
            Scope::Machines(_) | Scope::Sites(_) => format!("{} sites berlin", grant.right),
        })
        .chain(unknown.iter().map(|line| (*line).to_owned()))
        .collect();
    let place = |line: &String| {
        let word = line.split(' ').next().unwrap_or_default();
        Right::ALL
            .iter()
            .position(|right| right.word() == word)
            .unwrap_or(Right::ALL.len())
    };
    lines.sort_by_key(place);
    lines.iter().fold(String::new(), |mut written, line| {
        let _ = writeln!(written, "right {line}");
        written
    })
}

/// `register` founded by `anna`, naming `recovery`, with an endpoint at
/// berlin, one at hamburg and an infrastructure machine at berlin: their
/// ids.
fn founded(register: &mut Register, anna: &PrivateKey, recovery: &PrivateKey) -> Vec<Id> {
    let founding = grant(register, anna, ANNA, Grants::full());
    register.apply(&signed(founding, &[anna])).expect("founded");
    let named = common::recovery(register, recovery);
    register.apply(&signed(named, &[anna])).expect("named");
    let mut machines = Vec::new();
    for (name, site, role) in [
        ("laptop-1", "berlin", Role::Endpoint),
        ("laptop-2", "hamburg", Role::Endpoint),
        ("gw", "berlin", Role::Infrastructure),
    ] {
        let (id, admitted) = admission(Subject::Device, name, Some(site), role, None);
        register
            .apply(&signed(
                act(Kind::Admit, Subject::Device, id, Body::Admission(admitted)),
                &[anna],
            ))
            .expect("admitted");
        machines.push(id);
    }
    machines
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: decision 0379. Technique: property, metamorphic. Oracle: specification.
    ///
    /// For any register whose grants carry rights this reader does not
    /// know, every verdict of who may sign -- one signer's lock and two
    /// signers' unlock of each machine, what each key holds, how many
    /// people the administrators are -- is the verdict on its twin, the
    /// same register with those lines taken out of its standing; and a
    /// grant of `full` beside them is refused, as every reader refuses it,
    /// so that neither register holds it.
    #[test]
    fn rights_this_reader_does_not_know_change_no_verdict_of_who_may_sign(
        granted in proptest::collection::vec(
            (granted_known(), granted_unknown())
                .prop_filter("a grant names a right, each once", |(known, unknown)| {
                    let none = known.is_empty() && unknown.is_empty();
                    let twice = unknown.contains(&"diagnostics images laptops")
                        && known.iter().any(|grant| grant.right == Right::Diagnostics);
                    !(none || twice)
                }),
            1..4,
        ),
    ) {
        let (anna, recovery) = (key(), key());
        let keys: Vec<PrivateKey> = granted.iter().map(|_| key()).collect();
        let (mut with, mut without) = (Register::new(PROJECT), Register::new(PROJECT));
        let machines = founded(&mut with, &anna, &recovery);
        prop_assert_eq!(founded(&mut without, &anna, &recovery), machines.clone());
        for (number, ((known, unknown), key)) in granted.iter().zip(&keys).enumerate() {
            let whom = person(10 + u8::try_from(number).expect("a few"));
            let template = grant(&with, key, whom, on_project(Right::Rollout));
            let read = later(template, &lines(known, unknown));
            let known = Grants::new(known.clone()).expect("grants");
            if known.is_full() && !unknown.is_empty() {
                prop_assert!(read.is_err(), "full beside {:?} is refused", unknown);
                continue;
            }
            let read = read.expect("it reads");
            prop_assert_eq!(read.body.rights().map(Rights::known), Some(&known));
            with.apply(&signed(read, &[&anna, &recovery])).expect("granted");
            let twin = grant(&without, key, whom, known);
            without.apply(&signed(twin, &[&anna, &recovery])).expect("granted");
        }
        prop_assert_eq!(with.persons(), without.persons());
        let signers: Vec<&PrivateKey> = std::iter::once(&anna).chain(&keys).collect();
        for signer in &signers {
            for right in Right::ALL {
                let holds = |register: &Register| {
                    register
                        .administrator(&public(signer))
                        .map(|administrator| administrator.holds(right))
                };
                prop_assert_eq!(holds(&with), holds(&without));
            }
        }
        for machine in &machines {
            for signer in &signers {
                let lock = signed(bare(Kind::Lock, Subject::Device, *machine), &[signer]);
                prop_assert_eq!(with.judge(&lock), without.judge(&lock));
            }
            // Locked by Anna in both, then unlocked by any two.
            let lock = signed(bare(Kind::Lock, Subject::Device, *machine), &[&anna]);
            with.apply(&lock).expect("locked");
            without.apply(&lock).expect("locked");
            for (first, second) in signers.iter().zip(signers.iter().skip(1)) {
                let unlock = signed(
                    bare(Kind::Unlock, Subject::Device, *machine),
                    &[first, second],
                );
                prop_assert_eq!(with.judge(&unlock), without.judge(&unlock));
            }
        }
    }
}
