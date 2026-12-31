// SPDX-License-Identifier: Apache-2.0

//! A member deactivated or deleted, and the spaces nobody is left in
//! (D-20261229-2343-4 .. -2343-7), as a state-transition test: three
//! persons, each with her personal space, a shared space of two of them
//! and a project space of all three; every sequence of four of the nine
//! standing events -- each person deactivated, reactivated or deleted --
//! each step held to the oracle: a deactivation changes no space, a
//! deletion owes an exclusion from each live space it leaves someone in and
//! sets erasing each it leaves nobody in -- her personal space among them
//! -- never while a member is only deactivated; a space that owes an
//! exclusion takes nothing but the rotation that makes it, by any member
//! but the deleted and only with Identity's statement; an erasing space takes no entry, and once erased has no generation, no
//! node and no member, and is never opened again.
//!
//! Three breakers hold that the oracle sees what it is for: a deactivation
//! that rotates, a space erased while a deactivated member remains, and an
//! entry taken in an erasing space.

mod common;

use std::collections::{BTreeMap, BTreeSet};

use atomos_drive_model::drive::{self, Drive, Event, Moment, Standing, State};
use atomos_drive_model::entry::{Based, Body, Entry, Form, Role};
use atomos_drive_model::identifier::{Account, Device, Generation, Node, Seen, Space, Version};
use atomos_drive_model::sealed::Testimony;
use atomos_drive_model::tree::{Class, Tree};

use common::{digests_under, name, named_in};

/// The three persons.
const PERSONS: [Account; 3] = [Account(1), Account(2), Account(3)];

/// The shared space of the first two, and the project space of all three.
const SHARED_BY_TWO: Space = Space(14);
const PROJECT: Space = Space(15);

/// The personal space of `person`.
fn personal(person: Account) -> Space {
    Space(10 + u128::from(person.0))
}

/// The drive of the three persons' spaces.
fn opened() -> Drive {
    let mut drive = Drive::new();
    for person in PERSONS {
        drive
            .open(personal(person), Class::Personal(person), BTreeMap::new())
            .expect("a personal space opens");
    }
    let [first, second, third] = PERSONS;
    let shared = BTreeMap::from([(first, Role::Manage), (second, Role::Write)]);
    drive
        .open(SHARED_BY_TWO, Class::Shared, shared)
        .expect("the shared space opens");
    let project = BTreeMap::from([
        (first, Role::Manage),
        (second, Role::Write),
        (third, Role::Read),
    ]);
    drive
        .open(PROJECT, Class::Project, project)
        .expect("the project space opens");
    drive
}

/// A standing event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Told {
    /// Identity deactivated her.
    Deactivated(Account),
    /// Identity reactivated her.
    Reactivated(Account),
    /// Identity deleted her.
    Deleted(Account),
}

/// The drive a sequence is run against: the model's, or a broken one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ruler {
    /// The drive as the model has it.
    Sound,
    /// One whose deactivation renews the keys of her spaces.
    DeactivationRotates,
    /// One that counts a deactivated member as gone when it decides that
    /// nobody is left.
    DeactivatedCountsAsGone,
    /// One that takes an entry in an erasing space.
    ErasingTakes,
}

/// The name of Identity's statement that `person` was deleted.
fn testimony(person: Account) -> Testimony {
    Testimony([u8::try_from(person.0).expect("a small account"); 64])
}

/// A rotation of `space` by `account`, from `drive`'s view, that excludes
/// `excluded`, every node re-digested under the next generation.
fn rotation_of(
    drive: &Drive,
    space: Space,
    account: Account,
    excluded: BTreeMap<Account, Option<Testimony>>,
) -> Entry {
    let tree = drive.tree(space).expect("a tree");
    let next = tree.generation().next().expect("a next generation");
    let mut rotation = folder_by(drive, space, account, 1);
    rotation.generation = next;
    rotation.body = Body::Rotate {
        excluded,
        parts: 0,
        digests: digests_under(tree, next),
    };
    rotation
}

/// A folder made in `space`'s root by `account`, from `drive`'s view.
fn folder_by(drive: &Drive, space: Space, account: Account, node: u128) -> Entry {
    let tree = drive.tree(space).expect("a tree");
    Entry {
        space,
        generation: tree.generation(),
        account,
        device: Device(u128::from(account.0)),
        after: Seen {
            size: tree.size(),
            root: [0; 32],
        },
        body: Body::Create {
            node: Node(node),
            parent: Based {
                node: Node::ROOT,
                base: tree
                    .node(Node::ROOT)
                    .map_or(Version(0), |root| root.version),
            },
            name: named_in(
                u8::try_from(node % 200).expect("a small node"),
                tree.generation(),
            ),
            form: Form::Folder,
        },
    }
}

impl Ruler {
    /// `told` applied to `drive`, at `since`.
    fn tell(
        self,
        drive: &mut Drive,
        told: Told,
        since: Moment,
    ) -> Result<Vec<Event>, drive::Refused> {
        match told {
            Told::Deactivated(person) => {
                drive.deactivate(person)?;
                if self == Ruler::DeactivationRotates {
                    for space in drive.spaces().collect::<Vec<_>>() {
                        let Some(tree) = drive.tree(space) else {
                            continue;
                        };
                        if tree.members().contains_key(&person) && drive.owed(space).is_empty() {
                            let manager = *tree
                                .members()
                                .iter()
                                .find(|(_, role)| **role == Role::Manage)
                                .map(|(account, _)| account)
                                .expect("a manager");
                            let rotation = rotation_of(drive, space, manager, BTreeMap::new());
                            let _ = drive.append(&rotation);
                        }
                    }
                }
                Ok(Vec::new())
            }
            Told::Reactivated(person) => drive.reactivate(person).map(|()| Vec::new()),
            Told::Deleted(person) => {
                if self == Ruler::DeactivatedCountsAsGone {
                    for other in PERSONS {
                        if drive.standing(other) == Standing::Deactivated {
                            let _ = drive.delete(other, since, testimony(other));
                        }
                    }
                }
                drive.delete(person, since, testimony(person))
            }
        }
    }

    /// `entry` appended to `drive`.
    fn append(self, drive: &mut Drive, entry: &Entry) -> Result<Version, drive::Refused> {
        match drive.append(entry) {
            Err(drive::Refused::Closed { .. }) if self == Ruler::ErasingTakes => Ok(Version(1)),
            verdict => verdict,
        }
    }
}

/// The oracle of one standing event: what `told` did to `before`, giving
/// `told_back` and leaving `after`, `standings` the oracle's own record of
/// who stands how before it.
fn standing_held(
    before: &Drive,
    told: Told,
    told_back: &Result<Vec<Event>, drive::Refused>,
    after: &Drive,
    standings: &BTreeMap<Account, Standing>,
    since: Moment,
) -> Result<(), String> {
    let said = |why: &str| format!("{why}: {told:?} gave {told_back:?}");
    let person = match told {
        Told::Deactivated(person) | Told::Reactivated(person) | Told::Deleted(person) => person,
    };
    let was_deleted = matches!(standings.get(&person), Some(Standing::Deleted { .. }));
    if was_deleted {
        return match told_back {
            Err(drive::Refused::Gone { account }) if *account == person && after == before => {
                Ok(())
            }
            _ => Err(said("a deleted person's standing changed")),
        };
    }
    for space in before.spaces() {
        let (tree_before, tree_after) = (before.tree(space), after.tree(space));
        if let Told::Deactivated(_) | Told::Reactivated(_) = told {
            if tree_before != tree_after
                || before.state(space) != after.state(space)
                || before.owed(space) != after.owed(space)
            {
                return Err(said("a deactivation or reactivation changed a space"));
            }
            continue;
        }
        let Some(tree) = tree_before.filter(|_| before.state(space) == Some(State::Live)) else {
            if before.state(space) != after.state(space) {
                return Err(said("a space not live changed its state"));
            }
            continue;
        };
        let Some(tree_now) = tree_after else {
            return Err(said("a deletion erased a space at once"));
        };
        if tree_now.generation() != tree.generation() || tree_now.members() != tree.members() {
            return Err(said(
                "a deletion changed a space's generation or members by itself",
            ));
        }
        let member = tree.members().contains_key(&person);
        let nobody = tree.members().keys().all(|member| {
            *member == person || matches!(standings.get(member), Some(Standing::Deleted { .. }))
        });
        let erasing = Event::SpaceErasing { space, since };
        let owed = Event::ExclusionOwed {
            space,
            account: person,
        };
        let events = told_back
            .as_ref()
            .map_err(|error| said(&atomos_error::said(error)))?;
        let (state, wanted) = match (member, nobody) {
            (true, true) => (State::Erasing { since }, Some(erasing)),
            (true, false) => (State::Live, Some(owed)),
            (false, _) => (State::Live, None),
        };
        if after.state(space) != Some(state)
            || events.contains(&erasing) != (wanted == Some(erasing))
            || events.contains(&owed) != (wanted == Some(owed))
        {
            return Err(said(
                "a deletion did not do to a space what its members' standing asks",
            ));
        }
        if wanted == Some(owed) && !after.owed(space).contains(&person) {
            return Err(said("an exclusion was told but is not owed"));
        }
    }
    for space in after.spaces() {
        if let (Some(State::Erasing { .. }), Some(tree)) = (after.state(space), after.tree(space)) {
            let alive = tree.members().keys().any(|member| {
                *member != person
                    && !matches!(standings.get(member), Some(Standing::Deleted { .. }))
            });
            if alive {
                return Err(said("a space is erasing while a member is not deleted"));
            }
        }
    }
    Ok(())
}

/// What an append to each space shows after a step: an erasing space takes
/// nothing, from anyone; a space that owes exclusions takes nothing but
/// their rotation, which any member left appends, a reader too, and never
/// the deleted person herself; a live space takes a writer's folder. Each
/// entry taken joins its space's log in `logs`.
fn appends_held(
    drive: &mut Drive,
    ruler: Ruler,
    step: usize,
    logs: &mut BTreeMap<Space, Vec<Entry>>,
) -> Result<(), String> {
    let node = 100 + u128::try_from(step).expect("a short sequence");
    for space in drive.spaces().collect::<Vec<_>>() {
        let Some(tree) = drive.tree(space) else {
            continue;
        };
        let members: Vec<(Account, Role)> = tree
            .members()
            .iter()
            .map(|(account, role)| (*account, *role))
            .collect();
        let left = |writes: bool| {
            members
                .iter()
                .find(|(account, role)| {
                    !drive.deleted().contains_key(account) && (role.writes() || !writes)
                })
                .map(|(account, _)| *account)
        };
        let (living, writer) = (left(false), left(true));
        let owed = drive.owed(space);
        match drive.state(space) {
            Some(State::Erasing { .. }) => {
                let anyone = members
                    .first()
                    .map(|(account, _)| *account)
                    .ok_or("an erasing space with no member")?;
                let entry = folder_by(drive, space, anyone, node);
                match ruler.append(drive, &entry) {
                    Err(drive::Refused::Closed { space: closed }) if closed == space => {}
                    verdict => return Err(format!("an erasing space answered {verdict:?}")),
                }
            }
            Some(State::Live) if !owed.is_empty() => {
                let living = living.ok_or("a live space with nobody left")?;
                let entry = folder_by(drive, space, living, node);
                let accounts: Vec<Account> = owed.iter().copied().collect();
                match ruler.append(drive, &entry) {
                    Err(drive::Refused::Owed { accounts: told }) if told == accounts => {}
                    verdict => {
                        return Err(format!("space {space} owing {owed:?} answered {verdict:?}"));
                    }
                }
                let (before, nodes) = drive
                    .tree(space)
                    .map(|tree| (tree.generation(), tree.count_nodes()))
                    .ok_or("no tree")?;
                let rotation = refused_exclusions(drive, ruler, space, living, &owed)?;
                ruler
                    .append(drive, &rotation)
                    .map_err(|error| atomos_error::said(&error))?;
                logs.entry(space).or_default().push(rotation);
                let tree = drive.tree(space).ok_or("no tree")?;
                let excluded = owed
                    .iter()
                    .all(|account| !tree.members().contains_key(account));
                if tree.generation() != Generation(before.0 + 1)
                    || !excluded
                    || !drive.owed(space).is_empty()
                    || tree.count_nodes() != nodes
                {
                    return Err(
                        "the exclusion's rotation did not exclude, or took a node".to_owned()
                    );
                }
            }
            _ => {
                if let Some(writer) = writer {
                    let entry = folder_by(drive, space, writer, node);
                    ruler
                        .append(drive, &entry)
                        .map_err(|error| atomos_error::said(&error))?;
                    logs.entry(space).or_default().push(entry);
                }
            }
        }
    }
    Ok(())
}

/// The exclusions of the persons `space` owes, `owed`, that the server
/// refuses -- the first leaver's own, and one by `living` without Identity's
/// statement -- and the one by `living` it is to take.
fn refused_exclusions(
    drive: &mut Drive,
    ruler: Ruler,
    space: Space,
    living: Account,
    owed: &BTreeSet<Account>,
) -> Result<Entry, String> {
    let leavers: BTreeMap<Account, Option<Testimony>> = owed
        .iter()
        .map(|account| (*account, Some(testimony(*account))))
        .collect();
    let rotation_by = |account: Account| rotation_of(drive, space, account, leavers.clone());
    // She makes no key she is excluded from, and nobody excludes
    // her without Identity's statement.
    let leaver = *owed.first().ok_or("nobody owed")?;
    let (hers, rotation) = (rotation_by(leaver), rotation_by(living));
    match ruler.append(drive, &hers) {
        Err(drive::Refused::Gone { account }) if account == leaver => {}
        verdict => {
            return Err(format!(
                "the deleted person's own exclusion answered {verdict:?}"
            ));
        }
    }
    let bare = rotation_of(
        drive,
        space,
        living,
        owed.iter().map(|account| (*account, None)).collect(),
    );
    match ruler.append(drive, &bare) {
        Err(drive::Refused::Bare { account }) if account == leaver => {}
        verdict => {
            return Err(format!(
                "an exclusion without Identity's statement answered {verdict:?}"
            ));
        }
    }
    Ok(rotation)
}

/// Every sequence of four standing events.
fn sequences() -> Vec<[Told; 4]> {
    let events: Vec<Told> = PERSONS
        .into_iter()
        .flat_map(|person| {
            [
                Told::Deactivated(person),
                Told::Reactivated(person),
                Told::Deleted(person),
            ]
        })
        .collect();
    let mut sequences = Vec::new();
    for first in &events {
        for second in &events {
            for third in &events {
                for fourth in &events {
                    sequences.push([*first, *second, *third, *fourth]);
                }
            }
        }
    }
    sequences
}

/// Each live space's log folded again, by Identity's statements as the
/// drive was told them: every entry counted -- a deleted person's earlier
/// ones among them -- and the server's tree, of the class it was opened
/// with.
fn refolded_by_position(
    drive: &Drive,
    opened: &Drive,
    logs: &BTreeMap<Space, Vec<Entry>>,
) -> Result<(), String> {
    for space in drive.spaces() {
        let (Some(tree), Some(first)) = (drive.tree(space), opened.tree(space)) else {
            continue;
        };
        let log = logs.get(&space).map_or(&[][..], Vec::as_slice);
        let folded = Tree::fold(
            space,
            first.class(),
            first.members().clone(),
            &drive.statements(),
            log,
        );
        if !folded.uncounted.is_empty() || folded.tree != *tree || tree.class() != first.class() {
            return Err(format!(
                "space {space}'s log folds to another tree, leaving {:?} uncounted",
                folded.uncounted
            ));
        }
    }
    Ok(())
}

/// `sequence` run against `ruler`, each step held to the oracle, each
/// space's log folded again, then every erasing space erased: how many
/// steps, or the first rule broken.
fn standings_run(sequence: &[Told; 4], ruler: Ruler) -> Result<usize, String> {
    let mut drive = opened();
    let start = drive.clone();
    let mut logs = BTreeMap::new();
    let mut standings: BTreeMap<Account, Standing> = BTreeMap::new();
    for (step, told) in sequence.iter().enumerate() {
        let since = Moment(1_000 + u64::try_from(step).expect("a short sequence"));
        let before = drive.clone();
        let told_back = ruler.tell(&mut drive, *told, since);
        standing_held(&before, *told, &told_back, &drive, &standings, since)?;
        if told_back.is_ok() {
            let (person, standing) = match *told {
                Told::Deactivated(person) => (person, Standing::Deactivated),
                Told::Reactivated(person) => (person, Standing::Active),
                Told::Deleted(person) => (person, Standing::Deleted { since }),
            };
            standings.insert(person, standing);
        }
        if PERSONS.iter().any(|person| {
            drive.standing(*person) != standings.get(person).copied().unwrap_or(Standing::Active)
        }) {
            return Err(format!(
                "the drive's standings are not the ones told after {told:?}"
            ));
        }
        appends_held(&mut drive, ruler, step, &mut logs)?;
    }
    refolded_by_position(&drive, &start, &logs)?;
    for space in drive.spaces().collect::<Vec<_>>() {
        let erasing = matches!(drive.state(space), Some(State::Erasing { .. }));
        match (erasing, drive.erased(space)) {
            (true, Ok(())) => {
                if drive.tree(space).is_some() || drive.state(space) != Some(State::Erased) {
                    return Err(format!("space {space} keeps a tree once erased"));
                }
                if drive.erased(space) != Err(drive::Refused::Live { space }) {
                    return Err(format!("space {space} was erased twice"));
                }
                let reopened = drive.open(space, Class::Shared, BTreeMap::new());
                if reopened != Err(drive::Refused::Opened { space }) {
                    return Err(format!("space {space} opened again after its erasure"));
                }
            }
            (false, Err(drive::Refused::Live { space: live })) if live == space => {}
            (_, verdict) => return Err(format!("space {space}'s erasure answered {verdict:?}")),
        }
    }
    Ok(sequence.len())
}

/// Verifies: REQ-DRIVE-14, REQ-DRIVE-15, REQ-DRIVE-16. Technique: state-transition, exhaustive. Oracle: specification, invariant.
#[test]
fn every_sequence_of_standings_does_to_the_spaces_what_the_members_ask() {
    let sequences = sequences();
    assert_eq!(sequences.len(), 9 * 9 * 9 * 9);
    match atomos_testkit_simulation::explore(&sequences, &[], |sequence| {
        standings_run(sequence, Ruler::Sound)
    }) {
        Ok(explored) => assert_eq!(
            explored.ran,
            atomos_testkit_simulation::explored(sequences.len(), &[]).len()
        ),
        Err((index, why)) => panic!("sequence {index}, {:?}: {why}", sequences[index]),
    }
}

/// The first rule `ruler` breaks in `sequence`.
fn ruler_breaks(sequence: [Told; 4], ruler: Ruler) -> String {
    let cases = [sequence];
    match atomos_testkit_simulation::first_failure(&cases, |sequence| {
        standings_run(sequence, ruler)
    }) {
        Err((_, why)) => why,
        Ok(_) => panic!("{ruler:?} broke no rule"),
    }
}

/// Verifies: REQ-DRIVE-14. Technique: fault-injection. Oracle: specification.
#[test]
fn a_deactivation_that_rotates_fails_the_oracle() {
    let [first, ..] = PERSONS;
    let sequence = [Told::Deactivated(first); 4];
    assert_eq!(standings_run(&sequence, Ruler::Sound), Ok(4));
    let why = ruler_breaks(sequence, Ruler::DeactivationRotates);
    assert!(
        why.starts_with("a deactivation or reactivation changed a space"),
        "{why}"
    );
}

/// Verifies: REQ-DRIVE-16. Technique: fault-injection. Oracle: specification.
#[test]
fn a_space_erased_while_a_deactivated_member_remains_fails_the_oracle() {
    let [first, second, _] = PERSONS;
    let sequence = [
        Told::Deactivated(second),
        Told::Deleted(first),
        Told::Reactivated(second),
        Told::Reactivated(second),
    ];
    assert_eq!(standings_run(&sequence, Ruler::Sound), Ok(4));
    let why = ruler_breaks(sequence, Ruler::DeactivatedCountsAsGone);
    assert!(why.starts_with("a deletion did not do to a space"), "{why}");
}

/// Verifies: REQ-DRIVE-16. Technique: fault-injection. Oracle: specification.
#[test]
fn an_entry_taken_in_an_erasing_space_fails_the_oracle() {
    let [first, ..] = PERSONS;
    let sequence = [
        Told::Deleted(first),
        Told::Deleted(first),
        Told::Deleted(first),
        Told::Deleted(first),
    ];
    assert_eq!(standings_run(&sequence, Ruler::Sound), Ok(4));
    let why = ruler_breaks(sequence, Ruler::ErasingTakes);
    assert!(why.starts_with("an erasing space answered Ok"), "{why}");
}

/// Verifies: REQ-DRIVE-15, REQ-DRIVE-16. Technique: decision-table. Oracle: specification.
#[test]
fn a_deleted_person_founds_nothing_and_an_unknown_space_takes_nothing() {
    let mut drive = opened();
    let [first, second, third] = PERSONS;
    assert_eq!(
        drive
            .delete(third, Moment(1), testimony(third))
            .map(|events| events.len()),
        Ok(2)
    );
    assert_eq!(
        drive.standing(third),
        Standing::Deleted { since: Moment(1) }
    );
    assert_eq!(
        drive.deleted(),
        &BTreeMap::from([(third, testimony(third))])
    );
    assert_eq!(
        drive.open(
            Space(99),
            Class::Shared,
            BTreeMap::from([(third, Role::Manage)])
        ),
        Err(drive::Refused::Gone { account: third })
    );
    assert_eq!(
        drive.reactivate(third),
        Err(drive::Refused::Gone { account: third })
    );
    assert_eq!(
        drive.deactivate(third),
        Err(drive::Refused::Gone { account: third })
    );
    let entry = folder_by(&drive, SHARED_BY_TWO, first, 7);
    let mut elsewhere = entry.clone();
    elsewhere.space = Space(99);
    assert_eq!(
        drive.append(&elsewhere),
        Err(drive::Refused::Unknown { space: Space(99) })
    );
    assert_eq!(
        drive.erased(Space(99)),
        Err(drive::Refused::Unknown { space: Space(99) })
    );
    assert_eq!(drive.state(Space(99)), None);
    assert_eq!(drive.owed(Space(99)), BTreeSet::new());
    assert_eq!(drive.owed(PROJECT), BTreeSet::from([third]));
    assert_eq!(
        drive.open(Space(98), Class::Project, BTreeMap::new()),
        Err(drive::Refused::Unfounded { space: Space(98) })
    );
    // The project owes the third's exclusion: a rotation that excludes
    // nobody is refused; the shared space, which she is not in, takes on.
    let mut partial = folder_by(&drive, PROJECT, second, 8);
    partial.generation = Generation(1);
    partial.body = Body::Rotate {
        excluded: BTreeMap::new(),
        parts: 0,
        digests: BTreeMap::new(),
    };
    assert_eq!(
        drive.append(&partial),
        Err(drive::Refused::Owed {
            accounts: vec![third]
        })
    );
    assert_eq!(drive.append(&entry).map(|_| ()), Ok(()));
    let mut fold_refused = folder_by(&drive, SHARED_BY_TWO, first, 7);
    fold_refused.generation = Generation(5);
    assert!(matches!(
        drive.append(&fold_refused),
        Err(drive::Refused::Fold(_))
    ));
}

/// Verifies: REQ-DRIVE-17. Technique: decision-table. Oracle: specification.
#[test]
fn a_space_is_mounted_only_where_its_author_is_a_member_and_it_lives() {
    let mut drive = opened();
    let [first, second, third] = PERSONS;
    let mount = |drive: &Drive, account: Account, target: Space| {
        let mut entry = folder_by(drive, personal(account), account, 40);
        entry.body = Body::Mount {
            node: Node(40),
            parent: Based {
                node: Node::ROOT,
                base: Version(0),
            },
            name: name(40),
            target,
        };
        entry
    };
    for (account, target) in [
        (third, SHARED_BY_TWO),
        (first, personal(second)),
        (first, Space(99)),
    ] {
        assert_eq!(
            drive.append(&mount(&drive, account, target)),
            Err(drive::Refused::Target { target })
        );
    }
    assert_eq!(
        drive.append(&mount(&drive, first, SHARED_BY_TWO)),
        Ok(Version(1))
    );
    assert_eq!(drive.append(&mount(&drive, third, PROJECT)), Ok(Version(1)));
    for person in [first, second] {
        drive
            .delete(person, Moment(5), testimony(person))
            .expect("deleted");
    }
    assert_eq!(
        drive.state(SHARED_BY_TWO),
        Some(State::Erasing { since: Moment(5) })
    );
    // The first is a member of the shared space still, which erases.
    assert_eq!(
        drive.append(&mount(&drive, first, SHARED_BY_TWO)),
        Err(drive::Refused::Target {
            target: SHARED_BY_TWO
        })
    );
    // Erased, it keeps nothing; the last person's deletion leaves the
    // project and her own space erasing, and the erased space as it was.
    drive.erased(SHARED_BY_TWO).expect("erasing, so erased");
    assert_eq!(
        drive.delete(third, Moment(6), testimony(third)),
        Ok(vec![
            Event::SpaceErasing {
                space: personal(third),
                since: Moment(6)
            },
            Event::SpaceErasing {
                space: PROJECT,
                since: Moment(6)
            },
        ])
    );
    assert_eq!(
        (drive.state(SHARED_BY_TWO), drive.tree(SHARED_BY_TWO)),
        (Some(State::Erased), None)
    );
}

/// Verifies: REQ-DRIVE-10, REQ-DRIVE-15. Technique: decision-table. Oracle: specification.
#[test]
fn the_server_takes_no_entry_of_a_deleted_person_nor_gives_her_a_role_nor_excludes_her_bare() {
    // Technique: decision table of who appends what after deletions: a
    // role for a deleted person who was never a member, her own exclusion
    // and entry, an exclusion without Identity's statement, one of two
    // exclusions owed, and its parts; oracle: drivemodel-interdiff1.md
    // finding 2 -- the server's own word, whatever the tree has counted.
    let mut drive = opened();
    let [first, second, third] = PERSONS;
    let co_manager = Entry {
        body: Body::Member {
            account: second,
            role: Role::Manage,
        },
        ..folder_by(&drive, PROJECT, first, 1)
    };
    drive.append(&co_manager).expect("a second manager");
    for node in [30, 31] {
        let folder = folder_by(&drive, PROJECT, first, node);
        drive.append(&folder).expect("a folder");
    }
    drive
        .delete(third, Moment(1), testimony(third))
        .expect("deleted");
    // Never a member of the shared space, she is given no role there.
    let grant = Entry {
        body: Body::Member {
            account: third,
            role: Role::Write,
        },
        ..folder_by(&drive, SHARED_BY_TWO, first, 1)
    };
    assert_eq!(
        drive.append(&grant),
        Err(drive::Refused::Gone { account: third })
    );
    drive
        .delete(second, Moment(2), testimony(second))
        .expect("deleted");
    assert_eq!(drive.owed(PROJECT), BTreeSet::from([second, third]));
    // The co-manager's own exclusion, bare, and an entry of hers.
    let hers = rotation_of(&drive, PROJECT, second, BTreeMap::from([(second, None)]));
    let entry = folder_by(&drive, SHARED_BY_TWO, second, 9);
    for refused in [hers, entry] {
        assert_eq!(
            drive.append(&refused),
            Err(drive::Refused::Gone { account: second })
        );
    }
    let bare = rotation_of(
        &drive,
        PROJECT,
        first,
        BTreeMap::from([(second, None), (third, Some(testimony(third)))]),
    );
    assert_eq!(
        drive.append(&bare),
        Err(drive::Refused::Bare { account: second })
    );
    // One of the two owed, in two parts; the parts are taken though the
    // other exclusion is still owed.
    let one = rotation_of(
        &drive,
        PROJECT,
        first,
        BTreeMap::from([(second, Some(testimony(second)))]),
    );
    let length = one.statement().expect("a statement").bytes().len();
    let parts = one.parted(length - 1).expect("in parts");
    assert_eq!(parts.len(), 2);
    for part in &parts {
        assert!(drive.append(part).is_ok(), "{part:?}");
    }
    assert_eq!(drive.owed(PROJECT), BTreeSet::from([third]));
    let tree = drive.tree(PROJECT).expect("a tree");
    assert_eq!((tree.awaited(), tree.generation()), (0, Generation(1)));
    assert_eq!(
        drive.append(&folder_by(&drive, PROJECT, first, 32)),
        Err(drive::Refused::Owed {
            accounts: vec![third]
        })
    );
    let rest = rotation_of(
        &drive,
        PROJECT,
        first,
        BTreeMap::from([(third, Some(testimony(third)))]),
    );
    assert!(drive.append(&rest).is_ok());
    assert_eq!(drive.owed(PROJECT), BTreeSet::new());
}
