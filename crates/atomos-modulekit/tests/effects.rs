// SPDX-License-Identifier: Apache-2.0

//! What a step declares it reads and writes, and what a tree says was read
//! (Q-106).

use atomos_modulekit::effects::{Place, PlaceTrie, Places};
use atomos_modulekit::rootfs::{Looked, Rootfs};
use atomos_modulekit::step::Step;
use proptest::prelude::*;

fn these(places: &[Place]) -> Places {
    places.iter().cloned().fold(Places::nothing(), Places::and)
}

#[test]
fn a_place_is_one_path_or_a_directory_with_everything_below_it() {
    let hostname = Place::path("/etc/hostname");
    assert_eq!(
        hostname,
        Place::path("etc/hostname/"),
        "slashes either side are the same path"
    );
    assert!(hostname.holds("etc/hostname"));
    assert!(!hostname.holds("etc/hostname.old"));

    let etc = Place::under("/etc/");
    assert!(etc.holds("etc"));
    assert!(etc.holds("etc/ssh/sshd_config"));
    assert!(
        !etc.holds("etcetera"),
        "a name that starts the same is not inside it"
    );
    assert!(
        Place::under("").holds("usr/bin/env"),
        "the root holds everything"
    );
}

#[test]
fn two_places_meet_where_they_share_a_path() {
    let cases = [
        (Place::path("etc/a"), Place::path("etc/a"), true),
        (Place::path("etc/a"), Place::path("etc/b"), false),
        (Place::path("etc/a"), Place::under("etc"), true),
        (Place::under("etc"), Place::path("etcetera"), false),
        (Place::under("etc"), Place::under("etc/ssh"), true),
        (Place::under("home/ada"), Place::under("home/grace"), false),
    ];
    for (one, two, meet) in cases {
        assert_eq!(one.meets(&two), meet, "{one} and {two}");
        assert_eq!(
            two.meets(&one),
            meet,
            "{two} and {one}, the other way round"
        );
    }
}

#[test]
fn everything_meets_whatever_is_something_and_nothing_meets_nothing() {
    let motd = these(&[Place::path("etc/motd")]);
    assert!(Places::Everything.meets(&motd));
    assert!(motd.meets(&Places::Everything));
    assert!(Places::Everything.meets(&Places::Everything));
    assert!(!Places::Everything.meets(&Places::nothing()));
    assert!(!Places::nothing().meets(&Places::Everything));
    assert!(!motd.meets(&these(&[Place::path("etc/issue")])));
    assert_eq!(
        Places::Everything.and(Place::path("etc/motd")),
        Places::Everything,
        "everything with one more place is still everything"
    );
}

#[test]
fn where_two_declarations_meet_is_said_as_a_path() {
    let ssh = these(&[Place::path("etc/hostname"), Place::under("home/ada/.ssh")]);
    let home = these(&[Place::under("home/ada")]);
    assert_eq!(ssh.where_it_meets(&home), "/home/ada/.ssh/…");
    assert_eq!(ssh.where_it_meets(&Places::Everything), "/etc/hostname");
    assert_eq!(Places::Everything.where_it_meets(&home), "/home/ada/…");
    assert_eq!(
        Places::Everything.where_it_meets(&Places::Everything),
        "anywhere"
    );
    assert_eq!(ssh.where_it_meets(&these(&[Place::path("usr")])), "");
}

#[test]
fn a_write_covers_the_directories_on_the_way_to_it() {
    let keys = these(&[Place::path("home/ada/.ssh/authorized_keys")]);
    assert!(keys.covers("home/ada/.ssh/authorized_keys"));
    assert!(keys.covers("home/ada/.ssh"), "made on the way");
    assert!(keys.covers("home"), "and above that");
    assert!(!keys.covers(""), "but not the root");
    assert!(!keys.covers("home/grace"));
    assert!(Places::Everything.covers("anything/at/all"));
    assert!(Places::Everything.holds("anything/at/all"));
    assert!(!Places::nothing().holds("etc"));
}

#[test]
fn a_step_that_declares_nothing_touches_everything_and_one_that_declares_says_exactly_that() {
    let silent = Step::new(
        atomos_modulekit::module::ModuleId::new("m"),
        "do it",
        atomos_modulekit::limit::Limit::minutes(1),
    );
    assert_eq!(silent.read_set(), &Places::Everything);
    assert_eq!(silent.write_set(), &Places::Everything);

    let file = Step::new(
        atomos_modulekit::module::ModuleId::new("m"),
        "write it",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .reads_nothing()
    .writes(Place::path("etc/one"))
    .writes(Place::path("etc/two"));
    assert_eq!(file.read_set(), &Places::nothing());
    assert_eq!(
        file.write_set(),
        &these(&[Place::path("etc/one"), Place::path("etc/two")])
    );

    let program = Step::new(
        atomos_modulekit::module::ModuleId::new("m"),
        "install it",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .reads(Place::path("etc/passwd"))
    .writes_anything()
    .bounded(atomos_modulekit::room::Room::mebibytes(32, 512))
    .bounded(atomos_modulekit::room::Room::mebibytes(64, 1024));
    assert_eq!(program.read_set(), &these(&[Place::path("etc/passwd")]));
    assert_eq!(program.write_set(), &Places::Everything);
    // A step that runs a program says how much it may write (Q-308), the
    // last it said deciding; a step that says nothing runs none.
    assert_eq!(
        program.room,
        Some(atomos_modulekit::room::Room::mebibytes(64, 1024))
    );
    assert_eq!(silent.room, None);
    assert_eq!(file.room, None);
    // What a step touches decides where it runs, not what it does: the key
    // is the same either way.
    assert_eq!(
        file.canonical(),
        Step::new(
            atomos_modulekit::module::ModuleId::new("m"),
            "write it",
            atomos_modulekit::limit::Limit::minutes(1)
        )
        .canonical()
    );
}

#[test]
fn a_tree_remembers_what_was_read_through_it_until_it_is_asked() {
    let mut tree = Rootfs::new();
    let record = tree.recorded();
    tree.write("/etc/hostname", b"gw\n", 0o644)
        .expect("written");
    tree.link("/etc/through", "/etc").expect("linked");
    // What a step is given.
    record
        .take_changes(&mut tree)
        .expect("in its record's custody");
    record
        .take_looked_at(&mut tree)
        .expect("in its record's custody");

    assert_eq!(tree.read("/etc/hostname"), Some(&b"gw\n"[..]));
    assert!(!tree.exists("/etc/missing"));
    assert!(
        tree.entry("/etc/through/hostname").is_none(),
        "not followed"
    );
    tree.write("/etc/motd", b"hi\n", 0o644).expect("written");
    assert!(tree.exists("/etc/motd"));
    let looked = record
        .take_looked_at(&mut tree)
        .expect("in its record's custody");
    assert!(!looked.everything);
    assert_eq!(
        looked.paths.into_iter().collect::<Vec<_>>(),
        ["etc/hostname", "etc/missing"],
        "what was asked for and is reachable, whether or not it is there -- and not what the \
         step wrote itself and read back"
    );

    let _ = tree.entries().len();
    assert!(
        record
            .take_looked_at(&mut tree)
            .expect("in its record's custody")
            .everything
    );
    assert_eq!(
        record
            .take_looked_at(&mut tree)
            .expect("in its record's custody"),
        Looked::default(),
        "and forgotten once asked"
    );
}

#[test]
fn a_directory_encloses_what_is_inside_it_and_not_itself() {
    let ssh = Place::under("home/ada/.ssh");
    assert!(ssh.encloses(&Place::path("home/ada/.ssh/config")));
    assert!(Place::path("home/ada").encloses(&ssh));
    assert!(!ssh.encloses(&Place::under("home/ada/.ssh")), "not itself");
    assert!(
        !ssh.encloses(&Place::path("home/ada/.sshd")),
        "nor a name it starts"
    );

    let these = Places::nothing()
        .and(Place::path("etc/motd"))
        .and(ssh.clone());
    let config = Places::nothing().and(Place::path("home/ada/.ssh/config"));
    assert_eq!(these.enclosing(&config), Some(&ssh));
    assert_eq!(config.enclosing(&these), None);
    assert_eq!(
        these.enclosing(&Places::Everything),
        None,
        "anywhere is no directory"
    );
    assert_eq!(Places::Everything.enclosing(&these), None);
}

/// What `ask` finds, in order.
fn found_by(ask: impl FnOnce(&mut Vec<usize>)) -> Vec<usize> {
    let mut found = Vec::new();
    ask(&mut found);
    found.sort_unstable();
    found
}

/// Verifies: REQ-BUILD-114.
#[test]
fn a_trie_of_places_finds_those_above_at_and_below_a_path_by_its_names() {
    let entered = [
        Place::under("etc"),
        Place::path("etc/ssh"),
        Place::under("etc/ssh/keys"),
        Place::path("etc/ssh/keys/one"),
        Place::path("etc.d"),
        Place::under(""),
        Place::path("home/ada"),
    ];
    let mut trie = PlaceTrie::default();
    for (at, place) in entered.iter().enumerate() {
        trie.insert(place, at);
    }
    // A path is held by itself and by every directory above it, the root
    // among them; a name that begins another's is not it.
    assert_eq!(found_by(|f| trie.holding("etc/ssh", f)), [0, 1, 5]);
    assert_eq!(found_by(|f| trie.holding("etc.d", f)), [4, 5]);
    assert_eq!(
        found_by(|f| trie.holding("usr/lib/os-release", f)),
        [5],
        "where nothing was entered, the directories above it alone"
    );
    assert_eq!(
        found_by(|f| trie.holding("", f)),
        [5],
        "the root, by itself"
    );
    // A directory meets the directories above it and every place at or
    // below it -- the paths above it it does not.
    assert_eq!(
        found_by(|f| trie.meeting(&Place::under("etc/ssh"), f)),
        [0, 1, 2, 3, 5]
    );
    assert_eq!(
        found_by(|f| trie.meeting(&Place::path("etc/ssh/keys/one"), f)),
        [0, 2, 3, 5]
    );
    assert_eq!(
        found_by(|f| trie.meeting(&Place::under("home/grace"), f)),
        [5],
        "a directory nothing was entered at or below"
    );
    assert_eq!(
        found_by(|f| trie.meeting(&Place::under(""), f)),
        [0, 1, 2, 3, 4, 5, 6]
    );
    // What encloses a place is every place above it, path or directory,
    // and not the place itself.
    assert_eq!(
        found_by(|f| trie.enclosing(&Place::path("etc/ssh/keys/one"), f)),
        [0, 1, 2, 5]
    );
    assert_eq!(found_by(|f| trie.enclosing(&Place::under("etc"), f)), [5]);
    assert_eq!(
        found_by(|f| trie.enclosing(&Place::under(""), f)),
        Vec::<usize>::new()
    );
}

/// A path over a few names, as deep as three, the root among them; names
/// that begin one another (`etc`, `etc.d`), so that one is never taken
/// for the other.
fn any_path() -> impl Strategy<Value = String> {
    proptest::collection::vec(prop_oneof![Just("etc"), Just("etc.d"), Just("ssh")], 0..4)
        .prop_map(|names| names.join("/"))
}

/// A path, or a directory and everything below it.
fn any_place() -> impl Strategy<Value = Place> {
    (any_path(), any::<bool>()).prop_map(|(path, under)| {
        if under {
            Place::under(path)
        } else {
            Place::path(path)
        }
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-114. Technique: property over generated
    /// places, differential. Oracle: every place entered asked by itself,
    /// [`Place::meets`], [`Place::holds`] and [`Place::encloses`] -- each
    /// value found as many times as its place answers yes, once.
    #[test]
    fn a_trie_of_places_finds_what_asking_every_place_finds(
        entered in proptest::collection::vec(any_place(), 0..12),
        asked in any_place(),
    ) {
        let mut trie = PlaceTrie::default();
        for (at, place) in entered.iter().enumerate() {
            trie.insert(place, at);
        }
        let every = |answers: &dyn Fn(&Place) -> bool| -> Vec<usize> {
            entered
                .iter()
                .enumerate()
                .filter(|(_, place)| answers(place))
                .map(|(at, _)| at)
                .collect()
        };
        let (Place::Path(path) | Place::Under(path)) = &asked;
        prop_assert_eq!(found_by(|f| trie.meeting(&asked, f)), every(&|place| place.meets(&asked)));
        prop_assert_eq!(found_by(|f| trie.holding(path, f)), every(&|place| place.holds(path)));
        prop_assert_eq!(
            found_by(|f| trie.enclosing(&asked, f)),
            every(&|place| place.encloses(&asked))
        );
    }
}
