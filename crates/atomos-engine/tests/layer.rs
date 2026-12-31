// SPDX-License-Identifier: Apache-2.0

//! What a step did, written down and read back.
//!
//! The property is that a layer is a *change*: applying it to the image the
//! step started from produces the image the step ended with, including the
//! parts that are hardest to express — a path that is gone, a link that
//! replaced a file, an attribute on a binary.

use std::collections::{BTreeMap, BTreeSet};

use atomos_engine::layer;
use atomos_modulekit::base::{Fixed, Laid, RecipeBase};
use atomos_modulekit::packages::{Built, Implied};
use atomos_modulekit::rootfs::{Content, Entry, Owner, Record, Rootfs, UnitGrant};
use atomos_objects::{RecipeName, RecipeVersion};

/// An image with something already in it, as a laid root would be.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn before() -> Rootfs {
    Rootfs::seeded(
        [
            ("etc".to_owned(), Entry::directory(0o755)),
            ("etc/hostname".to_owned(), Entry::file("debian\n", 0o644)),
            ("etc/motd".to_owned(), Entry::file("old\n", 0o644)),
            (
                "etc/localtime".to_owned(),
                Entry {
                    content: Content::Symlink("/usr/share/zoneinfo/Etc/UTC".to_owned()),
                    mode: 0o777,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            ),
        ]
        .into(),
    )
    .expect("a tree the image can hold")
}

/// Everything one step did, applied to a second copy of the same image.
fn round_trip(step: impl FnOnce(&mut Rootfs)) -> (Rootfs, Rootfs) {
    let (worked, restored, _) = recorded_round_trip(step);
    (worked, restored)
}

/// As [`round_trip`], with the record the restored tree's custody began
/// with before its layer was applied: what takes the notes the layer
/// brought back.
fn recorded_round_trip(step: impl FnOnce(&mut Rootfs)) -> (Rootfs, Rootfs, Record) {
    let mut worked = before();
    let worked_record = worked.recorded();
    step(&mut worked);
    let changed = worked_record
        .take_changes(&mut worked)
        .expect("in its record's custody");
    let bytes = layer::encode(&worked, &changed, &changed);

    let mut restored = before();
    let restored_record = restored.recorded();
    layer::apply(&mut restored, &bytes).expect("a layer this version wrote");
    (worked, restored, restored_record)
}

/// A package atomos built, as a module notes one.
fn noted_package() -> Built {
    Built {
        name: "atomos-openzfs".to_owned(),
        version: "1:2.4.5".to_owned(),
        architecture: "amd64".to_owned(),
        sha256: "ab".repeat(32),
        source: "https://example.org/zfs-2.4.5.tar.gz".to_owned(),
    }
}

/// A directory laying a package made below a link that names nothing, as
/// the laying notes one.
fn noted_directory() -> Implied {
    Implied {
        package: "dash".to_owned(),
        member: "bin/sh".to_owned(),
        link: "bin".to_owned(),
        target: "usr/bin".to_owned(),
        directory: "usr/bin".to_owned(),
    }
}

/// A base laid from the line's recipes, as a lay notes one: two recipes,
/// an account and the group of its name.
fn noted_base() -> Laid {
    let name = |text: &str| RecipeName::read(text).expect("a recipe's name");
    let version = |text: &str| RecipeVersion::read(text).expect("a recipe's version");
    let fixed = || Fixed {
        id: 0,
        recipe: name("base-files"),
        version: version("13.8_1"),
        file: "/usr/lib/sysusers.d/basic.conf".to_owned(),
    };
    Laid::Recipes(RecipeBase {
        recipes: [
            (name("base-files"), version("13.8_1")),
            (name("systemd"), version("v263")),
        ]
        .into(),
        accounts: [("root".to_owned(), fixed())].into(),
        groups: [("root".to_owned(), fixed())].into(),
    })
}

fn same(worked: &Rootfs, restored: &Rootfs) {
    assert_eq!(
        worked.entries(),
        restored.entries(),
        "the image a layer restores is the image the step produced"
    );
}

#[test]
fn a_file_a_step_wrote_is_in_the_layer() {
    let (worked, restored) = round_trip(|image| {
        image
            .write("/etc/hostname", b"gw01\n", 0o644)
            .expect("written");
    });
    assert_eq!(restored.read("/etc/hostname").expect("read"), b"gw01\n");
    same(&worked, &restored);
}

#[test]
fn a_path_a_step_removed_is_gone_after_the_layer() {
    // The thing a tar has no word for, and the reason this is not a tar.
    let (worked, restored) = round_trip(|image| {
        image.remove("/etc/motd").expect("removed");
    });
    assert!(!restored.exists("/etc/motd"));
    same(&worked, &restored);
}

#[test]
fn what_the_module_did_itself_is_said_again_when_its_layer_is_applied() {
    // Of what a step changed, what its module wrote or removed itself rather
    // than through a program it ran: kept in the layer and answered by it --
    // a removal as much as a file written.
    let mut worked = before();
    let worked_record = worked.recorded();
    worked
        .write("/etc/hostname", b"gw01\n", 0o644)
        .expect("written");
    worked.remove("/etc/motd").expect("removed");
    worked
        .write("/etc/issue", b"by a program\n", 0o644)
        .expect("written");
    let changed = worked_record
        .take_changes(&mut worked)
        .expect("in its record's custody");
    // As the image names them.
    let by_module: BTreeSet<String> = changed
        .iter()
        .filter(|path| path.ends_with("hostname") || path.ends_with("motd"))
        .cloned()
        .collect();
    assert_eq!(by_module.len(), 2, "{changed:?}");
    let bytes = layer::encode(&worked, &changed, &by_module);
    let mut restored = before();
    let said = layer::apply(&mut restored, &bytes).expect("a layer this version wrote");
    assert_eq!(said, by_module);
    same(&worked, &restored);
}

#[test]
fn the_packages_a_step_noted_are_noted_again_when_its_layer_is_applied() {
    // Beside the tree, not in it: a step from the cache names its built
    // packages to the record as the step that ran did, in the same order.
    let other = Built {
        name: "atomos-other".to_owned(),
        ..noted_package()
    };
    let mut worked = before();
    let worked_record = worked.recorded();
    worked.note_built(noted_package());
    worked.note_built(other.clone());
    let changed = worked_record
        .take_changes(&mut worked)
        .expect("in its record's custody");
    let bytes = layer::encode(&worked, &changed, &changed);
    let mut restored = before();
    let restored_record = restored.recorded();
    layer::apply(&mut restored, &bytes).expect("a layer this version wrote");
    assert_eq!(restored.built(), [noted_package(), other.clone()]);
    assert_eq!(
        restored_record
            .take_built(&mut restored)
            .expect("in its record's custody"),
        worked.built()
    );
    assert_eq!(restored.built(), [], "taken, and then forgotten");
    assert!(
        !restored
            .entries()
            .keys()
            .any(|path| path.contains("atomos")),
        "nothing of them is in the tree"
    );
}

/// Requirement: how a step laid the image's base is noted again when its
/// layer is applied, so that a build whose root step came from the cache
/// holds its accounts to the base that step laid (the review of
/// recipeaccounts, finding 3). Technique: round trip, over each way a step
/// lays a base and none. Oracle: the note before encoding.
#[test]
fn the_base_a_step_noted_is_noted_again_when_its_layer_is_applied() {
    for base in [None, Some(Laid::Debian), Some(noted_base())] {
        let (worked, mut restored, record) = recorded_round_trip(|image| {
            if let Some(base) = base.clone() {
                image.note_base(base);
            }
        });
        assert_eq!(restored.base(), worked.base());
        assert_eq!(record.take_base(&mut restored), Ok(base));
        assert_eq!(restored.base(), None, "taken, and then forgotten");
    }
}

/// A layer whose notes are none but how the base was laid, which `base`
/// spells, and whose paths are none.
fn based(base: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"atomos-layer\n");
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(base);
    out
}

/// One length-prefixed field, as a layer writes it.
fn spelled(text: &str) -> Vec<u8> {
    let mut out = (text.len() as u64).to_le_bytes().to_vec();
    out.extend_from_slice(text.as_bytes());
    out
}

/// Requirement: a layer that notes a base no lay writes -- a kind of base
/// this version does not know, a recipe outside the line's grammar -- is
/// refused, never read as some base (the review of recipeaccounts, finding
/// 3). Technique: error guessing, one breaker for each. Oracle: the
/// refusal said.
#[test]
fn a_base_no_lay_notes_is_refused() {
    let recipes = |name: &str, version: &str| {
        let mut out = vec![2];
        out.extend_from_slice(&1u64.to_le_bytes());
        out.extend(spelled(name));
        out.extend(spelled(version));
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out
    };
    for (base, said) in [
        (
            vec![3],
            "not a layer: it does not begin with \"atomos-layer\"",
        ),
        (
            recipes("Systemd", "263"),
            "a layer that notes a base laid from a recipe's name that is none: it is not \
             lower-case letters, digits and single hyphens, beginning with a letter and ending \
             in none of -, at most 64 characters",
        ),
        (
            recipes("systemd", "1:263"),
            "a layer that notes a base laid from a recipe's version that is none: it is not \
             ASCII letters, digits and . _ + ~ -, beginning with a letter or a digit, at most 128 \
             characters",
        ),
    ] {
        let mut image = Rootfs::new();
        assert_eq!(
            layer::apply(&mut image, &based(&base)).map_err(|error| error.to_string()),
            Err(said.to_owned())
        );
        assert_eq!(image.base(), None);
    }
    let mut image = Rootfs::new();
    layer::apply(&mut image, &based(&recipes("systemd", "263"))).expect("a base the line lays");
    assert!(matches!(image.base(), Some(Laid::Recipes(_))));
}

/// Verifies: REQ-ENGINE-7. Technique: round trip. Oracle: the noted
/// directories before encoding.
#[test]
fn the_directories_a_step_made_below_a_link_are_noted_again_when_its_layer_is_applied() {
    // Beside the tree, as the built packages are: a root step from the cache
    // says each directory it made for a link that names nothing as the step
    // that ran did, in the same order.
    let other = Implied {
        member: "bin/dash".to_owned(),
        ..noted_directory()
    };
    let (worked, mut restored, record) = recorded_round_trip(|image| {
        image.note_implied(noted_directory());
        image.note_implied(other.clone());
    });
    assert_eq!(restored.implied(), [noted_directory(), other.clone()]);
    assert_eq!(
        record.take_implied(&mut restored).as_deref(),
        Ok(worked.implied())
    );
    assert_eq!(restored.implied(), [], "taken, and then forgotten");
    assert!(
        !restored
            .entries()
            .keys()
            .any(|path| path.starts_with("usr")),
        "nothing of them is in the tree"
    );
}

/// Requirement: archreview-r16 R16-5 -- a step from the cache leaves the
/// image's record of units as the step that ran left it: what the unit
/// builder placed is the builder's again, and what something else changed
/// after it placed it is not. Technique: state transition over a step that
/// places a unit and a link, writes beside them, and has the sandbox
/// change one of its own placings. Oracle: the worked image's record
/// ([`Rootfs::placed_units`]), which applying the layer reproduces.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_the_unit_builder_placed_is_its_record_again_when_its_layer_is_applied() {
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of a layer's record of units places as the unit builder places \
                  (ci/owners.tsv)"
    )]
    let granted = UnitGrant::issue();
    let (worked, restored) = round_trip(|image| {
        image
            .place_unit(
                "/etc/systemd/system/thing.service",
                Entry::file("[Service]\n", 0o644),
                granted,
            )
            .expect("placed");
        image
            .place_unit(
                "/etc/systemd/system/multi-user.target.wants/thing.service",
                Entry::symlink("../thing.service"),
                granted,
            )
            .expect("placed");
        image
            .place_unit(
                "/etc/systemd/system/other.service",
                Entry::file("[Service]\n", 0o644),
                granted,
            )
            .expect("placed");
        image
            .undergo(
                &[],
                vec![(
                    "etc/systemd/system/other.service".to_owned(),
                    Entry::file("[Service]\nUser=root\n", 0o644),
                )],
            )
            .expect("changed by the sandbox");
        image.write("/etc/motd", b"new\n", 0o644).expect("written");
    });
    same(&worked, &restored);
    let placed: Vec<&str> = restored.placed_units().keys().map(String::as_str).collect();
    assert_eq!(
        placed,
        [
            "etc/systemd/system/multi-user.target.wants/thing.service",
            "etc/systemd/system/thing.service"
        ]
    );
    assert_eq!(restored.placed_units(), worked.placed_units());
}

/// Requirement: archreview-r16 R16-5 -- a layer says the unit builder
/// placed only a file or a link in systemd's directories: a mark on a path
/// taken away, on a directory, or on a file outside them is no layer this
/// version wrote, refused before anything is put back. Technique: error
/// guessing over forged layers. Oracle: the layer's format (a placed entry
/// is a file or a link, kept, in systemd's directories) and
/// [`layer::apply`]'s contract, which changes nothing for a layer it does
/// not read.
#[test]
fn a_layer_marking_as_placed_what_no_builder_places_is_refused_and_changes_nothing() {
    const PLACED: u8 = 0x40;
    const FILE: u8 = 1;
    const DIRECTORY: u8 = 2;
    let owned = {
        let mut tail = Vec::new();
        tail.extend_from_slice(&0o644u32.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        tail.extend_from_slice(&0u32.to_le_bytes());
        tail
    };
    let mut file = owned.clone();
    file.extend_from_slice(&1u64.to_le_bytes());
    file.push(b'x');
    file.extend_from_slice(&0u64.to_le_bytes());
    let mut directory = owned;
    directory.extend_from_slice(&0u64.to_le_bytes());
    for (path, kind, tail) in [
        (&b"etc/systemd/system/x.service"[..], PLACED, &[][..]),
        (
            b"etc/systemd/system/x.service.d",
            PLACED | DIRECTORY,
            &directory,
        ),
        (b"etc/thing", PLACED | FILE, &file),
    ] {
        let mut image = before();
        let refused = layer::apply(&mut image, &forged(path, kind, tail))
            .expect_err("no placing of the builder's");
        assert!(
            matches!(&refused, layer::Error::Unusable { why, .. }
                if why.contains("no file or link in systemd's directories")),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(image.changes().is_empty(), "nothing put back");
        assert!(image.placed_units().is_empty());
    }
}

/// Requirement: archreview-r16 R16-5 -- a step from the cache that took
/// back what the unit builder placed takes it back again, as the builder
/// did, where nothing else may. Technique: state transition -- placed by
/// one step, taken away by the next, the second's layer applied over the
/// first's state. Oracle: the worked image, and the record without it.
#[test]
fn what_the_unit_builder_took_back_is_taken_back_again_when_its_layer_is_applied() {
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of a layer's record of units places and takes back as the unit builder \
                  does (ci/owners.tsv)"
    )]
    let granted = UnitGrant::issue();
    let link = "/etc/systemd/system/multi-user.target.wants/thing.service";
    let placed = |image: &mut Rootfs| {
        image
            .place_unit(link, Entry::symlink("../thing.service"), granted)
            .expect("placed");
        image.recorded()
    };
    let mut worked = before();
    let worked_record = placed(&mut worked);
    worked.remove_unit(link, granted).expect("taken back");
    let changed = worked_record
        .take_changes(&mut worked)
        .expect("in its record's custody");
    let bytes = layer::encode(&worked, &changed, &changed);
    let mut restored = before();
    placed(&mut restored);
    layer::apply(&mut restored, &bytes).expect("a layer this version wrote");
    same(&worked, &restored);
    assert!(restored.placed_units().is_empty());
}

/// Requirement: archreview-r16 R16-5 (its review's fix round) -- a step
/// from the cache that took away what a package laid in systemd's
/// directories -- a link its script made, which the package facility took
/// back, a unit dpkg took away -- takes it away again, though no module's
/// removal reaches there. Technique: state transition -- laid by a package,
/// taken away by the next step, its layer applied over the first state; a
/// package's unit file, which the builder's grant does not take, taken by
/// the step's programs. Oracle: the worked image.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn what_a_step_took_away_of_a_package_s_in_systemd_s_directories_goes_again() {
    #[expect(
        clippy::disallowed_methods,
        reason = "a test of a layer's record of units takes back as the unit builder \
                  does (ci/owners.tsv)"
    )]
    let granted = UnitGrant::issue();
    let link = "etc/systemd/system/multi-user.target.wants/thing.service";
    let unit = "usr/lib/systemd/system/gone.service";
    let laid = |image: &mut Rootfs| {
        image
            .undergo(
                &[],
                vec![
                    (
                        link.to_owned(),
                        Entry::symlink("/usr/lib/systemd/system/thing.service"),
                    ),
                    (unit.to_owned(), Entry::file("[Service]\n", 0o644)),
                ],
            )
            .expect("laid as a package lays it");
        image.recorded()
    };
    let mut worked = before();
    let worked_record = laid(&mut worked);
    worked
        .remove_unit(&format!("/{link}"), granted)
        .expect("a script's link, taken back");
    worked
        .undergo(&[unit.to_owned()], Vec::new())
        .expect("dpkg took the package away");
    let changed = worked_record
        .take_changes(&mut worked)
        .expect("in its record's custody");
    let bytes = layer::encode(&worked, &changed, &changed);
    let mut restored = before();
    laid(&mut restored);
    layer::apply(&mut restored, &bytes).expect("a layer this version wrote");
    same(&worked, &restored);
    assert!(!restored.exists(&format!("/{link}")) && !restored.exists(&format!("/{unit}")));
}

#[test]
fn a_link_that_replaced_a_link_is_restored_over_it() {
    // The case that says why applying a layer is not the same as a module
    // writing: what is at the path is the link the step already wrote, and a
    // write would refuse to follow it.
    let (worked, restored) = round_trip(|image| {
        image
            .link("/etc/localtime", "/usr/share/zoneinfo/Europe/Berlin")
            .expect("linked");
    });
    assert_eq!(
        restored.entry("/etc/localtime").expect("the link").content,
        Content::Symlink("/usr/share/zoneinfo/Europe/Berlin".to_owned())
    );
    same(&worked, &restored);
}

#[test]
fn owners_modes_and_attributes_survive() {
    // The three things a build running unprivileged cannot put on a real file
    // and therefore the three a layer has to carry itself.
    let (worked, restored) = round_trip(|image| {
        image
            .put(
                "/usr/bin/ping",
                Entry::file("ELF", 0o4755)
                    .owned_by(Owner::user(1000, 50))
                    .with_xattr("security.capability", [1, 2, 3, 4]),
            )
            .expect("written");
    });

    let entry = restored.entry("/usr/bin/ping").expect("the file");
    assert_eq!(entry.mode, 0o4755);
    assert_eq!(entry.owner, Owner::user(1000, 50));
    assert_eq!(entry.xattrs["security.capability"], vec![1, 2, 3, 4]);
    same(&worked, &restored);
}

#[test]
fn a_directory_a_step_made_is_a_directory_afterwards() {
    let (worked, restored) = round_trip(|image| {
        image
            .directory("/home/ada", 0o700, Owner::user(1000, 1000))
            .expect("made");
    });
    let entry = restored.entry("/home/ada").expect("the directory");
    assert_eq!(entry.content, Content::Directory);
    assert_eq!(entry.owner, Owner::user(1000, 1000));
    same(&worked, &restored);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_hard_link_is_restored_as_a_hard_link() {
    let (worked, restored) = round_trip(|image| {
        image
            .restore(
                "/usr/bin/sh",
                Entry {
                    content: Content::HardLink("usr/bin/dash".to_owned()),
                    mode: 0o755,
                    owner: Owner::ROOT,
                    xattrs: BTreeMap::new(),
                },
            )
            .expect("written");
    });
    assert_eq!(
        restored.entry("/usr/bin/sh").expect("the link").content,
        Content::HardLink("usr/bin/dash".to_owned())
    );
    same(&worked, &restored);
}

#[test]
fn a_step_that_changed_nothing_has_a_layer_that_changes_nothing() {
    // Which is not the same as no layer: a step with an empty result is a step
    // that does not have to run again.
    let (worked, restored) = round_trip(|_| {});
    same(&worked, &restored);
    assert_eq!(restored.entries(), before().entries());
}

#[test]
fn the_same_change_is_the_same_bytes() {
    // §13, one level down: a cache whose entries differed run by run would
    // store the same result under one key twice and never say why.
    let encode = || {
        let mut image = before();
        let record = image.recorded();
        image
            .write("/etc/hostname", b"gw01\n", 0o644)
            .expect("written");
        image
            .put(
                "/etc/thing",
                Entry::file("x", 0o600).with_xattr("user.a", [1]),
            )
            .expect("written");
        let changed = record
            .take_changes(&mut image)
            .expect("in its record's custody");
        layer::encode(&image, &changed, &changed)
    };
    assert_eq!(encode(), encode());
    // It begins with the format's name alone, no number of a form (Q-535).
    assert_eq!(&encode()[..13], b"atomos-layer\n");
}

// --- what is refused ---------------------------------------------------

#[test]
fn a_layer_with_another_magic_is_foreign_even_when_the_rest_is_whole() {
    // Every other part of it reads: only the first word says it is not this
    // format. What another program's file looks like.
    let mut image = before();
    let record = image.recorded();
    image
        .write("/etc/hostname", b"gw01\n", 0o644)
        .expect("written");
    let changed = record
        .take_changes(&mut image)
        .expect("in its record's custody");
    let mut bytes = layer::encode(&image, &changed, &BTreeSet::new());
    let whole = bytes.clone();
    bytes[0] ^= 0x20;
    let mut untouched = before();
    assert!(
        matches!(
            layer::apply(&mut untouched, &bytes),
            Err(layer::Error::Foreign)
        ),
        "another first word is not this format"
    );
    assert_eq!(
        layer::apply(&mut before(), &bytes)
            .map(|_| ())
            .map_err(|error| error.to_string()),
        Err("not a layer: it does not begin with \"atomos-layer\"".to_owned())
    );
    assert_eq!(
        untouched.entries(),
        before().entries(),
        "and nothing was put back"
    );
    layer::apply(&mut untouched, &whole).expect("the same bytes with the magic are a layer");
}

#[test]
fn something_that_is_not_a_layer_is_refused_rather_than_decoded() {
    let mut image = before();
    for bytes in [
        &b""[..],
        b"atomos",
        b"atomos-layers\0\0\0\0\0\0\0\0",
        b"not a layer at all",
    ] {
        assert!(
            layer::apply(&mut image, bytes).is_err(),
            "{:?} should not decode",
            String::from_utf8_lossy(bytes)
        );
    }
}

#[test]
fn a_layer_that_stops_in_the_middle_is_refused() {
    // Every prefix of a real layer, because a truncated one that decoded into
    // *something* would be an image missing part of a step with nothing to
    // say so.
    let mut image = before();
    let record = image.recorded();
    image
        .put(
            "/etc/thing",
            Entry::file("contents", 0o600).with_xattr("user.a", [1, 2]),
        )
        .expect("written");
    image.note_built(noted_package());
    image.note_implied(noted_directory());
    image.note_base(noted_base());
    let changed = record
        .take_changes(&mut image)
        .expect("in its record's custody");
    let whole = layer::encode(&image, &changed, &changed);
    // A layer whose paths are cut off whole, after its notes, is a layer of
    // a step that changed nothing: the one prefix that reads.
    let mut only_noted = Rootfs::new();
    only_noted.note_built(noted_package());
    only_noted.note_implied(noted_directory());
    only_noted.note_base(noted_base());
    let notes = layer::encode(&only_noted, &BTreeSet::new(), &BTreeSet::new()).len();

    for length in (9..whole.len()).filter(|length| *length != notes) {
        let mut restored = before();
        assert!(
            layer::apply(&mut restored, &whole[..length]).is_err(),
            "{length} bytes of a {} byte layer decoded",
            whole.len()
        );
    }
}

/// A forged layer: a path, a kind, and whatever follows it.
fn forged(path: &[u8], kind: u8, tail: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"atomos-layer\n");
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    // No base laid.
    out.push(0);
    out.extend_from_slice(&(path.len() as u64).to_le_bytes());
    out.extend_from_slice(path);
    out.push(kind);
    out.extend_from_slice(tail);
    out
}

#[test]
fn a_layer_naming_something_that_is_not_a_kind_of_thing_is_refused() {
    // Nothing writes one. A version that learns a fifth kind of entry would,
    // and this version has to say so rather than guess which of the four it
    // meant.
    let mut tail = Vec::new();
    tail.extend_from_slice(&0o644u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());

    let mut image = before();
    let Err(error) = layer::apply(&mut image, &forged(b"etc/thing", 99, &tail)) else {
        panic!("a kind this version does not know is not a kind");
    };
    assert!(
        error.to_string().contains("not a layer"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_length_larger_than_the_layer_is_refused_rather_than_allocated_for() {
    // A count is a promise about how much follows. Believing one that says
    // four gigabytes would end the build rather than miss.
    let mut tail = Vec::new();
    tail.extend_from_slice(&0o644u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&0u32.to_le_bytes());
    tail.extend_from_slice(&(4u64 << 30).to_le_bytes());

    let mut image = before();
    let Err(error) = layer::apply(&mut image, &forged(b"etc/thing", 1, &tail)) else {
        panic!("a file that claims four gigabytes in a hundred bytes is not a file");
    };
    assert!(
        error.to_string().contains("ends in the middle"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_layer_naming_a_path_an_image_cannot_hold_is_refused() {
    // Nothing this project writes produces one; a file somebody put in the
    // cache directory by hand would.
    let mut forged = Vec::new();
    forged.extend_from_slice(b"atomos-layer\n");
    forged.extend_from_slice(&0u64.to_le_bytes());
    forged.extend_from_slice(&0u64.to_le_bytes());
    // No base laid.
    forged.push(0);
    let path = b"../outside";
    forged.extend_from_slice(&(path.len() as u64).to_le_bytes());
    forged.extend_from_slice(path);
    forged.push(2); // a directory
    forged.extend_from_slice(&0o755u32.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u32.to_le_bytes());
    forged.extend_from_slice(&0u64.to_le_bytes());

    let mut image = before();
    let Err(error) = layer::apply(&mut image, &forged) else {
        panic!("a layer cannot name a path outside the image");
    };
    assert!(
        error.to_string().contains("outside"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_note_no_record_could_name_a_package_by_is_refused() {
    // Nothing this project writes produces one; a file somebody put in the
    // cache directory by hand would, and the record would then name a
    // package by it.
    let noted = |built: &Built| {
        let mut image = Rootfs::new();
        image.note_built(built.clone());
        layer::encode(&image, &BTreeSet::new(), &BTreeSet::new())
    };
    for (bad, why) in [
        (
            Built {
                sha256: "ab".repeat(31),
                ..noted_package()
            },
            "no SHA-256",
        ),
        (
            Built {
                sha256: "AB".repeat(32),
                ..noted_package()
            },
            "no SHA-256",
        ),
        (
            Built {
                sha256: "g0".repeat(32),
                ..noted_package()
            },
            "no SHA-256",
        ),
        (
            Built {
                name: String::new(),
                ..noted_package()
            },
            "a field left empty",
        ),
        (
            Built {
                version: String::new(),
                ..noted_package()
            },
            "a field left empty",
        ),
        (
            Built {
                architecture: String::new(),
                ..noted_package()
            },
            "a field left empty",
        ),
        (
            Built {
                source: String::new(),
                ..noted_package()
            },
            "a field left empty",
        ),
    ] {
        let mut image = before();
        let Err(error) = layer::apply(&mut image, &noted(&bad)) else {
            panic!("{bad:?} names no package the record could");
        };
        assert!(
            error.to_string().contains(why),
            "{bad:?}: {}",
            atomos_error::said(&error)
        );
        assert_eq!(image.built(), [], "nothing noted");
    }
    let mut image = before();
    layer::apply(&mut image, &noted(&noted_package())).expect("a note that names it");
    assert_eq!(image.built(), [noted_package()]);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_mode_past_the_permission_bits_is_refused_when_the_tree_is_packed() {
    // Every way a mode enters a tree holds it to the twelve permission bits;
    // one past them is a damaged layer, and packed it would have been written
    // into an inode whose type the kernel ORs in.
    let mut entries = BTreeMap::new();
    entries.insert(
        "etc/odd".to_owned(),
        Entry {
            content: Content::File(b"x".to_vec()),
            mode: 0o100_644,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        },
    );
    let tree = Rootfs::seeded(entries).expect("a tree the image can hold");
    let Err(error) = atomos_engine::bootstrap::tree(&tree, atomos_config::debian::RELEASED.at)
    else {
        panic!("a mode with a file type in it is not a mode");
    };
    assert!(
        error.to_string().contains("/etc/odd has mode 100644"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
)]
fn a_layer_is_exactly_as_long_as_was_worked_out_before_it_was_written() {
    // Worked out first so that a few hundred megabytes are written into one
    // buffer of the right size: a file, a link, a directory, an attribute and
    // a removal each count, and a length that is short by one would grow the
    // buffer after all.
    let mut image = before();
    let record = image.recorded();
    image
        .put(
            "/usr/bin/ping",
            Entry::file("ELF", 0o755).with_xattr("security.capability", [1, 2, 3, 4]),
        )
        .expect("written");
    image.link("/etc/alias", "/etc/hostname").expect("linked");
    image
        .restore(
            "/etc/hostname.again",
            Entry {
                content: Content::HardLink("/etc/hostname".to_owned()),
                ..Entry::file("", 0o644)
            },
        )
        .expect("restored");
    image.remove("/etc/motd").expect("removed");
    image.note_built(noted_package());
    image.note_implied(noted_directory());
    let changed = record
        .take_changes(&mut image)
        .expect("in its record's custody");

    let written = layer::encode(&image, &changed, &changed);
    assert_eq!(layer::encoded_len(&image, &changed), written.len());
    assert_eq!(written.capacity(), written.len(), "never grown on the way");
}

/// A writer that takes nothing, as a full disk does.
struct Full;

impl std::io::Write for Full {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("no space left"))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A reader that fails, as a disk with a bad sector does.
struct Unreadable;

impl std::io::Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        Err(std::io::Error::other("an input/output error"))
    }
}

#[test]
fn a_layer_written_as_it_goes_is_the_layer_encoded_whole() {
    // What the sandbox writes onto its result file, against what the cache
    // keeps: one encoding, two places it goes.
    let (worked, _) = round_trip(|image| {
        image
            .put("/etc/motd", Entry::file("new\n", 0o644))
            .expect("written");
    });
    let changed: BTreeSet<String> = worked.entries().keys().cloned().collect();
    let mut written = Vec::new();
    layer::write(&mut written, &worked, &changed, &changed).expect("into memory");
    assert_eq!(written, layer::encode(&worked, &changed, &changed));
}

#[test]
fn a_writer_that_refuses_is_said_rather_than_a_layer_cut_short() {
    // Larger than the buffer, so the refusal comes while writing; and small,
    // so it comes when the buffer is emptied at the end.
    for size in [4 << 20, 16] {
        let mut image = before();
        let record = image.recorded();
        image
            .put("/usr/lib/big", Entry::file(vec![7u8; size], 0o644))
            .expect("written");
        let changed = record
            .take_changes(&mut image)
            .expect("in its record's custody");
        let error = layer::write(Full, &image, &changed, &changed).expect_err("a full disk");
        assert!(
            error.to_string().contains("no space left"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_layer_that_cannot_be_read_is_not_mistaken_for_one_that_is_wrong() {
    // A disk that fails is not a layer from another version, nor one that
    // stops early: the build should say which.
    let Err(error) = layer::apply_from(&mut before(), Unreadable, 64) else {
        panic!("nothing could be read");
    };
    assert!(
        matches!(error, layer::Error::Unread(_)),
        "{}",
        atomos_error::said(&error)
    );

    // And bytes that end before the length they were given is a layer cut
    // off, wherever the reader stops.
    let (worked, _) = round_trip(|_| {});
    let changed: BTreeSet<String> = worked.entries().keys().cloned().collect();
    let bytes = layer::encode(&worked, &changed, &changed);
    let cut = &bytes[..bytes.len() - 3];
    let Err(error) = layer::apply_from(&mut before(), cut, bytes.len() as u64) else {
        panic!("three bytes short");
    };
    assert!(
        matches!(error, layer::Error::Truncated { .. }),
        "{}",
        atomos_error::said(&error)
    );

    // And in the middle of a file's contents, which are read as a run of
    // their own: what came short there is the same layer cut off.
    let mut image = Rootfs::new();
    let record = image.recorded();
    image
        .put("/zz", Entry::file("Z".repeat(1000), 0o644))
        .expect("written");
    let changed = record
        .take_changes(&mut image)
        .expect("in its record's custody");
    let bytes = layer::encode(&image, &changed, &changed);
    let cut = &bytes[..bytes.len() - 500];
    let Err(error) = layer::apply_from(&mut Rootfs::new(), cut, bytes.len() as u64) else {
        panic!("half a file short");
    };
    assert!(
        matches!(error, layer::Error::Truncated { .. }),
        "{}",
        atomos_error::said(&error)
    );
}

/// A layer of what `step` did to an image holding a few files and
/// systemd's directories, the paths `by_module` marked as its module's own.
#[expect(
    clippy::disallowed_methods,
    reason = "a test lays a tree as the package manager does, and places a unit as the unit builder does (ci/owners.tsv)"
)]
fn compared_layer(step: impl FnOnce(&mut Rootfs, UnitGrant), by_module: &[&str]) -> Vec<u8> {
    let mut image = Rootfs::seeded(
        [
            ("etc".to_owned(), Entry::directory(0o755)),
            ("etc/hostname".to_owned(), Entry::file("debian\n", 0o644)),
            ("etc/motd".to_owned(), Entry::file("old\n", 0o644)),
            ("etc/systemd".to_owned(), Entry::directory(0o755)),
            ("etc/systemd/system".to_owned(), Entry::directory(0o755)),
        ]
        .into(),
    )
    .expect("a tree the image can hold");
    let record = image.recorded();
    step(&mut image, UnitGrant::issue());
    let changed = record
        .take_changes(&mut image)
        .expect("in its record's custody");
    let by_module: BTreeSet<String> = changed
        .iter()
        .filter(|path| by_module.contains(&path.as_str()))
        .cloned()
        .collect();
    layer::encode(&image, &changed, &by_module)
}

/// Verifies: REQ-TEST-225. Technique: partition -- two layers of one step
/// that differ in each thing a layer says of a path, and in its notes;
/// alike; and one of them unreadable. Oracle: the layer's format, whose
/// every field the comparison of a run's steps names where it differs
/// (D-20261229-1656).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test changes a placed unit as the sandbox does (ci/owners.tsv)"
)]
fn two_layers_of_a_step_are_told_apart_by_each_thing_they_say_differently() {
    let one = compared_layer(
        |image, granted| {
            image.write("/etc/a", b"one\n", 0o644).expect("written");
            image.write("/etc/b", b"b\n", 0o644).expect("written");
            image.write("/etc/c", b"c\n", 0o644).expect("written");
            image
                .put(
                    "/etc/d",
                    Entry::file("d\n", 0o644).with_xattr("user.one", [1]),
                )
                .expect("written");
            image.write("/etc/e", b"e\n", 0o644).expect("written");
            image.write("/etc/g", b"g\n", 0o644).expect("written");
            image.remove("/etc/hostname").expect("removed");
            image.remove("/etc/motd").expect("removed");
            image
                .place_unit(
                    "/etc/systemd/system/x.service",
                    Entry::file("[Service]\n", 0o644),
                    granted,
                )
                .expect("placed");
            image.note_built(noted_package());
            image.note_implied(noted_directory());
        },
        &["etc/g"],
    );
    let other = compared_layer(
        |image, granted| {
            image.write("/etc/a", b"other\n", 0o644).expect("written");
            image.write("/etc/b", b"b\n", 0o600).expect("written");
            image
                .put(
                    "/etc/c",
                    Entry::file("c\n", 0o644).owned_by(Owner::user(1000, 1000)),
                )
                .expect("written");
            image
                .put(
                    "/etc/d",
                    Entry::file("d\n", 0o644).with_xattr("user.one", [2]),
                )
                .expect("written");
            image.write("/etc/f", b"f\n", 0o644).expect("written");
            image.write("/etc/g", b"g\n", 0o644).expect("written");
            image.remove("/etc/hostname").expect("removed");
            image.write("/etc/motd", b"old\n", 0o644).expect("written");
            // Placed, and then changed by the sandbox: no longer the unit
            // builder's.
            image
                .place_unit(
                    "/etc/systemd/system/x.service",
                    Entry::file("[Service]\n", 0o644),
                    granted,
                )
                .expect("placed");
            image
                .undergo(
                    &[],
                    vec![(
                        "etc/systemd/system/x.service".to_owned(),
                        Entry::file("[Service]\nUser=root\n", 0o644),
                    )],
                )
                .expect("changed by the sandbox");
        },
        &[],
    );
    assert_eq!(
        layer::differences(&one, &other),
        [
            "the packages atomos built that it notes",
            "the directories it made below a link",
            "/etc/a: what is at it",
            "/etc/b: its mode",
            "/etc/c: its owner",
            "/etc/d: its attributes",
            "/etc/e: changed by the first alone",
            "/etc/f: changed by the second alone",
            "/etc/g: whether its module wrote it",
            "/etc/motd: removed by one alone",
            "/etc/systemd/system/x.service: what is at it, whether the unit builder placed it",
        ]
    );
    assert_eq!(
        layer::differences(&one, &one),
        Vec::<String>::new(),
        "alike"
    );
    let [unread] = &layer::differences(b"atomos-layer", &one)[..] else {
        panic!("one line");
    };
    assert!(unread.starts_with("the first does not read: "), "{unread}");
    let [unread] = &layer::differences(&one, b"no layer")[..] else {
        panic!("one line");
    };
    assert!(
        unread.starts_with("the second does not read: not a layer"),
        "{unread}"
    );
}
