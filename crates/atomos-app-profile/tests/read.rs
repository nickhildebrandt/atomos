// SPDX-License-Identifier: Apache-2.0

//! The one reader of an app profile, over the partitions of what a file can
//! be: the profile the build writes, read back; a first line that names no
//! app profile; a section or key nobody knows, or missing; a key of a
//! section whose keys are still to come; a section of another shape; an ID
//! that is no app's, or another app's -- each refusal said whole, at its
//! place; the spellings YAML has for the same profile, read alike; and a
//! profile had from an image's root, a missing one among them.

use atomos_app_id::AppId;
use atomos_app_profile::{AppProfile, DIRECTORY, Kind, Unloaded, load, read};

/// The Clocks' ID, which every case reads its profile for.
const CLOCKS: &str = "de.ts13.atomos.Clocks";

/// Where the Clocks' profile is, as every refusal names it.
const PLACE: &str = "/usr/share/atomos/app-profiles/de.ts13.atomos.Clocks.yaml";

/// The app `id` is.
fn app(id: &str) -> AppId {
    id.parse().expect("an app's ID")
}

/// The Clocks' profile with every section at the closed end.
fn closed() -> AppProfile {
    AppProfile::new(app(CLOCKS))
}

/// What reading `text` for the Clocks refuses, said whole.
fn refused(text: &str) -> String {
    atomos_error::said(&read(text, &app(CLOCKS)).expect_err("refused"))
}

/// Verifies: REQ-PERM-273. Technique: partition. Oracle: specification.
///
/// The profile the build writes for an app, every section at the closed
/// end, is its header, the app's ID and three empty sections, and reads
/// back as the profile it was written from.
#[test]
fn the_profile_the_build_writes_reads_back_as_the_app_s_with_every_section_closed() {
    let written = closed().text();
    assert_eq!(
        written,
        "# atomos-app-profile\napp: de.ts13.atomos.Clocks\nbus: {}\nconfinement: {}\nnetwork: {}\n"
    );
    assert_eq!(read(&written, &app(CLOCKS)), Ok(closed()));
    assert_eq!(closed().place(), PLACE);
}

/// Verifies: REQ-PERM-270. Technique: partition. Oracle: specification.
///
/// A profile is had from an image's root at its app's place: none there is
/// said as no profile of that app; a directory there, as a profile that
/// cannot be read, with the system's word; the one the build writes, read;
/// and another app's, refused as the reader refuses it.
#[test]
fn a_profile_is_had_from_its_app_s_place_and_a_missing_one_is_said_so() {
    let root = tempfile::tempdir().expect("an image's root");
    let laid = root.path().join(PLACE.trim_start_matches('/'));
    let absent = load(root.path(), &app(CLOCKS)).expect_err("none laid");
    assert!(matches!(absent, Unloaded::Absent { .. }), "{absent:?}");
    assert_eq!(
        atomos_error::said(&absent),
        format!(
            "{PLACE}: no profile of the app {CLOCKS} is laid there: an app runs by its own \
             profile alone, which the image lays for every app it carries"
        )
    );
    std::fs::create_dir_all(&laid).expect("a directory at the place");
    let unreadable = load(root.path(), &app(CLOCKS)).expect_err("a directory");
    assert!(
        matches!(unreadable, Unloaded::Unreadable { .. }),
        "{unreadable:?}"
    );
    let said = atomos_error::said(&unreadable);
    assert!(
        said.starts_with(&format!("{PLACE}: the app profile cannot be read: ")),
        "{said}"
    );
    std::fs::remove_dir(&laid).expect("the directory removed");
    assert!(laid.starts_with(root.path().join(DIRECTORY.trim_start_matches('/'))));
    std::fs::write(&laid, closed().text()).expect("the profile laid");
    assert_eq!(
        load(root.path(), &app(CLOCKS)).expect("the Clocks'"),
        closed()
    );
    std::fs::write(
        &laid,
        AppProfile::new(app("de.ts13.atomos.Calculator")).text(),
    )
    .expect("another app's laid");
    match load(root.path(), &app(CLOCKS)) {
        Err(Unloaded::Refused(refusal)) => assert_eq!(
            refusal.why,
            Kind::OtherApp {
                written: app("de.ts13.atomos.Calculator"),
                asked: app(CLOCKS)
            }
        ),
        other => panic!("{other:?}"),
    }
}

/// Verifies: REQ-PERM-271. Technique: partition. Oracle: specification.
///
/// A text whose first line is not the format's name alone is refused at
/// line 1, whatever follows: none at all, a profile without its header, a
/// header with more after it, another format's name, and a blank line
/// before the header.
#[test]
fn a_first_line_other_than_the_format_s_name_is_refused_at_line_one() {
    let body = "app: de.ts13.atomos.Clocks\nbus: {}\nconfinement: {}\nnetwork: {}\n";
    for text in [
        String::new(),
        body.to_owned(),
        format!("# atomos-app-profile 1\n{body}"),
        format!("# atomos-cache\n{body}"),
        format!("\n# atomos-app-profile\n{body}"),
    ] {
        let refusal = read(&text, &app(CLOCKS)).expect_err("refused");
        assert_eq!(
            (
                refusal.place.as_str(),
                refusal.at.line(),
                refusal.at.column()
            ),
            (PLACE, 1, 1),
            "{text:?}"
        );
        assert_eq!(refusal.why, Kind::Unnamed);
        assert_eq!(
            atomos_error::said(&refusal),
            format!(
                "{PLACE}: line 1, column 1: the first line of an app profile is \
                 `# atomos-app-profile` alone, which names its format"
            )
        );
    }
}

/// Verifies: REQ-PERM-271. Technique: partition. Oracle: specification.
///
/// A section or a key nobody knows, a section missing and a key written
/// twice are refused at their line and column (decision 0082: nothing
/// unknown is read past).
#[test]
fn a_section_or_key_nobody_knows_or_a_missing_one_is_refused_at_its_place() {
    for (text, said) in [
        (
            "# atomos-app-profile\napp: de.ts13.atomos.Clocks\nbus: {}\nconfinement: {}\n\
             network: {}\nsandbox: {}\n",
            "line 6, column 1: expected one of app, bus, confinement, network here, and found \
             an unknown field",
        ),
        (
            "# atomos-app-profile\nversion: 1\napp: de.ts13.atomos.Clocks\nbus: {}\n\
             confinement: {}\nnetwork: {}\n",
            "line 2, column 1: expected one of app, bus, confinement, network here, and found \
             an unknown field",
        ),
        (
            "# atomos-app-profile\napp: de.ts13.atomos.Clocks\nbus: {}\nconfinement: {}\n",
            "line 2, column 1: missing field `network`",
        ),
        (
            "# atomos-app-profile\napp: de.ts13.atomos.Clocks\nbus: {}\nbus: {}\n\
             confinement: {}\nnetwork: {}\n",
            "line 4, column 1: a key is written twice in one table, first on line 3",
        ),
    ] {
        assert_eq!(refused(text), format!("{PLACE}: {said}"), "{text:?}");
    }
}

/// Verifies: REQ-PERM-271. Technique: partition. Oracle: specification.
///
/// A key in a section whose keys are still to come is refused at the key,
/// naming the roadmap row that brings the section's keys -- each of the
/// three sections, a key of those its row brings among them, and a key in
/// brackets.
#[test]
fn a_key_of_a_section_whose_keys_are_still_to_come_is_refused_naming_its_row() {
    for (sections, said) in [
        (
            "bus:\n  own: de.ts13.atomos.Clocks\nconfinement: {}\nnetwork: {}\n",
            "line 4, column 3: an app profile's `bus` section takes no key yet: it holds none \
             until roadmap M22.37 brings its keys, `own`, `call` and `see`",
        ),
        (
            "bus: {}\nconfinement: {devices: [render]}\nnetwork: {}\n",
            "line 4, column 15: an app profile's `confinement` section takes no key yet: it holds \
             none until roadmap M22.3 brings its keys, `program`, `view`, `devices`, `audio`, \
             `capture`, `helpers`, `kind`, `user_namespaces` and `system_calls`",
        ),
        (
            "bus: {}\nconfinement: {}\nnetwork:\n  internet: The weather is fetched\n",
            "line 6, column 3: an app profile's `network` section takes no key yet: it holds none \
             until roadmap M22.157 brings its keys, what the app declares it reaches of the \
             network -- never the local network, which the person grants (decision 0274)",
        ),
    ] {
        let text = format!("# atomos-app-profile\napp: {CLOCKS}\n{sections}");
        assert_eq!(refused(&text), format!("{PLACE}: {said}"), "{text:?}");
    }
}

/// Verifies: REQ-PERM-271. Technique: partition. Oracle: specification
/// (D-20261225-0413-6: a refusal says what is taken, never what was read).
///
/// A key in a section whose keys are still to come is refused without what
/// was written there: a key holding a marker, in each of the three
/// sections, is refused at its place with no part of the marker in the
/// refusal.
#[test]
fn a_key_of_a_section_whose_keys_are_still_to_come_is_refused_without_the_key_read() {
    const MARKER: &str = "written-by-the-author-7f3c";
    for section in ["bus", "confinement", "network"] {
        let sections = ["bus", "confinement", "network"]
            .map(|each| {
                if each == section {
                    format!("{each}:\n  {MARKER}: x\n")
                } else {
                    format!("{each}: {{}}\n")
                }
            })
            .concat();
        let text = format!("# atomos-app-profile\napp: {CLOCKS}\n{sections}");
        let said = refused(&text);
        assert!(
            said.contains(&format!(
                "an app profile's `{section}` section takes no key yet"
            )),
            "{said}"
        );
        assert!(!said.contains(MARKER), "{said}");
    }
}

/// Verifies: REQ-PERM-271. Technique: partition. Oracle: specification.
///
/// A section of another shape than a table -- a list, a word, a number --
/// and a text that is no YAML atomos reads are refused at their place.
#[test]
fn a_section_of_another_shape_or_a_text_that_is_no_yaml_is_refused_at_its_place() {
    for (sections, said) in [
        (
            "bus: [own]\nconfinement: {}\nnetwork: {}\n",
            "line 3, column 6: expected `key: value` lines here, and found a list",
        ),
        (
            "bus: {}\nconfinement: none\nnetwork: {}\n",
            "line 4, column 14: expected `key: value` lines here, and found text",
        ),
        (
            "bus: {}\nconfinement: {}\nnetwork: 3\n",
            "line 5, column 10: expected `key: value` lines here, and found a number",
        ),
        (
            "bus: {}\nconfinement: {}\nnetwork: {\n",
            "line 5, column 10: a `{` that is never closed",
        ),
    ] {
        let text = format!("# atomos-app-profile\napp: {CLOCKS}\n{sections}");
        assert_eq!(refused(&text), format!("{PLACE}: {said}"), "{text:?}");
    }
}

/// Verifies: REQ-PERM-270. Technique: partition. Oracle: specification.
///
/// A profile is read for one app and is that app's alone: another app's
/// profile is refused naming both IDs, and an `app` that is no app's ID --
/// one element, an element beginning with a digit, a character no ID holds
/// -- is refused at the ID, saying what an ID is.
#[test]
fn a_profile_is_read_for_its_own_app_alone() {
    let text = AppProfile::new(app("de.ts13.atomos.Calculator")).text();
    let refusal = read(&text, &app(CLOCKS)).expect_err("another app's");
    assert_eq!(
        refusal.why,
        Kind::OtherApp {
            written: app("de.ts13.atomos.Calculator"),
            asked: app(CLOCKS)
        }
    );
    assert_eq!(
        atomos_error::said(&refusal),
        format!(
            "{PLACE}: line 2, column 6: the profile is of the app de.ts13.atomos.Calculator, and \
             was read for the app {CLOCKS}: a profile is its own app's alone, the app its desktop \
             entry, its name on the bus and its unit name"
        )
    );
    for id in ["Clocks", "de.13ts.atomos.Clocks", "de.ts13.atomos.Clocks!"] {
        let text = format!(
            "# atomos-app-profile\napp: \"{id}\"\nbus: {{}}\nconfinement: {{}}\nnetwork: {{}}\n"
        );
        let refusal = read(&text, &app(CLOCKS)).expect_err("no app's ID");
        assert!(matches!(refusal.why, Kind::NoAppId(_)), "{refusal:?}");
        assert_eq!(
            atomos_error::said(&refusal),
            format!(
                "{PLACE}: line 2, column 6: {id:?} is no app's ID: two or more elements of ASCII \
                 letters, digits, `_` and `-`, separated by `.`, none empty and none beginning \
                 with a digit, and every name of its unit 255 bytes at most"
            )
        );
    }
}

/// Verifies: REQ-PERM-273. Technique: metamorphic. Oracle: relation.
///
/// What YAML says the same way within atomos's subset reads to the same
/// profile as the build's form: the keys in another order, the ID in
/// single or double quotes, comments and blank lines, an empty section
/// written as nothing, `null` or `~`, and the whole table in braces.
#[test]
fn the_spellings_of_one_profile_read_alike() {
    for text in [
        "network: {}\nconfinement: {}\nbus: {}\napp: de.ts13.atomos.Clocks\n",
        "app: 'de.ts13.atomos.Clocks'\nbus: {}\nconfinement: {}\nnetwork: {}\n",
        "app: \"de.ts13.atomos.Clocks\"\nbus: {}\nconfinement: {}\nnetwork: {}\n",
        "# The Clocks.\n\napp: de.ts13.atomos.Clocks # its ID\nbus: {}\n\nconfinement: {}\n\
         network: {}\n\n",
        "app: de.ts13.atomos.Clocks\nbus:\nconfinement: null\nnetwork: ~\n",
        "{app: de.ts13.atomos.Clocks, bus: {}, confinement: {}, network: {}}\n",
        "app: de.ts13.atomos.Clocks\nbus: {\n  }\nconfinement: {}\nnetwork: {}",
    ] {
        let text = format!("# atomos-app-profile\n{text}");
        assert_eq!(read(&text, &app(CLOCKS)), Ok(closed()), "{text:?}");
    }
}

/// Verifies: REQ-PERM-273. Technique: partition. Oracle: approved.
///
/// One app's profile, as the build writes it and as the reader reads it
/// back, held to its golden file: what the image carries for the Clocks.
#[test]
fn the_clocks_profile_is_written_and_read_as_its_golden_file_holds() {
    let written = closed().text();
    let read_back = read(&written, &app(CLOCKS)).expect("read");
    let shown = format!("== {PLACE}\n{written}== read back\n{read_back:#?}\n");
    let golden = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/app-profile/clocks.txt");
    atomos_testkit::golden::held(golden, shown);
}
