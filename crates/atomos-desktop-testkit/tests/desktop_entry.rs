// SPDX-License-Identifier: Apache-2.0

//! `atomos-desktop-entry` held to GLib, which GIO reads every desktop entry
//! and `mimeapps.list` with and launches every entry by (decision 0342):
//! GLib, which the harness links as the desktop's crates do (decision 0103)
//! and the leaf may not, is the oracle, every text read alike by both.
//!
//! - A key file: any text of the format's characters is read by
//!   [`keyfile::read`] exactly where `GKeyFile` loads it (with
//!   `G_KEY_FILE_KEEP_TRANSLATIONS`, every locale's keys kept), to the same
//!   groups, keys and values, each value decoded as a string and as a list
//!   alike or refused alike -- but where this reader is stricter, a NUL and
//!   a carriage return that ends no line, which the texts here hold none
//!   of.
//! - A value: written by [`keyfile::Value::from_glib_string`] byte for
//!   byte as GLib's own writer writes it.
//! - A command line: every one [`exec::read`] takes is launched by GLib
//!   with the same arguments -- its field codes filled into the line, each
//!   quoted (`expand_application_parameters`), and the line split by
//!   `g_shell_parse_argv`.

use std::ffi::OsString;
use std::path::Path;

use atomos_desktop_entry::exec::{self, Launch, Target};
use atomos_desktop_entry::keyfile::{self, KeyFile};
use gtk::glib;
use proptest::prelude::*;

/// A line of a key file, of the format's parts and, less often, of what
/// breaks them.
fn line() -> impl Strategy<Value = String> {
    let blanks = "[ \t\u{b}\u{c}]{0,2}";
    let value = "[ -~\u{e4}\t]{0,10}|([a-z;\\\\ ]|\\\\[snrt;\\\\])*";
    prop_oneof![
        3 => (blanks, "[A-Za-z0-9 -]{1,6}", "[ \t]{0,2}")
            .prop_map(|(before, name, after)| format!("{before}[{name}]{after}")),
        1 => (blanks, "[ -Z^-~\u{e4}\t\\[\\]]{0,6}", "[ \tx]{0,2}")
            .prop_map(|(before, name, after)| format!("{before}[{name}]{after}")),
        5 => (blanks, "[A-Za-z][A-Za-z0-9-]{0,5}", blanks, value).prop_map(
            |(before, key, around, value)| format!("{before}{key}{around}={around}{value}")
        ),
        2 => (blanks, "[A-Za-z0-9 =_.@\\[\\]#-]{0,6}", value)
            .prop_map(|(before, key, value)| format!("{before}{key}={value}")),
        2 => (blanks, "[a-z]{1,3}", "[a-z_@.-]{0,6}", value)
            .prop_map(|(before, key, locale, value)| format!("{before}{key}[{locale}]={value}")),
        1 => (blanks, "UTF-8|utf-8|Latin-1")
            .prop_map(|(before, value)| format!("{before}Encoding={value}")),
        2 => (blanks, "[ -~]{0,8}").prop_map(|(before, text)| format!("{before}#{text}")),
        1 => blanks.prop_map(String::from),
        1 => "[ -~]{0,8}".prop_map(String::from),
    ]
}

/// A key file's text: a group's header first, mostly, then lines, each
/// ended by a line feed, a carriage return and a line feed, or neither,
/// which runs it into the next.
fn text() -> impl Strategy<Value = String> {
    (
        prop_oneof![3 => Just("[Desktop Entry]\n"), 1 => Just("")],
        proptest::collection::vec(
            (
                line(),
                prop_oneof![4 => Just("\n"), 1 => Just("\r\n"), 1 => Just("")],
            ),
            0..12,
        ),
    )
        .prop_map(|(first, lines)| {
            let mut text = first.to_owned();
            for (line, end) in lines {
                text.push_str(&line);
                text.push_str(end);
            }
            text
        })
}

/// The value of `key`, its locale in brackets where it has one, as GLib
/// names it, in `group` of `file`: the last one given.
fn named<'a>(file: &'a KeyFile, group: &str, key: &str) -> Option<&'a keyfile::Value> {
    let (key, locale) = match key.split_once('[') {
        Some((key, locale)) => (key, locale.strip_suffix(']')),
        None => (key, None),
    };
    file.pairs()
        .filter(|(named, pair)| *named == group && pair.key() == key && pair.locale() == locale)
        .last()
        .map(|(_, pair)| pair.value())
}

/// The arguments GLib launches `line` with for `launch`: each field code
/// filled into the line as GLib fills it, files handed to a line with no
/// code for them appended as `%f` would be ("default to %f, as KDE does"),
/// then the line split as a shell splits it.
fn glib_launched(line: &str, launch: &Launch<'_>) -> Vec<OsString> {
    let quote = |text: &str| glib::shell_quote(text).to_string_lossy().into_owned();
    let paths = || -> Vec<String> {
        launch
            .targets
            .iter()
            .filter_map(|target| target.path.map(|path| quote(&path.to_string_lossy())))
            .collect()
    };
    let mut taken = false;
    let mut filled = String::new();
    let mut characters = line.chars();
    while let Some(character) = characters.next() {
        if character != '%' {
            filled.push(character);
            continue;
        }
        match characters.next() {
            Some('%') | None => filled.push('%'),
            Some('f' | 'F') => {
                taken = true;
                filled.push_str(&paths().join(" "));
            }
            Some('u' | 'U') => {
                taken = true;
                let urls: Vec<String> = launch
                    .targets
                    .iter()
                    .map(|target| quote(target.url))
                    .collect();
                filled.push_str(&urls.join(" "));
            }
            Some('i') => {
                if let Some(icon) = launch.icon {
                    filled.push_str("--icon ");
                    filled.push_str(&quote(icon));
                }
            }
            Some('c') => filled.push_str(&quote(launch.name)),
            Some('k') => {
                if let Some(location) = launch.location {
                    filled.push_str(&quote(location));
                }
            }
            Some(_) => {}
        }
    }
    if !taken && !launch.targets.is_empty() {
        filled.push(' ');
        filled.push_str(&paths().join(" "));
    }
    glib::shell_parse_argv(&filled)
        .unwrap_or_else(|error| panic!("GLib reads {filled:?}: {}", atomos_error::said(&error)))
}

/// A command line of the parts the specification gives and of what breaks
/// them.
fn command() -> impl Strategy<Value = String> {
    let word = prop_oneof![
        "[a-z/.=-]{1,5}",
        "\"([ a-z'~|&;*?#()<>\t\n]|\\\\[\"`$\\\\]|%%){0,5}\"",
        "%[fFuUickdDnNvm%]",
        "[a-z]{1,3}%[fuck%]",
        "[\"\\\\$`'%a-z ]{1,4}",
    ];
    (
        "[a-z/]{1,6}",
        proptest::collection::vec(proptest::collection::vec(word, 1..3), 0..5),
    )
        .prop_map(|(program, arguments)| {
            let mut line = program;
            for parts in arguments {
                line.push(' ');
                line.push_str(&parts.concat());
            }
            line
        })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-18. Technique: differential, property. Oracle: reference.
    #[test]
    fn a_key_file_reads_where_and_as_glib_reads_it(text in text()) {
        let ours = keyfile::read(&text);
        let theirs = glib::KeyFile::new();
        let loaded = theirs.load_from_data(
            &text,
            glib::KeyFileFlags::KEEP_TRANSLATIONS | glib::KeyFileFlags::KEEP_COMMENTS,
        );
        prop_assert_eq!(
            ours.is_ok(),
            loaded.is_ok(),
            "{:?}: {:?} and GLib's {:?}", text, ours, loaded
        );
        let Ok(ours) = ours else {
            return Ok(());
        };
        let groups: Vec<String> = theirs.groups().iter().map(ToString::to_string).collect();
        prop_assert_eq!(ours.groups(), groups.iter().map(String::as_str).collect::<Vec<_>>());
        let start = theirs.start_group();
        prop_assert_eq!(ours.start_group(), start.as_deref());
        for group in &groups {
            let keys = theirs.keys(group).expect("the group's keys");
            let mut ours_keys: Vec<String> = ours
                .pairs()
                .filter(|(named, _)| named == group)
                .map(|(_, pair)| pair.locale().map_or_else(
                    || pair.key().to_owned(),
                    |locale| format!("{}[{locale}]", pair.key()),
                ))
                .collect();
            ours_keys.sort();
            ours_keys.dedup();
            let mut their_keys: Vec<String> = keys.iter().map(ToString::to_string).collect();
            their_keys.sort();
            their_keys.dedup();
            prop_assert_eq!(&ours_keys, &their_keys, "{:?}", text);
            for key in &their_keys {
                let value = named(&ours, group, key).expect("a key GLib has");
                let raw = theirs.value(group, key).ok();
                prop_assert_eq!(
                    Some(value.raw()),
                    raw.as_deref(),
                    "{:?} [{}] {}", text, group, key
                );
                prop_assert_eq!(
                    value.string().ok(),
                    theirs.string(group, key).ok().map(|string| string.to_string()),
                    "{:?} [{}] {}", text, group, key
                );
                prop_assert_eq!(
                    value.list().ok(),
                    theirs
                        .string_list(group, key)
                        .ok()
                        .map(|list| list.iter().map(ToString::to_string).collect::<Vec<_>>()),
                    "{:?} [{}] {}", text, group, key
                );
                prop_assert_eq!(
                    value.boolean().ok(),
                    theirs.boolean(group, key).ok(),
                    "{:?} [{}] {}", text, group, key
                );
            }
        }
    }

    /// Verifies: REQ-SEC-19. Technique: differential, property. Oracle: reference.
    /// GLib's own writer, `g_key_file_set_string`, which
    /// NetworkManager writes its keyfiles by (decision 0342, amended
    /// 2026-12-27). glib-rs binds no `g_key_file_set_string_list`; a list's
    /// element is escaped by the same function, with its `;` besides, which
    /// the key file's own tests hold to GLib's source.
    #[test]
    fn a_value_is_escaped_byte_for_byte_as_glib_writes_it(text in "[ -~\u{e4}\t\n\r]{0,12}") {
        let theirs = glib::KeyFile::new();
        theirs.set_string("G", "string", &text);
        let ours = keyfile::Value::from_glib_string(&text).expect("a text GLib writes");
        let written = theirs.value("G", "string").ok();
        prop_assert_eq!(Some(ours.raw()), written.as_deref(), "{:?}", text);
    }

    /// Verifies: REQ-SEC-21. Technique: differential, property. Oracle: reference.
    #[test]
    fn every_command_read_is_launched_by_glib_with_the_same_arguments(
        line in command(),
        path in "[ -~\u{e4}]{1,8}",
        given in any::<bool>(),
    ) {
        let Ok(command) = exec::read(&line) else {
            return Ok(());
        };
        let url = format!("file:///{path}");
        let target = Target { url: &url, path: Some(Path::new(&path)) };
        // A launch gives a file, an icon and a location, or none of them:
        // a code filled with nothing as GLib fills it.
        let targets = if given { vec![target] } else { Vec::new() };
        let launch = Launch {
            targets: &targets,
            icon: given.then_some("an icon"),
            name: "a name; $(and) `more`",
            location: given.then_some("/usr/share/applications/a b.desktop"),
        };
        let theirs = glib_launched(&line, &launch);
        if given && command.takes().is_none() {
            // The specification's command takes no file, and is refused
            // one; GLib appends it as %f would.
            prop_assert_eq!(command.invocations(&launch), Err(exec::Error::Untaken(1)));
            let mut bare = command
                .invocations(&Launch { targets: &[], ..launch })
                .expect("expanded");
            bare[0].push(OsString::from(&path));
            prop_assert_eq!(&bare, &vec![theirs], "{:?}", line);
        } else {
            let ours = command.invocations(&launch).expect("expanded");
            prop_assert_eq!(&ours, &vec![theirs], "{:?}", line);
        }
    }
}

/// Verifies: REQ-SEC-21. Technique: partition. Oracle: reference.
/// The three launches GLib starts otherwise than the specification reads
/// them, each GLib's answer and this crate's side by side.
#[test]
fn a_launch_departs_from_glib_s_only_where_the_specification_reads_it_otherwise() {
    let local = [Target {
        url: "file:///home/p/a%20b",
        path: Some(Path::new("/home/p/a b")),
    }];
    let remote = [Target {
        url: "https://example.org/a",
        path: None,
    }];
    let launch = |targets, icon| Launch {
        targets,
        icon,
        name: "N",
        location: None,
    };
    let words = |line: &[&str]| line.iter().map(OsString::from).collect::<Vec<_>>();
    // Files handed to a command that takes none: GLib appends them as %f.
    let none = exec::read("app").expect("a command");
    assert_eq!(
        none.invocations(&launch(&local, None)),
        Err(exec::Error::Untaken(1))
    );
    assert_eq!(
        glib_launched("app", &launch(&local, None)),
        words(&["app", "/home/p/a b"])
    );
    // A URL that is no local file, handed to %f: GLib drops it.
    let file = exec::read("app %f").expect("a command");
    assert_eq!(
        file.invocations(&launch(&remote, None)),
        Err(exec::Error::NotLocal("https://example.org/a".to_owned()))
    );
    assert_eq!(
        glib_launched("app %f", &launch(&remote, None)),
        words(&["app"])
    );
    // An empty icon: GLib hands --icon and an empty argument.
    let icon = exec::read("app %i").expect("a command");
    assert_eq!(
        icon.invocations(&launch(&[], Some(""))),
        Ok(vec![words(&["app"])])
    );
    assert_eq!(
        glib_launched("app %i", &launch(&[], Some(""))),
        words(&["app", "--icon", ""])
    );
}

/// Verifies: REQ-SEC-21. Technique: scenario. Oracle: reference.
#[test]
fn the_oracles_agree_on_the_specification_s_example_and_its_quoting() {
    let line = "fooview --name=%c \"a \\\"b\\\" \\$c \\`d\\` \\\\e\" %F";
    let command = exec::read(line).expect("a command");
    let path = Path::new("/home/p/it's here");
    let targets = [Target {
        url: "file:///home/p/it's%20here",
        path: Some(path),
    }];
    let launch = Launch {
        targets: &targets,
        icon: None,
        name: "Foo",
        location: None,
    };
    assert_eq!(
        command.invocations(&launch).expect("expanded"),
        vec![glib_launched(line, &launch)]
    );
}
