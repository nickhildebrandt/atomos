// SPDX-License-Identifier: Apache-2.0

//! The Desktop Entry Specification 1.5 held to its own words: its example
//! entry, every rule of a desktop entry's form and of the `Exec` key as a
//! table of partitions, each with the specification as its oracle; and the
//! writer, the tokenizer and the expander by properties -- what is written
//! reads back as itself, a prefixed command gains no argument but its
//! prefix, and no expansion makes an argument of anything but the entry's
//! own words and the files and names the launch gives (decision 0342).

use std::ffi::OsString;
use std::path::Path;

use atomos_desktop_entry::entry::{self, Error, Flag, Kind, List, Localised};
use atomos_desktop_entry::exec::{self, Argument, Code, Command, Launch, Part, Target};
use atomos_desktop_entry::keyfile::{self, Dialect, KeyFile, Line, Malformed, Pair, Value};
use proptest::prelude::*;

/// The specification's "Example Desktop Entry File", word for word.
const EXAMPLE: &str = "[Desktop Entry]
Version=1.0
Type=Application
Name=Foo Viewer
Comment=The best viewer for Foo objects available!
TryExec=fooview
Exec=fooview %F
Icon=fooview
MimeType=image/x-foo;
Actions=Gallery;Create;

[Desktop Action Gallery]
Exec=fooview --gallery
Name=Browse Gallery

[Desktop Action Create]
Exec=fooview --create-new
Name=Create a new Foo!
Icon=fooview-new
";

/// The program of a command, then each argument as the command line writes
/// it.
fn words(command: &Command) -> Vec<String> {
    std::iter::once(command.program().to_owned())
        .chain(command.arguments().iter().map(ToString::to_string))
        .collect()
}

/// Verifies: REQ-SEC-20, REQ-SEC-21. Technique: scenario. Oracle: specification.
#[test]
fn the_specification_s_example_reads_as_it_says() {
    let entry = entry::read(EXAMPLE).expect("the example is an entry");
    assert_eq!(entry.kind(), Kind::Application);
    assert_eq!(entry.string("Name", None).as_deref(), Some("Foo Viewer"));
    assert_eq!(entry.string("Icon", None).as_deref(), Some("fooview"));
    assert_eq!(entry.list(List::MimeType), ["image/x-foo"]);
    assert!(!entry.is(Flag::DBusActivatable));
    let exec = entry.exec().expect("an Exec");
    assert_eq!(exec.program(), "fooview");
    assert_eq!(exec.takes(), Some(Code::Files));
    assert_eq!(words(exec), ["fooview", "%F"]);
    let actions: Vec<(&str, Vec<String>)> = entry
        .actions()
        .iter()
        .map(|action| (action.id(), words(action.exec().expect("an Exec"))))
        .collect();
    assert_eq!(
        actions,
        [
            (
                "Gallery",
                vec!["fooview".to_owned(), "--gallery".to_owned()]
            ),
            (
                "Create",
                vec!["fooview".to_owned(), "--create-new".to_owned()]
            ),
        ]
    );
    assert_eq!(entry.key_file().to_string(), EXAMPLE);
}

/// Verifies: REQ-SEC-20. Technique: partition. Oracle: specification.
#[test]
fn a_string_of_the_entry_is_read_by_its_locale_and_others_are_none() {
    let entry = entry::read(
        "[Desktop Entry]\nType=Link\nName=Site\nName[de]=Seite\nURL=https://example.org\n\
         X-Atomos-Extra=a;b;\nNoDisplay=true\n",
    )
    .expect("an entry");
    let german = atomos_gettext::locale::read("de_AT.UTF-8").expect("a locale");
    assert_eq!(entry.kind(), Kind::Link);
    assert_eq!(
        entry.string("Name", Some(&german)).as_deref(),
        Some("Seite")
    );
    assert_eq!(
        entry.string("URL", None).as_deref(),
        Some("https://example.org")
    );
    assert_eq!(entry.string("X-Atomos-Extra", None), None);
    assert_eq!(entry.exec(), None);
    assert!(entry.is(Flag::NoDisplay));
    assert_eq!(entry.actions(), []);
    let directory = entry::read("[Desktop Entry]\nType=Directory\nName=Games\n").expect("an entry");
    assert_eq!(directory.kind(), Kind::Directory);
}

/// Verifies: REQ-SEC-20. Technique: equivalence partitioning -- a key's
/// locale of letters, digits and hyphens in each part, and one whose part
/// is empty or holds another character. Oracle: specification ("Localized
/// values for keys"), as GLib's reader and the one before this took them:
/// KDE's test language `x-test` and a tag-like `zh-TW` are keys of the
/// form; an empty part, or a part holding a separator, is none.
#[test]
fn a_key_s_locale_is_taken_as_the_specification_s_readers_take_it() {
    for locale in ["x-test", "zh-TW", "sr_RS@latin", "ca@valencia", "\u{e9}"] {
        let text =
            format!("[Desktop Entry]\nType=Application\nName=Files\nName[{locale}]=F\nExec=f\n");
        let read = entry::read(&text);
        assert!(read.is_ok(), "{locale}: {read:?}");
        let entry = read.expect("an entry");
        let read = atomos_gettext::locale::read(locale).expect("a locale");
        assert_eq!(
            entry.string("Name", Some(&read)).as_deref(),
            Some("F"),
            "{locale}"
        );
    }
    for locale in ["de_", "de@", "_DE", "de.", "de__DE"] {
        let text =
            format!("[Desktop Entry]\nType=Application\nName=Files\nName[{locale}]=F\nExec=f\n");
        assert_eq!(
            entry::read(&text).map(drop),
            Err(Error::KeyName {
                group: "Desktop Entry".to_owned(),
                key: format!("Name[{locale}]"),
            }),
            "{locale}"
        );
    }
}

/// Verifies: REQ-SEC-20. Technique: decision-table. Oracle: specification.
#[test]
fn an_activatable_application_and_its_actions_need_no_exec() {
    let entry = entry::read(
        "[Desktop Entry]\nType=Application\nName=Files\nDBusActivatable=true\nActions=new;\n\
         [Desktop Action new]\nName=New Window\n",
    )
    .expect("an entry");
    assert!(entry.is(Flag::DBusActivatable));
    assert_eq!(entry.exec(), None);
    assert_eq!(entry.actions()[0].exec(), None);
    assert_eq!(entry.list(List::Actions), ["new"]);
}

/// Verifies: REQ-SEC-20. Technique: partition. Oracle: specification.
/// Each way a text is no desktop entry, by the rule it breaks: the
/// specification's partition of a file's form.
#[test]
fn a_file_that_breaks_a_rule_of_the_specification_is_refused_by_that_rule() {
    let head = "[Desktop Entry]\nType=Application\nName=N\nExec=n\n";
    let refused = |text: &str| entry::read(text).expect_err(text);
    assert!(matches!(refused("Key=value\n"), Error::KeyFile(_)));
    assert_eq!(refused("# only a comment\n"), Error::FirstGroup(None));
    assert_eq!(
        refused("[Other]\nType=Application\n"),
        Error::FirstGroup(Some("Other".to_owned()))
    );
    assert_eq!(
        refused(&format!("{head}[X-A]\n[X-A]\n")),
        Error::RepeatedGroup("X-A".to_owned())
    );
    assert_eq!(
        refused(&format!("{head}Name[de]=a\nName[de]=b\n")),
        Error::RepeatedKey {
            group: entry::GROUP.to_owned(),
            key: "Name[de]".to_owned()
        }
    );
    assert_eq!(
        refused(&format!("{head}[X-Gr\u{fc}n]\n")),
        Error::GroupName("X-Gr\u{fc}n".to_owned())
    );
    for (key, named) in [("X_Under=a", "X_Under"), ("Name[de.]=a", "Name[de.]")] {
        assert_eq!(
            refused(&format!("{head}{key}\n")),
            Error::KeyName {
                group: entry::GROUP.to_owned(),
                key: named.to_owned()
            }
        );
    }
    assert_eq!(
        refused(&format!("{head}Terminal=1\n")),
        Error::Boolean {
            group: entry::GROUP.to_owned(),
            key: "Terminal".to_owned(),
            value: "1".to_owned()
        }
    );
    for (line, key, why) in [
        ("Comment=a\\;b", "Comment", Malformed::Escape(';')),
        ("Categories=a\\x;", "Categories", Malformed::Escape('x')),
        ("X-Other=a\\", "X-Other", Malformed::Trailing),
    ] {
        assert_eq!(
            refused(&format!("{head}{line}\n")),
            Error::Value {
                group: entry::GROUP.to_owned(),
                key: key.to_owned(),
                source: why
            }
        );
    }
}

/// Verifies: REQ-SEC-20. Technique: decision-table. Oracle: specification.
/// Each way an entry lacks what its type needs, or names an action it
/// does not have, or an `Exec` it does not read: the specification's
/// partition of the keys an entry must have.
#[test]
fn an_entry_without_what_its_type_needs_is_refused_by_what_it_lacks() {
    let head = "[Desktop Entry]\nType=Application\nName=N\nExec=n\n";
    let refused = |text: &str| entry::read(text).expect_err(text);
    assert_eq!(
        refused("[Desktop Entry]\nType=Service\nName=N\n"),
        Error::Kind("Service".to_owned())
    );
    let missing = |key| Error::Missing {
        group: entry::GROUP.to_owned(),
        key,
    };
    assert_eq!(refused("[Desktop Entry]\nName=N\n"), missing("Type"));
    assert_eq!(refused("[Desktop Entry]\nType=Link\n"), missing("Name"));
    assert_eq!(
        refused("[Desktop Entry]\nType=Link\nName=N\n"),
        missing("URL")
    );
    assert_eq!(
        refused("[Desktop Entry]\nType=Application\nName=N\n"),
        missing("Exec")
    );
    assert_eq!(
        refused(&format!("{head}Actions=a;\n")),
        Error::Action("a".to_owned())
    );
    assert_eq!(
        refused(&format!("{head}Actions=a;\n[Desktop Action a]\nExec=a\n")),
        Error::Missing {
            group: "Desktop Action a".to_owned(),
            key: "Name"
        }
    );
    assert_eq!(
        refused(&format!("{head}Actions=a;\n[Desktop Action a]\nName=A\n")),
        Error::Missing {
            group: "Desktop Action a".to_owned(),
            key: "Exec"
        }
    );
    assert_eq!(
        refused(&format!("{head}Actions=a\\q;\n")),
        Error::Value {
            group: entry::GROUP.to_owned(),
            key: "Actions".to_owned(),
            source: Malformed::Escape('q')
        }
    );
    assert_eq!(
        refused("[Desktop Entry]\nType=Application\nName=N\nExec=a b\\\n"),
        Error::Value {
            group: entry::GROUP.to_owned(),
            key: "Exec".to_owned(),
            source: Malformed::Trailing
        }
    );
    assert_eq!(
        refused("[Desktop Entry]\nType=Application\nName=N\nExec=a |\n"),
        Error::Exec {
            group: entry::GROUP.to_owned(),
            source: exec::Error::Reserved {
                character: '|',
                at: 3
            }
        }
    );
    assert_eq!(
        Error::Action("a".to_owned()).to_string(),
        "Actions names a, and the entry has no [Desktop Action a]"
    );
}

/// Verifies: REQ-SEC-19, REQ-SEC-20. Technique: partition. Oracle: specification.
#[test]
fn a_localised_key_is_one_message_and_a_translation_is_written_as_its_value() {
    let keywords = Value::from_whole_list("sum;add\\;more;").expect("a value");
    assert_eq!(
        Localised::Keywords.message(&keywords).as_deref(),
        Ok("sum;add\\;more;")
    );
    let name = Localised::Name.value(" Rechner\n").expect("a value");
    assert_eq!(name.raw(), "\\sRechner\\n");
    assert_eq!(Localised::Name.message(&name).as_deref(), Ok(" Rechner\n"));
    assert_eq!(
        Localised::Keywords
            .value("Summe;mehr\\;dazu;")
            .map(|value| value.raw().to_owned()),
        Ok("Summe;mehr\\;dazu;".to_owned())
    );
    assert_eq!(
        Localised::ALL.map(Localised::word),
        ["Name", "GenericName", "Comment", "Keywords"]
    );
    assert_eq!(Localised::of("Comment"), Some(Localised::Comment));
    assert_eq!(Localised::of("Icon"), None);
}

/// Verifies: REQ-SEC-21, REQ-SEC-19. Technique: syntax. Oracle: specification.
/// Each field code and each quoting rule of "The Exec key", read: the
/// specification's partition of a command line, the arguments it reads to
/// written back as the command line writes them.
#[test]
fn each_field_code_and_quote_of_the_specification_reads_to_its_arguments() {
    for (line, read) in [
        ("fooview %F", &["fooview", "%F"][..]),
        ("app %f", &["app", "%f"]),
        ("app %u", &["app", "%u"]),
        ("app %U", &["app", "%U"]),
        ("app %i %c %k", &["app", "%i", "%c", "%k"]),
        (
            "app --file=%f --name=%c",
            &["app", "--file=%f", "--name=%c"],
        ),
        ("app 100%%", &["app", "100%%"]),
        ("app %d %D %n %N %v %m x%m", &["app", "x"]),
        ("app \"\"%d", &["app", "\"\""]),
        ("app  a   b ", &["app", "a", "b"]),
        (
            "\"/opt/my app/run\" \"a b\"",
            &["/opt/my app/run", "\"a b\""],
        ),
        ("app --a=\"b c\"", &["app", "\"--a=b c\""]),
        (
            "app \"q\\\"uote\" \"back\\`tick\" \"\\$HOME\" \"a\\\\b\"",
            &[
                "app",
                "\"q\\\"uote\"",
                "\"back\\`tick\"",
                "\"\\$HOME\"",
                "\"a\\\\b\"",
            ],
        ),
        (
            "app \"100%%\" \"tab\there\" \"line\nfeed\"",
            &["app", "100%%", "\"tab\there\"", "\"line\nfeed\""],
        ),
        ("app \"\" end", &["app", "\"\"", "end"]),
        ("app \"a b\"%f", &["app", "\"a b\"%f"]),
        ("app \"a b%%\"", &["app", "\"a b%%\""]),
        ("app \"\"%k %c\"\"%k", &["app", "%k\"\"", "%c%k\"\""]),
        (
            "env XDG_SESSION_TYPE=X11 /opt/pia-client %u",
            &["env", "XDG_SESSION_TYPE=X11", "/opt/pia-client", "%u"],
        ),
    ] {
        let outcome = exec::read(line);
        assert!(outcome.is_ok(), "{line:?} reads: {outcome:?}");
        let command = outcome.expect("a command");
        assert_eq!(words(&command), read, "{line:?}");
        assert_eq!(exec::read(&command.to_string()), Ok(command), "{line:?}");
    }
    // An argument's parts, texts and codes in their order, as one reads.
    let command = exec::read("app --file=%f \"a b\"%c").expect("a command");
    assert_eq!(
        command
            .arguments()
            .iter()
            .map(Argument::parts)
            .collect::<Vec<_>>(),
        [
            &[Part::Text("--file=".to_owned()), Part::Code(Code::File)][..],
            &[Part::Text("a b".to_owned()), Part::Code(Code::Name)]
        ]
    );
}

/// Verifies: REQ-SEC-21. Technique: syntax. Oracle: specification.
/// Each way a command line breaks "The Exec key", refused by that rule
/// at the character it begins at.
#[test]
fn a_command_that_breaks_the_exec_key_s_rules_is_refused_where_it_does() {
    use exec::Error as Refused;
    for (line, refusal) in [
        ("", Refused::Empty),
        ("   ", Refused::Empty),
        ("%d", Refused::Empty),
        (
            "app 'a b'",
            Refused::Reserved {
                character: '\'',
                at: 5,
            },
        ),
        (
            "app ~/x",
            Refused::Reserved {
                character: '~',
                at: 5,
            },
        ),
        (
            "app a\\ b",
            Refused::Reserved {
                character: '\\',
                at: 6,
            },
        ),
        (
            "app $HOME",
            Refused::Reserved {
                character: '$',
                at: 5,
            },
        ),
        (
            "app a\tb",
            Refused::Reserved {
                character: '\t',
                at: 6,
            },
        ),
        (
            "app \u{7}",
            Refused::Control {
                character: '\u{7}',
                at: 5,
            },
        ),
        (
            "app \"\r\"",
            Refused::Control {
                character: '\r',
                at: 6,
            },
        ),
        ("app \"open", Refused::Unclosed),
        ("app \"open\\", Refused::Unclosed),
        (
            "app \"a\\b\"",
            Refused::Escape {
                character: 'b',
                at: 7,
            },
        ),
        (
            "app \"$x\"",
            Refused::Unescaped {
                character: '$',
                at: 6,
            },
        ),
        (
            "app \"`x`\"",
            Refused::Unescaped {
                character: '`',
                at: 6,
            },
        ),
        ("app %z", Refused::UnknownCode { letter: 'z', at: 5 }),
        ("app 50%", Refused::Percent { at: 7 }),
        ("app %1", Refused::Percent { at: 5 }),
        ("app \"%f\"", Refused::QuotedCode { at: 6 }),
        ("app \"50%\"", Refused::QuotedCode { at: 8 }),
        ("app x%F", Refused::Embedded(Code::Files)),
        ("app %Ux", Refused::Embedded(Code::Urls)),
        ("app --icon=%i", Refused::Embedded(Code::Icon)),
        ("app \"\"%F", Refused::Embedded(Code::Files)),
        ("app %i\"\"", Refused::Embedded(Code::Icon)),
        ("app %f %u", Refused::Targets),
        ("app %f %F", Refused::Targets),
        ("pr=og", Refused::Program("pr=og".to_owned())),
        ("%f app", Refused::Program("%f".to_owned())),
        ("\"\" app", Refused::Program("\"\"".to_owned())),
    ] {
        assert_eq!(exec::read(line), Err(refusal), "{line:?}");
    }
    assert_eq!(
        Refused::Embedded(Code::Files).to_string(),
        "%F stands inside an argument, and is an argument of its own"
    );
}

/// A launch with `targets`, named "Foo Viewer", its icon `fooview`.
fn launch<'a>(targets: &'a [Target<'a>]) -> Launch<'a> {
    Launch {
        targets,
        icon: Some("fooview"),
        name: "Foo Viewer",
        location: Some("/usr/share/applications/fooview.desktop"),
    }
}

/// The invocations of `line` for `targets`, each argument as text.
fn invocations(line: &str, targets: &[Target<'_>]) -> Result<Vec<Vec<String>>, exec::Error> {
    let command = exec::read(line).expect("a command");
    command.invocations(&launch(targets)).map(|each| {
        each.into_iter()
            .map(|arguments| {
                arguments
                    .into_iter()
                    .map(|argument| argument.to_string_lossy().into_owned())
                    .collect()
            })
            .collect()
    })
}

/// Verifies: REQ-SEC-21. Technique: partition. Oracle: specification.
#[test]
fn each_field_code_expands_to_whole_arguments_and_nothing_else() {
    let a = Target {
        url: "file:///home/p/a%20b.foo",
        path: Some(Path::new("/home/p/a b.foo")),
    };
    let b = Target {
        url: "https://example.org/$(rm)",
        path: None,
    };
    let c = Target {
        url: "file:///c",
        path: Some(Path::new("/c")),
    };
    let one = |words: &[&str]| {
        vec![
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        ]
    };
    assert_eq!(
        invocations("fooview %F", &[a, c]),
        Ok(one(&["fooview", "/home/p/a b.foo", "/c"]))
    );
    assert_eq!(invocations("fooview %F", &[]), Ok(one(&["fooview"])));
    assert_eq!(
        invocations("v --file=%f", &[a, c]),
        Ok(vec![
            vec!["v".to_owned(), "--file=/home/p/a b.foo".to_owned()],
            vec!["v".to_owned(), "--file=/c".to_owned()],
        ])
    );
    assert_eq!(invocations("v --file=%f", &[]), Ok(one(&["v", "--file="])));
    assert_eq!(
        invocations("v %u", &[b]),
        Ok(one(&["v", "https://example.org/$(rm)"]))
    );
    assert_eq!(
        invocations("v %U", &[a, b]),
        Ok(one(&[
            "v",
            "file:///home/p/a%20b.foo",
            "https://example.org/$(rm)"
        ]))
    );
    assert_eq!(
        invocations("v %i %c --from=%k 100%%", &[]),
        Ok(one(&[
            "v",
            "--icon",
            "fooview",
            "Foo Viewer",
            "--from=/usr/share/applications/fooview.desktop",
            "100%",
        ]))
    );
    assert_eq!(
        invocations("v %f", &[b]),
        Err(exec::Error::NotLocal(
            "https://example.org/$(rm)".to_owned()
        ))
    );
    assert_eq!(invocations("v", &[a]), Err(exec::Error::Untaken(1)));
    let bare = exec::read("v %i %k x%k \"\"%k %k%k %c%k").expect("a command");
    let nothing = Launch {
        targets: &[],
        icon: Some(""),
        name: "",
        location: None,
    };
    // A code filled with nothing is taken out with an argument it was all
    // of, but for a quote's empty argument and an empty name, which GLib's
    // launch writes as a quote and keeps.
    assert_eq!(
        bare.invocations(&nothing),
        Ok(vec![vec![
            OsString::from("v"),
            OsString::from("x"),
            OsString::new(),
            OsString::new()
        ]])
    );
}

/// Verifies: REQ-SEC-21. Technique: partition. Oracle: specification.
#[test]
fn a_prefixed_command_gains_its_prefix_before_its_program() {
    let command = exec::read("fooview --gallery %U").expect("a command");
    let prefixed = command
        .prefixed(&[
            "/usr/bin/atomos-environment",
            "run",
            "--unprivileged",
            "dev env",
            "--",
        ])
        .expect("prefixed");
    assert_eq!(prefixed.program(), "/usr/bin/atomos-environment");
    assert_eq!(
        prefixed.to_string(),
        "/usr/bin/atomos-environment run --unprivileged \"dev env\" -- fooview --gallery %U"
    );
    assert_eq!(command.prefixed::<&str>(&[]), Ok(command.clone()));
    assert_eq!(
        command.prefixed(&["a=b"]),
        Err(exec::Error::Program("a=b".to_owned()))
    );
    assert_eq!(
        command.prefixed(&["", "x"]),
        Err(exec::Error::Program("\"\"".to_owned()))
    );
    assert_eq!(
        command.prefixed(&["run", "a\u{1b}"]),
        Err(exec::Error::Control {
            character: '\u{1b}',
            at: 2
        })
    );
}

/// A key file line of any kind with valid parts: a comment, a blank, a
/// group's header, a key with or without a locale holding any text.
fn line() -> impl Strategy<Value = Line> {
    let text = "[ -~\u{e4}\t\n\r]{0,12}";
    prop_oneof![
        Just(Line::Blank),
        "[ -~\u{e4}\t]{0,12}".prop_map(Line::Comment),
        "[ -Z^-~\u{e4}]{1,12}".prop_map(Line::Group),
        (
            "[A-Za-z0-9][-A-Za-z0-9 _./]{0,8}[A-Za-z0-9]",
            proptest::option::of("[a-z]{2}(_[A-Z]{2})?(@[a-z]{2,5})?"),
            text,
            proptest::collection::vec(text, 0..4),
            any::<bool>(),
        )
            .prop_map(|(key, locale, string, list, listed)| {
                let value = if listed {
                    Value::from_list(&list)
                } else {
                    Value::from_string(&string)
                }
                .expect("a text of no control character but a tab and a line break");
                Line::Pair(Pair::new(&key, locale.as_deref(), value).expect("a key"))
            }),
    ]
}

/// A line of a bus's service file, ended by a line feed: of the parts both
/// dbus-daemon and GLib read, mostly, and of each that they read otherwise
/// -- a blank before the line or beside `=`, a key's other characters, a
/// group named again, a key given again, an escape of `;`.
fn service_line() -> impl Strategy<Value = String> {
    // Mostly what both read alike, so that a text is often read whole.
    let seldom =
        |alike: &'static str, otherwise: &'static str| prop_oneof![6 => alike, 1 => otherwise];
    let before = || seldom("", "[ \t\u{c}]{1,2}");
    let around = || seldom(" {0,2}", "[ \t\u{c}]{1,2}");
    let value = "([ -Z^-~\u{e4}\t]|\\\\[snrt\\\\]){0,8}|\\\\;";
    prop_oneof![
        2 => (before(), seldom("D-BUS Service|Other", "G\u{fc}n"), seldom("", "[ \t]"))
            .prop_map(|(before, name, after)| format!("{before}[{name}]{after}\n")),
        6 => (
            before(),
            seldom("Name|Exec|User|SystemdService", "X_Y|A B"),
            around(),
            around(),
            value,
        )
            .prop_map(|(before, key, ahead, behind, value)| {
                format!("{before}{key}{ahead}={behind}{value}\n")
            }),
        1 => (before(), "Name|X_Y", "de|sr@latin", value)
            .prop_map(|(before, key, locale, value)| format!("{before}{key}[{locale}]={value}\n")),
        1 => (before(), "[ -~]{0,8}").prop_map(|(before, text)| format!("{before}#{text}\n")),
        1 => before().prop_map(|blanks| format!("{blanks}\n")),
    ]
}

/// A command line's argument: texts of any character a command holds and
/// field codes, as `read` would have made it.
fn argument() -> impl Strategy<Value = Vec<Part>> {
    let part = prop_oneof![
        "[ -~\u{e4}\t\n]{1,6}".prop_map(Part::Text),
        prop_oneof![Just(Code::File), Just(Code::Name), Just(Code::Location)].prop_map(Part::Code),
    ];
    proptest::collection::vec(part, 0..4)
}

/// A command with `arguments`, written out with each text quoted and read:
/// the one way to make a command but `read`.
fn command_of(program: &str, arguments: &[Vec<Part>]) -> Option<Command> {
    let mut line = program.to_owned();
    let mut targets = 0;
    for parts in arguments {
        line.push_str(" \"\"");
        for part in parts {
            match part {
                Part::Text(text) => line.push_str(&quoted(text)),
                Part::Code(code) => {
                    targets += usize::from(*code == Code::File);
                    line.push_str(code.word());
                }
            }
        }
    }
    (targets <= 1).then(|| exec::read(&line).expect("a command written by the rules"))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-SEC-19. Technique: property. Oracle: relation.
    #[test]
    fn a_key_file_written_reads_back_to_the_lines_it_was_written_from(
        lines in proptest::collection::vec(line(), 0..12),
    ) {
        let mut file = KeyFile::default();
        for line in lines {
            // A line that would not read back is refused, and is no line
            // of the file.
            let _ = file.push(line);
        }
        prop_assert_eq!(keyfile::read(&file.to_string()), Ok(file));
    }

    /// Verifies: REQ-SEC-249. Technique: property. Oracle: relation.
    /// What the daemon's dialect reads, GLib's reads to the same lines.
    #[test]
    fn a_service_file_the_daemon_s_dialect_reads_is_glib_s_reading_of_it(
        lines in proptest::collection::vec(service_line(), 0..10),
    ) {
        let text = lines.concat();
        if let Ok(file) = keyfile::read_in(&text, Dialect::DBus) {
            let glib = keyfile::read(&text);
            prop_assert_eq!(glib.as_ref(), Ok(&file));
            prop_assert_eq!(keyfile::read_in(&file.to_string(), Dialect::DBus), Ok(file));
        }
    }

    /// Verifies: REQ-SEC-19. Technique: property. Oracle: relation.
    #[test]
    fn a_text_written_as_a_value_reads_back_as_that_text(
        text in "[ -~\u{e4}\t\n\r]{0,16}",
        list in proptest::collection::vec("[ -~\u{e4}\t\n\r]{0,8}", 0..4),
    ) {
        prop_assert_eq!(Value::from_string(&text).expect("a value").string(), Ok(text.clone()));
        prop_assert_eq!(
            Value::from_glib_string(&text).expect("a value").string(),
            Ok(text.clone())
        );
        prop_assert_eq!(Value::from_glib_list(&list).expect("a value").list(), Ok(list.clone()));
        prop_assert_eq!(Value::from_list(&list).expect("a value").list(), Ok(list));
        prop_assert_eq!(
            Value::from_whole_list(&text).expect("a value").whole_list(),
            Ok(text)
        );
    }

    /// Verifies: REQ-SEC-19, REQ-SEC-21. Technique: property. Oracle: relation.
    #[test]
    fn a_command_written_reads_back_to_its_arguments(
        program in "[!-~&&[^\"'\\\\><~|&;$*?#()`=%]]{1,8}",
        arguments in proptest::collection::vec(argument(), 0..5),
    ) {
        if let Some(command) = command_of(&program, &arguments) {
            prop_assert_eq!(exec::read(&command.to_string()), Ok(command));
        }
    }

    /// Verifies: REQ-SEC-21. Technique: property. Oracle: invariant.
    #[test]
    fn a_prefixed_command_gains_no_argument_but_its_prefix(
        program in "[a-z/]{1,8}",
        arguments in proptest::collection::vec(argument(), 0..4),
        prefix in proptest::collection::vec("[ -~\u{e4}]{0,8}", 1..4),
    ) {
        let first = prefix[0].clone();
        if let Some(command) = command_of(&program, &arguments)
            && !first.is_empty()
            && !first.contains('=')
        {
            let prefixed = command.prefixed(&prefix).expect("prefixed");
            let argument = |word: &str| {
                exec::read(&format!("p {}", quoted(word))).expect("a word").arguments()[0].clone()
            };
            let mut expected: Vec<Argument> =
                prefix[1..].iter().map(|word| argument(word)).collect();
            expected.push(argument(command.program()));
            expected.extend(command.arguments().iter().cloned());
            prop_assert_eq!(prefixed.program(), first.as_str());
            prop_assert_eq!(prefixed.arguments(), expected.as_slice());
            prop_assert_eq!(exec::read(&prefixed.to_string()), Ok(prefixed));
        }
    }

    /// Verifies: REQ-SEC-21. Technique: property. Oracle: invariant.
    #[test]
    fn no_expansion_makes_an_argument_of_anything_but_the_entry_and_the_launch(
        program in "[a-z/]{1,8}",
        arguments in proptest::collection::vec(argument(), 0..4),
        path in "[ -~\u{e4}\t\n]{1,12}",
        name in "[ -~\u{e4}\t\n]{0,8}",
    ) {
        if let Some(command) = command_of(&program, &arguments) {
            let url = format!("file://{path}");
            let target = Target { url: &url, path: Some(Path::new(&path)) };
            let targets = if command.takes().is_some() { vec![target] } else { Vec::new() };
            let location = "/usr/share/applications/x.desktop";
            let launch = Launch {
                targets: &targets,
                icon: None,
                name: &name,
                location: Some(location),
            };
            let invocations = command.invocations(&launch).expect("expanded");
            prop_assert_eq!(invocations.len(), 1);
            let expanded = &invocations[0];
            // The program, and as many arguments as the command has, each
            // its own texts with each code filled by the launch's one value,
            // never split.
            prop_assert_eq!(expanded.len(), 1 + command.arguments().len());
            prop_assert_eq!(&expanded[0], command.program());
            for (argument, written) in command.arguments().iter().zip(&expanded[1..]) {
                let mut expected = OsString::new();
                for part in argument.parts() {
                    match part {
                        Part::Text(text) => expected.push(text),
                        Part::Code(Code::File) => expected.push(&path),
                        Part::Code(Code::Name) => expected.push(&name),
                        Part::Code(Code::Location) => expected.push(location),
                        Part::Code(other) => prop_assert!(false, "{other} was never written"),
                    }
                }
                prop_assert_eq!(written, &expected);
            }
        }
    }
}

/// `word` as one quoted argument of a command line.
fn quoted(word: &str) -> String {
    let mut line = String::from("\"");
    for character in word.chars() {
        match character {
            '"' | '`' | '$' | '\\' => {
                line.push('\\');
                line.push(character);
            }
            '%' => line.push_str("%%"),
            other => line.push(other),
        }
    }
    line.push('"');
    line
}
