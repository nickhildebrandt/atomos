// SPDX-License-Identifier: Apache-2.0

//! The reader and the writer together: every unit the typed form says is
//! read back to the same sections and assignments, whatever its values
//! hold; any text is read to statements or a refusal, never a panic; and
//! the reader against systemd itself, the pinned systemd's own reading of
//! the lines it was measured on.

use atomos_unit_file::written::{Part, Unit};
use atomos_unit_file::{Statement, UnitFile, statements};
use proptest::prelude::*;

/// A section's or a directive's name.
fn name() -> impl Strategy<Value = String> {
    "[A-Z][A-Za-z0-9-]{0,8}"
}

/// A value of any class of character a unit's line may hold: blanks
/// inside it, backslashes, comments' and headers' characters, quotes,
/// specifiers and variables.
fn value() -> impl Strategy<Value = String> {
    proptest::collection::vec(
        proptest::sample::select(vec![
            "a", " ", "\t", "\\", "#", ";", "[", "]", "=", "\"", "'", "%", "$", "\u{e9}",
        ]),
        0..12,
    )
    .prop_map(|pieces| pieces.concat())
}

/// A unit's sections, each its name and its directives.
fn sections() -> impl Strategy<Value = Vec<(String, Vec<(String, String)>)>> {
    proptest::collection::vec(
        (name(), proptest::collection::vec((name(), value()), 0..6)),
        0..4,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: the round trip of the typed form. Technique: property over
    /// generated units; oracle: the reader.
    #[test]
    fn a_unit_the_typed_form_says_reads_back_the_same(sections in sections()) {
        let mut unit = Unit::new();
        for (section, directives) in &sections {
            let mut part = Part::new(section.clone());
            for (directive, value) in directives {
                part.directive(directive.clone(), value.clone()).comment("between \\");
            }
            unit.push(part);
        }
        match unit.text() {
            Ok(text) => {
                let read = UnitFile::read(&text).expect("what is written is read");
                let back: Vec<(String, Vec<(String, String)>)> = read
                    .sections()
                    .iter()
                    .map(|section| {
                        (
                            section.name.clone(),
                            section
                                .assignments
                                .iter()
                                .map(|assignment| {
                                    (assignment.key.clone(), assignment.value.clone())
                                })
                                .collect(),
                        )
                    })
                    .collect();
                prop_assert_eq!(back, sections);
                prop_assert_eq!(read.passed_over(), &[]);
            }
            // Refused only where a value has a blank at an end or a
            // backslash that would continue it.
            Err(unsayable) => {
                prop_assert!(sections.iter().flat_map(|(_, directives)| directives).any(
                    |(_, value)| {
                        value.trim() != value
                            || (value.len() - value.trim_end_matches('\\').len()) % 2 == 1
                    }
                ), "{}", atomos_error::said(&unsayable));
            }
        }
    }

    /// Any text is read to its statements, each placed inside it, or to a
    /// refusal placed inside it; never a panic.
    #[test]
    fn any_text_is_read_or_refused_at_a_place_inside_it(
        text in proptest::collection::vec(
            proptest::sample::select(vec![
                "[", "]", "S", "=", "a", " ", "\\", "\n", "\r", "\0", "#", ";", "\u{feff}",
            ]),
            0..40,
        ).prop_map(|pieces| pieces.concat())
    ) {
        for statement in statements(&text) {
            let at = match statement {
                Statement::Header { at, .. } => at,
                Statement::Assigned(assignment) => assignment.at,
                Statement::PassedOver(line) => line.at,
                Statement::Refused(refused) => refused.at,
            };
            prop_assert!(at.offset() < text.len(), "{at:?} in {text:?}");
        }
        let _ = UnitFile::read(&text);
    }
}

#[test]
fn a_value_s_continuation_unwritten_would_be_read_as_another() {
    // The breaker of the writer's refusal: a value ending in a backslash,
    // written as it is, swallows the next directive -- what the typed form
    // refuses to write ([`atomos_unit_file::written::Unsaid::Value`]).
    let raw = "[Service]\nA=a\\\nB=b\n";
    let read = UnitFile::read(raw).expect("read");
    assert_eq!(read.last("Service", "A"), Some("a B=b"));
    assert_eq!(read.last("Service", "B"), None);
    let mut part = Part::new("Service");
    part.directive("A", "a\\").directive("B", "b");
    let mut unit = Unit::new();
    unit.push(part);
    assert!(unit.text().is_err());
}

/// The lines systemd 257 was measured reading, each a service's whole
/// unit, and the description systemd reads of it: none where systemd loads
/// nothing of it.
const MEASURED: &[(&str, Option<&str>)] = &[
    (
        "[Unit]\nDescription=value 3\\\n# ignored\n; ignored too\n       value 3 continued\n",
        Some("value 3        value 3 continued"),
    ),
    ("[Unit]\nDescription=a \\  \n", Some("a \\")),
    ("[Unit]\nDescription=a\\\\\\\\\n", Some("a\\\\\\\\")),
    (
        "[Unit]\n# x \\\nDescription=after comment\n",
        Some("after comment"),
    ),
    ("[Unit\nDescription=bad header\n", None),
    (
        ".include /dev/null\n[Unit]\nDescription=include\n",
        Some("include"),
    ),
    (
        "Description=outside\n[Unit]\nnoequals\n=novalue\nDescription=kept\n",
        Some("kept"),
    ),
    ("[Unit]\r\nDescription=crlf\r\n", Some("crlf")),
    ("\u{feff}[Unit]\nDescription=bom\n", Some("bom")),
    (
        "[Unit]\nDescription=a\\\n\nDocumentation=man:d(1)\n",
        Some("a"),
    ),
    ("[Unit]\nDescription=x [Service] y\n[Unit]extra\n", None),
    ("[Unit]\n  ; indented \\\nDescription=t15\n", Some("t15")),
    (
        "[Unit]\nDescription = spaced   key  \n",
        Some("spaced   key"),
    ),
    ("[Unit]\nDescription=a\rDocumentation=man:e(1)\n", Some("a")),
    ("[Unit]\nDescription=a\\\\\\\n b\n", Some("a\\\\  b")),
    ("[Unit]\nDescription\t=\ttabbed\t\n", Some("tabbed")),
    ("[Unit]\nDescription=a\\\n\\\nb\n", Some("a  b")),
    // Probe 2 and 3: characters a header's name may not hold, a byte order
    // mark beginning a later line, once.
    ("[Un\"it]\nDescription=m2\n", None),
    ("[Un\\it]\nDescription=m3\n", None),
    ("[Un\tit]\nDescription=m8\n", None),
    ("[Un'it]\nDescription=m9\n", None),
    ("[Un\x7fit]\nDescription=n1\n", None),
    ("[Unit]\n\u{feff}Description=m4\n", Some("m4")),
    ("[Unit]\n\u{feff}# m5\nDescription=m5\n", Some("m5")),
    ("\u{feff}[Unit]\n\u{feff}Description=n2\n", Some("")),
    (
        "[Unit]\n\u{feff}Description=n3\n\u{feff}Description=again\n",
        Some("n3"),
    ),
];

/// [`MEASURED`], and the lines measured at systemd's `LONG_LINE_MAX`: a
/// line a byte short of it, one of it, a comment of it, and a continued
/// line of it and one past it.
fn measured() -> Vec<(String, Option<String>)> {
    let most = atomos_unit_file::LONGEST_LINE;
    let description = |bytes: usize| "a".repeat(bytes - "Description=".len());
    let continued = |bytes: usize| {
        format!(
            "[Unit]\nDescription={}\\\n{}\n",
            description(most / 2 - 1),
            "b".repeat(bytes - most / 2)
        )
    };
    let short = description(most - 1);
    MEASURED
        .iter()
        .map(|(text, read)| ((*text).to_owned(), read.map(str::to_owned)))
        .chain([
            (format!("[Unit]\nDescription={short}\n"), Some(short)),
            (format!("[Unit]\nDescription={}\n", description(most)), None),
            (format!("[Unit]\n#{}\n", "a".repeat(most - 1)), None),
            (
                continued(most),
                Some(format!(
                    "{} {}",
                    description(most / 2 - 1),
                    "b".repeat(most / 2)
                )),
            ),
            (continued(most + 1), None),
        ])
        .collect()
}

#[test]
fn the_reader_reads_each_measured_line_as_systemd_did() {
    for (text, description) in measured() {
        let read = UnitFile::read(&text).ok();
        assert_eq!(
            read.as_ref()
                .map(|file| file.last("Unit", "Description").unwrap_or_default()),
            description.as_deref(),
            "{}",
            text.escape_debug().take(200).collect::<String>()
        );
    }
}

#[test]
#[ignore = "an oracle: needs the pinned systemd, and the mechanism stage runs it"]
fn systemd_reads_each_line_as_the_reader_does() {
    // Oracle: the pinned systemd in test mode, which loads units as any
    // user and starts nothing, printing each unit's description and its
    // load state.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-unit-file-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let directory = temporary.path();
    let measured = measured();
    let mut wanted = Vec::new();
    for (index, (text, _)) in measured.iter().enumerate() {
        let name = format!("measured{index}.service");
        std::fs::write(
            directory.join(&name),
            format!("{text}\n[Service]\nExecStart=/bin/true\n"),
        )
        .expect("the unit is written");
        wanted.push(name);
    }
    let drop_ins = drop_ins_laid(directory);
    wanted.push("measured-drop.service".to_owned());
    std::fs::write(
        directory.join("atomos-test.target"),
        format!(
            "[Unit]\nDescription=Every unit\nWants={}\n",
            wanted.join(" ")
        ),
    )
    .expect("the target is written");
    let out = atomos_testkit_oracles::oracle::pinned("/usr/lib/systemd/systemd")
        .args([
            "--test",
            "--system",
            "--unit=atomos-test.target",
            "--no-pager",
        ])
        .env("SYSTEMD_UNIT_PATH", directory)
        .output()
        .expect("systemd runs");
    let printed = String::from_utf8_lossy(&out.stdout);
    let shown = |text: &str| text.escape_debug().take(400).collect::<String>();
    let (environment, read) = drop_ins_read(&printed, &drop_ins);
    assert_eq!(environment, read, "{}", shown(&printed));
    for (index, (text, _)) in measured.iter().enumerate() {
        let text = text.as_str();
        let unit = printed
            .split(&format!("\u{2192} Unit measured{index}.service:"))
            .nth(1)
            .and_then(|rest| rest.split("\t\u{2192} Unit ").next())
            .unwrap_or_else(|| {
                panic!("systemd did not print measured{index}: {}", shown(&printed))
            });
        let field = |name: &str| {
            unit.lines()
                .find_map(|line| line.trim_start_matches('\t').strip_prefix(name))
                .map(str::to_owned)
        };
        let loaded = field("Unit Load State: ").is_some_and(|state| state != "error");
        let read = UnitFile::read(&format!("{text}\n[Service]\nExecStart=/bin/true\n")).ok();
        assert_eq!(read.is_some(), loaded, "measured{index}: {}", shown(text));
        if let Some(read) = read {
            assert_eq!(
                field("Description: ").as_deref(),
                Some(
                    read.last("Unit", "Description")
                        .unwrap_or(&format!("measured{index}.service"))
                ),
                "measured{index}: {}",
                shown(text)
            );
        }
    }
}

/// A unit whose first drop-in systemd refuses a header of, and a second
/// drop-in after it, laid in `directory`: the drop-ins' texts, in order.
fn drop_ins_laid(directory: &std::path::Path) -> [&'static str; 2] {
    let drop_ins = [
        "[Service]\nEnvironment=B=2\n[Broken\nEnvironment=C=3\n",
        "[Service]\nEnvironment=D=4\n",
    ];
    std::fs::write(
        directory.join("measured-drop.service"),
        "[Service]\nExecStart=/bin/true\nEnvironment=A=1\n",
    )
    .expect("the unit is written");
    std::fs::create_dir(directory.join("measured-drop.service.d")).expect("its drop-ins' place");
    for (index, text) in drop_ins.iter().enumerate() {
        std::fs::write(
            directory.join(format!("measured-drop.service.d/{index}.conf")),
            text,
        )
        .expect("the drop-in is written");
    }
    drop_ins
}

/// The environment systemd `printed` for the unit of [`drop_ins_laid`],
/// and what the reader's statements of its unit and `drop_ins` before a
/// refusal assign, each in order.
fn drop_ins_read(printed: &str, drop_ins: &[&str]) -> (Vec<String>, Vec<String>) {
    let environment = printed
        .split("\u{2192} Unit measured-drop.service:")
        .nth(1)
        .and_then(|rest| rest.split("\t\u{2192} Unit ").next())
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim_start_matches('\t').strip_prefix("Environment: "))
        .map(str::to_owned)
        .collect();
    let read = std::iter::once("A=1".to_owned())
        .chain(drop_ins.iter().flat_map(|text| {
            statements(text)
                .into_iter()
                .filter_map(|statement| match statement {
                    Statement::Assigned(assignment) if assignment.key == "Environment" => {
                        Some(assignment.value)
                    }
                    _ => None,
                })
        }))
        .collect();
    (environment, read)
}
