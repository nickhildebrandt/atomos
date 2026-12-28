// SPDX-License-Identifier: Apache-2.0

//! The two configuration files a rule set names (Suricata 8, "Rules
//! Format", `classtype` and `reference` in "Meta Keywords"):
//! `classification.config`, whose lines `config classification:
//! <name>,<description>,<priority>` give each class a rule's `classtype`
//! may name, and `reference.config`, whose lines `config reference:
//! <system> <prefix>` give the address a `reference`'s identifier is read
//! under. ET Open ships the first; the second is the engine's own.

use std::collections::BTreeMap;

use atomos_text_location::Lines;

use crate::refusal::{Reason, Refusal, Subject};

/// A class a rule's `classtype` names.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Classification {
    /// What the class is, in words.
    pub description: String,
    /// The priority a rule of the class has where it names none, from 1,
    /// the most urgent.
    pub priority: u8,
}

/// The classes of a `classification.config`, by name.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Classifications {
    /// The classes.
    pub classes: BTreeMap<String, Classification>,
}

/// The systems of a `reference.config`: each system's name with the
/// address prefix its identifiers are read under.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct References {
    /// The prefixes, by system.
    pub systems: BTreeMap<String, String>,
}

/// The lines of a configuration file that hold an entry: each with the
/// byte it begins at and what follows `config <kind>:`.
fn entries<'a>(text: &'a str, kind: &str) -> Vec<Result<(usize, &'a str), usize>> {
    let mut out = Vec::new();
    let mut offset = 0;
    for whole in text.split_inclusive('\n') {
        let start = offset;
        offset += whole.len();
        let line = whole.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = start + (whole.len() - whole.trim_start().len());
        out.push(
            line.strip_prefix("config")
                .and_then(|rest| rest.trim_start().strip_prefix(kind))
                .and_then(|rest| rest.trim_start().strip_prefix(':'))
                .map(|rest| (at, rest.trim()))
                .ok_or(at),
        );
    }
    out
}

/// A refusal of a configuration file's line.
fn refused(lines: &Lines<'_>, at: usize, why: String) -> Refusal {
    Refusal {
        sid: None,
        at: lines.location(at),
        subject: Subject::Text,
        reason: Reason::Malformed(why),
    }
}

impl Classifications {
    /// The classes `text`, a `classification.config`, gives.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] at the first line that is no class of the form
    /// `config classification: <name>,<description>,<priority>`, or names
    /// one twice.
    pub fn read(text: &str) -> Result<Self, Refusal> {
        let lines = Lines::of(text);
        let mut classes = BTreeMap::new();
        for entry in entries(text, "classification") {
            let (at, entry) = entry.map_err(|at| {
                refused(
                    &lines,
                    at,
                    "a line is config classification: <name>,<description>,<priority>".to_owned(),
                )
            })?;
            let parts: Vec<&str> = entry.split(',').map(str::trim).collect();
            let [name, description, priority] = parts[..] else {
                return Err(refused(
                    &lines,
                    at,
                    format!("{entry}: a class is a name, a description and a priority"),
                ));
            };
            let priority: u8 = priority
                .parse()
                .ok()
                .filter(|priority| *priority > 0)
                .ok_or_else(|| {
                    refused(
                        &lines,
                        at,
                        format!("{priority} is no priority from 1 to 255"),
                    )
                })?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
            {
                return Err(refused(&lines, at, format!("{name:?} is no class's name")));
            }
            let class = Classification {
                description: description.to_owned(),
                priority,
            };
            if classes.insert(name.to_owned(), class).is_some() {
                return Err(refused(
                    &lines,
                    at,
                    format!("the class {name} is named twice"),
                ));
            }
        }
        Ok(Self { classes })
    }
}

impl References {
    /// The systems `text`, a `reference.config`, gives.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] at the first line that is no system of the form
    /// `config reference: <system> <prefix>`, or names one twice.
    pub fn read(text: &str) -> Result<Self, Refusal> {
        let lines = Lines::of(text);
        let mut systems = BTreeMap::new();
        for entry in entries(text, "reference") {
            let (at, entry) = entry.map_err(|at| {
                refused(
                    &lines,
                    at,
                    "a line is config reference: <system> <prefix>".to_owned(),
                )
            })?;
            let Some((system, prefix)) = entry.split_once(char::is_whitespace) else {
                return Err(refused(
                    &lines,
                    at,
                    format!("{entry}: a system is a name and its prefix"),
                ));
            };
            let system = system.to_ascii_lowercase();
            if systems
                .insert(system.clone(), prefix.trim().to_owned())
                .is_some()
            {
                return Err(refused(
                    &lines,
                    at,
                    format!("the system {system} is named twice"),
                ));
            }
        }
        Ok(Self { systems })
    }
}

#[cfg(test)]
mod tests {
    use super::{Classification, Classifications, References};

    /// Verifies: REQ-IDS-9. Technique: syntax. Oracle: specification.
    /// A `classification.config` reads into its classes, comments and
    /// blank lines passed over.
    #[test]
    fn a_classification_file_reads_into_its_classes() {
        let text = "# ET's\n\nconfig classification: not-suspicious,Not Suspicious Traffic,3\n  config classification:trojan-activity, A Network Trojan was detected ,1\n";
        let read = Classifications::read(text).expect("the classes");
        assert_eq!(read.classes.len(), 2);
        assert_eq!(
            read.classes.get("trojan-activity"),
            Some(&Classification {
                description: "A Network Trojan was detected".to_owned(),
                priority: 1
            })
        );
    }

    /// Verifies: REQ-IDS-9. Technique: partition. Oracle: specification.
    /// A line that is no class is refused at its place: another
    /// directive, too few parts, a priority of nought or no number, a
    /// name of other characters, a class named twice.
    #[test]
    fn a_line_that_is_no_class_is_refused_at_its_place() {
        for (text, line) in [
            ("config reference: url http://\n", 1),
            ("\nconfig classification: a,b\n", 2),
            ("config classification: a,b,0\n", 1),
            ("config classification: a,b,x\n", 1),
            ("config classification: a b,c,1\n", 1),
            (
                "config classification: a,b,1\nconfig classification: a,c,2\n",
                2,
            ),
            ("classification: a,b,1\n", 1),
        ] {
            let refusal = Classifications::read(text).expect_err(text);
            assert_eq!(refusal.at.line(), line, "{text}");
            assert_eq!(refusal.sid, None);
        }
    }

    /// Verifies: REQ-IDS-9. Technique: syntax. Oracle: specification.
    /// A `reference.config` reads into its systems, each name in lower
    /// case; a line that is no system, or names one twice, is refused.
    #[test]
    fn a_reference_file_reads_into_its_systems() {
        let read = References::read("# systems\nconfig reference: CVE http://cve.mitre.org/cgi-bin/cvename.cgi?name=\nconfig reference: url  http://\n").expect("the systems");
        assert_eq!(
            read.systems.get("cve").map(String::as_str),
            Some("http://cve.mitre.org/cgi-bin/cvename.cgi?name=")
        );
        assert_eq!(read.systems.get("url").map(String::as_str), Some("http://"));
        for text in [
            "config reference: url\n",
            "config classification: a,b,1\n",
            "config reference: url a\nconfig reference: URL b\n",
        ] {
            assert!(References::read(text).is_err(), "{text}");
        }
    }
}
