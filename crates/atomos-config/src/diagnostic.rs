// SPDX-License-Identifier: Apache-2.0

//! A configuration's refusal as a person reads it, the way a compiler shows
//! a diagnostic (D-20261225-0413-6; the rustc-dev-guide, "Errors and
//! lints"): the faulty line, the place, a suggestion for the mend, and never
//! a secret.
//!
//! ```text
//! error[value-refused]: networks.pppoe.password: not a usable entry name
//!   --> ./gw01.atomos.yaml:56:17
//!    |
//! 56 |       password: ********
//!    |                 ^^^^^^^^
//!    = expected: vault:<entry>, such as vault:wifi-passphrase
//!    = found:    an entry name with a space in it
//!    = help: an entry is named as everything is ...
//! ```
//!
//! The header is the catalogue's label, the field's path and what is wrong;
//! under it the file, the line and the column, the line itself with what is
//! refused marked beneath it, and for a contradiction each other place with
//! its own line; then what was expected, what was found and what to do. The
//! line is the file's as written but for its values: each is masked
//! ([`atomos_yaml::excerpt`]), one asterisk a character, and a value that
//! may be a secret -- under a field a secret is referred to in, or under a
//! key nobody knows -- a fixed number of them ([`shown`]). What `found:`
//! says is the refusal's own words, which quote a value only where the
//! schema knows its field holds no secret (CONTRIBUTING.md §6).
//!
//! This is the one rendering of a refusal for a person (D-20261223-0309):
//! every command says a configuration's refusals through it, each refusal of
//! a run once, and the count after them. What it renders is
//! `atomos-output`'s typed [`atomos_output::Diagnostic`], which the one
//! writer lays out: the gutter, the hanging step and the wrapping are its,
//! never a second indentation here. A finding held until it is acknowledged
//! and a choice not written are diagnostics too, their places said in
//! words ([`Diagnostic::at`]) and what to copy a block
//! ([`Diagnostic::block`]) that is never wrapped or re-indented.

use atomos_yaml::excerpt::{Excerpt, Mask, excerpt};

use crate::error::Location;
use crate::schema::text::{self, TextField};

/// A refusal, as it is shown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Its entry of the catalogue: its label's identifier.
    pub entry: &'static atomos_catalogue::Entry,
    /// What is wrong: the field's path first, where it has one.
    pub message: String,
    /// The place it is about, where it has one.
    pub primary: Option<Place>,
    /// The other places a contradiction is between.
    pub related: Vec<Place>,
    /// What would have been taken.
    pub expected: Option<String>,
    /// What was there instead, as the refusal says it.
    pub found: Option<String>,
    /// What to write: the mend, or the name meant.
    pub help: Option<String>,
    /// A field whose value the line shows as a secret's, beside those a
    /// secret is referred to in: a key nobody knows, which may be the name
    /// of a secret's field mistyped.
    pub withheld: Vec<String>,
    /// The place it is about said in words, where no line and column of it
    /// are shown: `gw.atomos.yaml, line 20, services.speaks`, or where a
    /// choice not written goes.
    pub at: Option<String>,
    /// Lines to be written where [`Diagnostic::at`] says: shown in the
    /// gutter, unnumbered, as they would stand there.
    pub inserted: Option<atomos_output::Verbatim>,
    /// What else is said of it, each a `=` line, before what was expected,
    /// found and to be done.
    pub notes: Vec<String>,
    /// What to copy, last: an acknowledgement, a command line -- never
    /// wrapped or re-indented.
    pub block: Option<atomos_output::Verbatim>,
}

/// A place a diagnostic points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The file, as the command names it.
    pub path: String,
    /// Where in it, where that is known.
    pub location: Option<Location>,
    /// What this place contributes, said beside its mark.
    pub note: Option<String>,
}

impl Place {
    /// Where it is, as every place is said ([`At`]).
    #[must_use]
    pub fn at(&self) -> At<'_> {
        At::of(&self.path, self.location)
    }
}

/// A place in a file as atomos says every place -- a refusal's, and where a
/// listing says a thing is written -- in the form compilers say theirs in
/// (the GNU Coding Standards, "Formatting Error Messages"; rustc's `-->`
/// line): `path:line:column`, `path:line` where the column is not known,
/// and the path alone where the line is not either. A column is known only
/// on a line: the constructors make no other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct At<'a> {
    /// The file, as the command names it.
    path: &'a str,
    /// Its line, and the column on it, where they are known.
    line: Option<(u64, Option<u64>)>,
}

impl<'a> At<'a> {
    /// The file `path`, at `location` where it is known.
    #[must_use]
    pub fn of(path: &'a str, location: Option<Location>) -> Self {
        Self {
            path,
            line: location.map(|location| (location.line, Some(location.column))),
        }
    }

    /// The line `line` of the file `path`, its column not known.
    #[must_use]
    pub const fn line(path: &'a str, line: u64) -> Self {
        Self {
            path,
            line: Some((line, None)),
        }
    }
}

impl std::fmt::Display for At<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.path)?;
        match self.line {
            Some((line, Some(column))) => write!(formatter, ":{line}:{column}"),
            Some((line, None)) => write!(formatter, ":{line}"),
            None => Ok(()),
        }
    }
}

/// The fields a secret is referred to in (`vault:<entry>`): their values
/// are shown as a secret's whatever is written there. `atomos-config`'s
/// test `tests/registry` holds the list to the schema registry: every field
/// of the type [`crate::schema::VaultRef`], described as a secret's, and no
/// other.
pub const SECRET_FIELDS: &[&str] = &[
    "dyndns.key",
    "dyndns.password",
    "location.key",
    "networks.pppoe.password",
    "networks.wifi.passphrase",
    "services.metrics.bearer_token",
    "threats.key",
    "workloads.environment.secret",
    "workloads.environment.secret_file",
    "workloads.generated",
    "workloads.metrics.bearer_token",
    "workloads.secret_files",
];

/// How a value at `path` is shown in a refusal's line: one asterisk a
/// character, or -- under a field a secret is referred to in, under a field
/// of text or the SSH keys' field, into which a person may paste one
/// ([`TextField`], [`text::SSH_KEYS`]), or under one of the fields
/// `withheld` -- [`atomos_yaml::excerpt::WHOLE`] of them, so that not even
/// its length is shown.
#[must_use]
pub fn shown(path: &str, withheld: &[String]) -> Mask {
    let under = |field: &str| {
        path == field
            || path
                .strip_prefix(field)
                .is_some_and(|rest| rest.starts_with('.'))
    };
    if SECRET_FIELDS.iter().any(|field| under(field))
        || TextField::ALL.iter().any(|field| under(field.word()))
        || under(text::SSH_KEYS)
        || withheld.iter().any(|field| under(field))
    {
        Mask::Whole
    } else {
        Mask::Each
    }
}

impl Diagnostic {
    /// A diagnostic of `entry` saying `message`, with nothing else yet.
    #[must_use]
    pub const fn new(entry: &'static atomos_catalogue::Entry, message: String) -> Self {
        Self {
            entry,
            message,
            primary: None,
            related: Vec::new(),
            expected: None,
            found: None,
            help: None,
            withheld: Vec::new(),
            at: None,
            inserted: None,
            notes: Vec::new(),
            block: None,
        }
    }

    /// The diagnostic as the one writer lays it out, each place's line
    /// read from the text `source` gives for its file -- the text the
    /// command read, never the file again -- and shown without it where it
    /// gives none.
    #[must_use]
    pub fn rendered(&self, source: &dyn Fn(&str) -> Option<String>) -> atomos_output::Diagnostic {
        let mut shown = atomos_output::Diagnostic::new(self.message.clone());
        for (index, place) in self.primary.iter().chain(&self.related).enumerate() {
            let at = place.at().to_string();
            if index == 0 {
                shown.place(at);
            } else {
                shown.related(at);
            }
            match self.excerpt(place, source) {
                Some(excerpt) => {
                    shown.excerpt(atomos_output::Excerpt {
                        number: excerpt.line,
                        text: excerpt.text,
                        marked: excerpt.marked,
                        primary: index == 0,
                        note: place.note.clone(),
                    });
                }
                None => {
                    if let Some(note) = &place.note {
                        shown.said(format!("note: {note}"));
                    }
                }
            }
        }
        if let Some(at) = &self.at {
            shown.place(at.clone());
        }
        if let Some(inserted) = &self.inserted {
            shown.inserted(inserted);
        }
        for note in &self.notes {
            shown.said(note.clone());
        }
        let said = [
            ("expected: ", &self.expected),
            ("found:    ", &self.found),
            ("help: ", &self.help),
        ];
        for (label, text) in said {
            if let Some(text) = text {
                shown.said(format!("{label}{text}"));
            }
        }
        if let Some(block) = &self.block {
            shown.block(block.clone());
        }
        shown
    }

    /// The line `place` is at, masked, where its file's text is given and
    /// holds the line.
    fn excerpt(&self, place: &Place, source: &dyn Fn(&str) -> Option<String>) -> Option<Excerpt> {
        let location = place.location?;
        let text = source(&place.path)?;
        let withheld = &self.withheld;
        excerpt(
            &text,
            (location.line, location.column),
            &|path: &[&str]| shown(&path.join("."), withheld),
        )
    }
}

#[cfg(test)]
mod tests {
    use atomos_yaml::excerpt::Mask;

    use super::{At, Diagnostic, Place, shown};
    use crate::error::Location;

    /// The predicate's table: every kind of place a value may stand at.
    #[test]
    fn a_value_is_masked_whole_under_a_secret_s_field_or_a_key_withheld() {
        let table: &[(&str, Option<&str>, Mask)] = &[
            ("networks.pppoe.password", None, Mask::Whole),
            ("networks.wifi.passphrase", None, Mask::Whole),
            ("threats.key", None, Mask::Whole),
            // Below such a field -- a list or a table written where the
            // reference belongs -- as well.
            ("networks.pppoe.password.x", None, Mask::Whole),
            // A field whose name begins as a secret's does is not one.
            ("networks.pppoe.password_hint", None, Mask::Each),
            ("networks.pppoe.user", None, Mask::Each),
            // A list's entries are where the list is.
            ("workloads.environment.secret", None, Mask::Whole),
            ("workloads.environment.secret_file", None, Mask::Whole),
            ("workloads.environment.name", None, Mask::Each),
            ("workloads.secret_files", None, Mask::Whole),
            ("hostname", None, Mask::Each),
            // A field of text, wherever it is written, and below it; a
            // field whose name begins as one's does is not one.
            ("description", None, Mask::Whole),
            ("roles.description", None, Mask::Whole),
            ("acknowledge.because", None, Mask::Whole),
            ("emergency_contacts.duty", None, Mask::Whole),
            ("title.x", None, Mask::Whole),
            ("ssh.users.keys", None, Mask::Whole),
            ("ssh.users.user", None, Mask::Each),
            ("descriptions", None, Mask::Each),
            ("acknowledge.warning", None, Mask::Each),
            // A key nobody knows, and what is under it.
            ("dns.feeds_key", Some("dns.feeds_key"), Mask::Whole),
            ("dns.feeds_key.a", Some("dns.feeds_key"), Mask::Whole),
            ("dns.upstream", Some("dns.feeds_key"), Mask::Each),
        ];
        for (path, withheld, mask) in table {
            let withheld: Vec<String> = withheld.iter().map(|field| (*field).to_owned()).collect();
            assert_eq!(shown(path, &withheld), *mask, "{path} {withheld:?}");
        }
        // Every key not taken in the file at once: the line of another
        // refusal hides what is under each.
        let two = ["a.pasword".to_owned(), "dns.feeds_key".to_owned()];
        assert_eq!(shown("a.pasword", &two), Mask::Whole);
        assert_eq!(shown("dns.feeds_key", &two), Mask::Whole);
        assert_eq!(shown("a.user", &two), Mask::Each);
    }

    fn source(text: &'static str) -> impl Fn(&str) -> Option<String> {
        move |path: &str| (path == "gw.yaml").then(|| text.to_owned())
    }

    #[test]
    fn a_refusal_shows_its_line_masked_and_marked_with_what_to_do() {
        let mut said = Diagnostic::new(
            &crate::warnings::VALUE_REFUSED,
            "networks.pppoe.password: not a usable entry name".to_owned(),
        );
        said.primary = Some(Place {
            path: "gw.yaml".to_owned(),
            location: Some(Location {
                line: 3,
                column: 17,
            }),
            note: None,
        });
        said.expected = Some("vault:<entry>".to_owned());
        said.found = Some("an entry name with a space in it".to_owned());
        said.help = Some("name the entry".to_owned());
        let text = "networks:\n  - pppoe:\n      password: vault:isp XYZZY\n";
        let rendered = said.rendered(&source(text));
        let body = rendered.laid_out(None);
        assert_eq!(
            rendered.header(),
            "networks.pppoe.password: not a usable entry name"
        );
        assert_eq!(
            body,
            [
                " --> gw.yaml:3:17",
                "  |",
                "3 |       password: ********",
                "  |                 ^^^^^^^^",
                "  = expected: vault:<entry>",
                "  = found:    an entry name with a space in it",
                "  = help: name the entry",
            ]
        );
        assert!(!body.concat().contains("XYZZY"));
    }

    #[test]
    fn a_contradiction_shows_each_of_its_places_and_a_file_not_given_by_its_place() {
        let mut said = Diagnostic::new(&crate::warnings::CONTRADICTION, "two".to_owned());
        said.primary = Some(Place {
            path: "gw.yaml".to_owned(),
            location: Some(Location { line: 1, column: 1 }),
            note: Some("this".to_owned()),
        });
        said.related = vec![
            Place {
                path: "gw.yaml".to_owned(),
                location: Some(Location {
                    line: 12,
                    column: 4,
                }),
                note: Some("and that".to_owned()),
            },
            Place {
                path: "other.yaml".to_owned(),
                location: Some(Location { line: 2, column: 1 }),
                note: Some("and this too".to_owned()),
            },
        ];
        let text = "a: 1\n\n\n\n\n\n\n\n\n\n\nb: [x]\n";
        let body = said.rendered(&source(text)).laid_out(None);
        assert_eq!(
            body,
            [
                "  --> gw.yaml:1:1",
                "   |",
                " 1 | a: *",
                "   | ^ this",
                "  ::: gw.yaml:12:4",
                "   |",
                "12 | b: [*]",
                "   |    --- and that",
                "  ::: other.yaml:2:1",
                "   = note: and this too",
            ]
        );
        // A refusal with no place says what it is alone.
        let alone = Diagnostic::new(&crate::warnings::SCHEMA_MISMATCH, "not YAML".to_owned());
        assert_eq!(
            alone.rendered(&source("")).laid_out(None),
            Vec::<String>::new()
        );
    }

    /// Verifies: REQ-CONFIG-708. Technique: partition -- a line and its column, a line alone,
    /// neither. Oracle: the GNU Coding Standards' form, by hand.
    ///
    /// Every place is said in the one form, as much of it as is known.
    #[test]
    fn a_place_is_said_as_its_file_its_line_and_its_column_as_far_as_each_is_known() {
        let location = Location { line: 4, column: 9 };
        assert_eq!(At::of("gw.yaml", Some(location)).to_string(), "gw.yaml:4:9");
        assert_eq!(At::line("gw.yaml", 4).to_string(), "gw.yaml:4");
        assert_eq!(At::of("gw.yaml", None).to_string(), "gw.yaml");
        let place = Place {
            path: "gw.yaml".to_owned(),
            location: Some(location),
            note: None,
        };
        assert_eq!(place.at(), At::of("gw.yaml", Some(location)));
    }
}
