// SPDX-License-Identifier: Apache-2.0

//! The project's administrators, as the image carries them: the ones whose
//! signature an update is accepted under (decision 0057, Q-352). The build
//! writes those the project's file admits -- its admissions checked there,
//! and the file itself a commit an administrator signed -- a line each, as
//! [`Administrator`]'s `Display` writes it, whose documentation is the
//! line's grammar: the name, the day the key was made, the day it expires,
//! and the key as OpenSSH writes it. Lines beginning with `#` are the header
//! every file atomos writes carries. The build writes the list with
//! [`written`] and the updater reads it with [`read`] (decision 0432).
//!
//! One reader takes every such list, [`listed`]: the image's, [`read`], and
//! the one an update's manifest declares of its version
//! ([`crate::manifest`], decision 0097). It takes each line only as the
//! writer writes it, and the list only as a whole: a line it refuses
//! refuses the list, said by the line's number and the field
//! ([`Error::Line`]), so that a machine whose list does not read takes no
//! update -- never the list without that line.

use atomos_vault::administrator::{self, Administrator, Day, PublicKey};

/// Where the build writes them.
pub const FILE: &str = "etc/atomos/administrators";

/// Where the build writes the public half of the project's recovery key
/// (Q-384), where it has one: what may give any approval of the velocity
/// brake alone, and what going from one administrator to two needs
/// (decision 0097). A line, the key as OpenSSH writes it, after the header.
pub const RECOVERY: &str = "etc/atomos/recovery";

/// Why the list does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A line that is no administrator of the list.
    #[error("line {line} is refused at its `{field}`")]
    Line {
        /// Its number, from one.
        line: usize,
        /// The field refused: [`Refused::field`] of `refused`.
        field: Field,
        /// What about it.
        #[source]
        refused: Refused,
    },
    /// The recovery key's file names no key, or more than one.
    #[error(
        "the recovery key the image carries is not one key as OpenSSH writes it, a line after \
         the header"
    )]
    Recovery,
    /// No administrator at all: nobody could sign an update.
    #[error(
        "the list carries no administrator, so no update can be signed under it: the project's \
         file lists its administrators (decision 0057)"
    )]
    Nobody,
}

/// A field of an administrator's line, by the name the line's grammar and
/// the project's file give it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    /// The administrator's name.
    Name,
    /// The day the key was made.
    Created,
    /// The day it expires.
    Expires,
    /// The key.
    Key,
}

impl std::fmt::Display for Field {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Name => "name",
            Self::Created => "created",
            Self::Expires => "expires",
            Self::Key => "key",
        })
    }
}

/// Why a line is no administrator of the list: each refusal of one field,
/// [`Refused::field`].
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// The line ends before the field.
    #[error(
        "the line ends before it: a line is the name, the day the key was made, the day it \
         expires and the key, a single space between each"
    )]
    Missing {
        /// The first field the line lacks.
        field: Field,
    },
    /// Not a name of the project's.
    #[error(
        "{written:?} is not a name of the project's: lowercase letters, digits and hyphens, a \
         letter first, no hyphen last, 63 at most"
    )]
    Name {
        /// What stands there.
        written: String,
    },
    /// A name an earlier line lists.
    #[error("{name} is listed on line {first} already: each administrator is listed once")]
    NamedTwice {
        /// The name.
        name: String,
        /// The line that lists it first.
        first: usize,
    },
    /// The day the key was made, which is no day of the calendar.
    #[error(transparent)]
    Created(administrator::Error),
    /// The day the key expires, which is no day of the calendar.
    #[error(transparent)]
    Expires(administrator::Error),
    /// Days no key has ([`Administrator::bounded`]): an expiry on or before
    /// the day the key was made, or more than a year after it.
    #[error(transparent)]
    Days(administrator::Error),
    /// Not an administrator's key.
    #[error(transparent)]
    Key(administrator::Error),
    /// A key in another form than the one OpenSSH writes.
    #[error("the key is not written as OpenSSH writes it: `ssh-ed25519 <base64>`, alone")]
    KeyForm,
    /// A key an earlier line lists.
    #[error("the key is listed on line {first} already: a key is one person's")]
    KeyTwice {
        /// The line that lists it first.
        first: usize,
    },
}

impl Refused {
    /// The field it refuses.
    #[must_use]
    pub fn field(&self) -> Field {
        match self {
            Self::Missing { field } => *field,
            Self::Name { .. } | Self::NamedTwice { .. } => Field::Name,
            Self::Created(_) => Field::Created,
            Self::Expires(_) | Self::Days(_) => Field::Expires,
            Self::Key(_) | Self::KeyForm | Self::KeyTwice { .. } => Field::Key,
        }
    }
}

/// The administrators `text`, a file the build writes, lists: every line
/// that is not empty and does not begin with `#`, lines separated by `\n`
/// alone.
///
/// # Errors
///
/// As [`listed`].
pub fn read(text: &str) -> Result<Vec<Administrator>, Error> {
    listed(
        text.split('\n')
            .enumerate()
            .map(|(index, line)| (index + 1, line))
            .filter(|(_, line)| !line.is_empty() && !line.starts_with('#')),
    )
}

/// The list of `administrators` as the build writes it into the image, a
/// line each in their order as [`Administrator`]'s `Display` writes one,
/// held to the updater's own reader, [`read`], so that nothing it refuses is
/// written (decision 0432). The header every file atomos writes carries is
/// the build's.
///
/// # Errors
///
/// As [`listed`], for a list the updater would refuse: of nobody, or one
/// with a name that is none of the project's, a name or a key twice, or
/// days a key may not have.
pub fn written(administrators: &[Administrator]) -> Result<String, Error> {
    let text = administrators
        .iter()
        .fold(String::new(), |mut text, administrator| {
            text.push_str(&administrator.to_string());
            text.push('\n');
            text
        });
    read(&text)?;
    Ok(text)
}

/// The administrators `lines` list, each line with its number: each in the
/// one way [`Administrator`]'s `Display` writes it, its name a name of the
/// project's, its days a key's ([`Administrator::bounded`]: expiring after
/// the day it was made, and a year at most from it), and no name and no key
/// twice.
///
/// # Errors
///
/// [`Error::Line`] at the first line that is not so, naming the field, and
/// [`Error::Nobody`] for a list of none: never a list without the line it
/// refuses.
pub fn listed<'a>(
    lines: impl IntoIterator<Item = (usize, &'a str)>,
) -> Result<Vec<Administrator>, Error> {
    let mut listed: Vec<(usize, Administrator)> = Vec::new();
    for (line, written) in lines {
        let administrator = entry(written)
            .and_then(|administrator| beside(&listed, administrator))
            .map_err(|refused| Error::Line {
                line,
                field: refused.field(),
                refused,
            })?;
        listed.push((line, administrator));
    }
    if listed.is_empty() {
        return Err(Error::Nobody);
    }
    Ok(listed
        .into_iter()
        .map(|(_, administrator)| administrator)
        .collect())
}

/// The administrator `text`, a line of a list, says by itself.
fn entry(text: &str) -> Result<Administrator, Refused> {
    let mut fields = text.splitn(4, ' ');
    let mut next = |field| fields.next().ok_or(Refused::Missing { field });
    let (name, created, expires, written_key) = (
        next(Field::Name)?,
        next(Field::Created)?,
        next(Field::Expires)?,
        next(Field::Key)?,
    );
    let name = crate::manifest::named((
        name,
        Refused::Name {
            written: name.to_owned(),
        },
    ))?;
    let created = created.parse::<Day>().map_err(Refused::Created)?;
    let expires = expires.parse::<Day>().map_err(Refused::Expires)?;
    let key = PublicKey::read(written_key).map_err(Refused::Key)?;
    if key.to_string() != written_key {
        return Err(Refused::KeyForm);
    }
    let administrator = Administrator {
        name,
        key,
        created,
        expires,
    };
    administrator.bounded().map_err(Refused::Days)?;
    Ok(administrator)
}

/// `administrator`, where no line of `listed` names them or holds their key.
fn beside(
    listed: &[(usize, Administrator)],
    administrator: Administrator,
) -> Result<Administrator, Refused> {
    for (first, before) in listed {
        if before.name == administrator.name {
            return Err(Refused::NamedTwice {
                name: administrator.name,
                first: *first,
            });
        }
        if before.key == administrator.key {
            return Err(Refused::KeyTwice { first: *first });
        }
    }
    Ok(administrator)
}

/// The recovery key `text` holds, as the build writes it: a line, the key
/// as OpenSSH writes it, after lines beginning with `#` -- lines separated
/// by `\n` alone, as the list's [`read`] and the manifest's `recovery` line
/// take them.
///
/// # Errors
///
/// [`Error::Recovery`] for none, more than one, or what is not a key.
pub fn recovery(text: &str) -> Result<PublicKey, Error> {
    administrator::carried(text).ok_or(Error::Recovery)
}

#[cfg(test)]
mod tests {
    use std::sync::LazyLock;

    use atomos_vault::administrator::{self, Administrator, Day, PrivateKey, PublicKey};

    use super::{Error, Field, Refused, listed, read, recovery};

    /// Keys of the tests', made once: as many as a list of the property
    /// test holds.
    static KEYS: LazyLock<Vec<PublicKey>> = LazyLock::new(|| {
        (0..6)
            .map(|_| {
                PrivateKey::generate()
                    .and_then(|key| key.public())
                    .expect("a key")
            })
            .collect()
    });

    /// The refusal of `text`, read as the image's list: the line and the
    /// cause.
    fn refused(text: &str) -> (usize, Refused) {
        match read(text) {
            Err(Error::Line {
                line,
                field,
                refused,
            }) => {
                assert_eq!(field, refused.field(), "{text:?}");
                (line, refused)
            }
            other => panic!("{text:?} read as {other:?}"),
        }
    }

    /// `list` as the one writer writes it, a line each.
    fn written(list: &[Administrator]) -> String {
        super::written(list).expect("written")
    }

    /// Verifies: decision 0432 point 2 and REQ-UPDATE-185. Technique:
    /// partition -- a list of nobody, a name with a space in it, a name
    /// twice. Oracle: specification -- the updater's own reader, over the
    /// lines laid out by hand: the writer refuses each with the very
    /// refusal the updater would give on the machine.
    #[test]
    fn the_writer_refuses_what_the_updater_would_refuse_with_its_refusal() {
        assert!(matches!(super::written(&[]), Err(Error::Nobody)));
        let named = |name: &str, key: usize| Administrator {
            name: name.to_owned(),
            key: KEYS[key].clone(),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        };
        for (list, by_hand) in [
            (
                vec![named("nick h", 0)],
                line("nick h", "2026-12-12", "2027-12-12"),
            ),
            (
                vec![named("nick", 0), named("nick", 1)],
                format!(
                    "{}nick 2026-12-12 2027-12-12 {}\n",
                    line("nick", "2026-12-12", "2027-12-12"),
                    KEYS[1]
                ),
            ),
        ] {
            let updater = atomos_error::said(&read(&by_hand).expect_err("refused"));
            let refused = super::written(&list).expect_err("refused");
            assert!(matches!(refused, Error::Line { .. }), "{refused:?}");
            assert_eq!(atomos_error::said(&refused), updater);
        }
    }

    /// A line of `name` and the days, with the first key.
    fn line(name: &str, created: &str, expires: &str) -> String {
        format!("{name} {created} {expires} {}\n", KEYS[0])
    }

    #[test]
    fn each_line_is_an_administrator_with_their_key_and_its_days() {
        // Partition: a list as the build writes it, header and blank line
        // before. Oracle: the grammar on `Administrator`'s `Display`.
        let text = format!(
            "# Written by atomos: updates.\n\n{}anna 2026-12-01 2027-12-01 {}\n",
            line("nick", "2026-12-12", "2027-12-12"),
            KEYS[1]
        );
        let listed = read(&text).expect("read");
        assert_eq!(
            listed,
            [
                Administrator {
                    name: "nick".to_owned(),
                    key: KEYS[0].clone(),
                    created: "2026-12-12".parse().expect("a day"),
                    expires: "2027-12-12".parse().expect("a day"),
                },
                Administrator {
                    name: "anna".to_owned(),
                    key: KEYS[1].clone(),
                    created: "2026-12-01".parse().expect("a day"),
                    expires: "2027-12-01".parse().expect("a day"),
                },
            ]
        );
        // Written as it was read: the one way of writing an entry.
        assert_eq!(
            format!("# Written by atomos: updates.\n\n{}", written(&listed)),
            text
        );
    }

    /// What a list of one line, `expires` against a `created` of
    /// 2026-12-12, comes to.
    #[derive(Debug, PartialEq, Eq)]
    enum Comes {
        /// Read.
        Taken,
        /// Refused as expiring on or before the day it was made.
        Backwards,
        /// Refused as good for longer than a year.
        Unbounded,
    }

    #[test]
    fn a_key_expires_after_the_day_it_was_made_and_a_year_from_it_at_most() {
        // Boundary values of `expires` against `created`: the day itself
        // and the day before are refused, the day after taken; a year to
        // the day taken, a day more refused (Q-389).
        let created: Day = "2026-12-12".parse().expect("a day");
        for (expires, expected) in [
            ("2026-12-11", Comes::Backwards),
            ("2026-12-12", Comes::Backwards),
            ("2026-12-13", Comes::Taken),
            ("2027-12-12", Comes::Taken),
            ("2027-12-13", Comes::Unbounded),
        ] {
            let came = match read(&line("nick", "2026-12-12", expires)) {
                Ok(listed) if listed[0].expires.to_string() == expires => Comes::Taken,
                Err(Error::Line {
                    line: 1,
                    field: Field::Expires,
                    refused: Refused::Days(administrator::Error::Backwards { created: at, .. }),
                }) if at == created => Comes::Backwards,
                Err(Error::Line {
                    line: 1,
                    field: Field::Expires,
                    refused: Refused::Days(administrator::Error::Unbounded { created: at, .. }),
                }) if at == created => Comes::Unbounded,
                other => panic!("{expires}: {other:?}"),
            };
            assert_eq!(came, expected, "{expires}");
        }
    }

    #[test]
    fn no_name_and_no_key_stands_twice_and_the_second_line_is_named() {
        // Equivalence classes of a list's uniqueness: a name twice, a key
        // twice under another name -- each refused at its second line,
        // naming the first.
        let twice = format!(
            "# header\n{}nick 2026-12-01 2027-12-01 {}\n",
            line("nick", "2026-12-12", "2027-12-12"),
            KEYS[1]
        );
        let (at, cause) = refused(&twice);
        assert_eq!(at, 3);
        assert_eq!(cause.field(), Field::Name);
        assert!(
            matches!(&cause, Refused::NamedTwice { name, first: 2 } if name == "nick"),
            "{cause:?}"
        );
        let shared = format!(
            "{}{}",
            line("nick", "2026-12-12", "2027-12-12"),
            line("anna", "2026-12-12", "2027-12-12")
        );
        let (at, cause) = refused(&shared);
        assert_eq!((at, cause.field()), (2, Field::Key));
        assert!(matches!(cause, Refused::KeyTwice { first: 1 }), "{cause:?}");
    }

    #[test]
    fn a_name_is_a_name_of_the_project_s() {
        // Boundary values of the name grammar: 63 characters taken, 64
        // refused; a capital, a hyphen last, a digit first, none at all.
        let longest = format!("a{}", "b".repeat(62));
        assert_eq!(
            read(&line(&longest, "2026-12-12", "2027-12-12")).expect("read")[0].name,
            longest
        );
        for name in [
            format!("{longest}c"),
            "Nick".to_owned(),
            "nick-".to_owned(),
            "0nick".to_owned(),
            String::new(),
        ] {
            let (at, cause) = refused(&line(&name, "2026-12-12", "2027-12-12"));
            assert_eq!((at, cause.field()), (1, Field::Name));
            assert!(
                matches!(&cause, Refused::Name { written } if *written == name),
                "{name}: {cause:?}"
            );
        }
    }

    #[test]
    fn a_line_cut_short_is_refused_at_the_first_field_it_lacks() {
        // Each prefix of a line, by the field it ends before.
        for (text, field) in [
            ("nick\n", Field::Created),
            ("nick 2026-12-12\n", Field::Expires),
            ("nick 2026-12-12 2027-12-12\n", Field::Key),
        ] {
            let (at, cause) = refused(text);
            assert_eq!((at, cause.field()), (1, field), "{text}");
            assert!(
                matches!(cause, Refused::Missing { field: missing } if missing == field),
                "{text}"
            );
        }
    }

    #[test]
    fn a_day_or_a_key_that_does_not_read_is_refused_at_its_field() {
        // Each field's invalid partition: no day of the calendar, a word,
        // a key of another kind, a key with a comment or a space more, and
        // a line ended by a carriage return besides.
        for (text, field) in [
            (line("nick", "2026-02-30", "2027-12-12"), Field::Created),
            (line("nick", "2026-12-12", "someday"), Field::Expires),
            (line("nick", "2026-12-12 ", "2027-12-12"), Field::Expires),
        ] {
            let (at, cause) = refused(&text);
            assert_eq!((at, cause.field()), (1, field), "{text}");
            assert!(
                matches!(
                    cause,
                    Refused::Created(administrator::Error::Day { .. })
                        | Refused::Expires(administrator::Error::Day { .. })
                ),
                "{text}: {cause:?}"
            );
        }
        let (_, cause) = refused("nick 2026-12-12 2027-12-12 ssh-rsa AAAA\n");
        assert!(matches!(cause, Refused::Key(_)), "{cause:?}");
        assert_eq!(cause.field(), Field::Key);
        for written in [
            format!("{} comment", KEYS[0]),
            format!("{}\r", KEYS[0]),
            format!("{}", KEYS[0]).replacen(' ', "  ", 1),
        ] {
            let (_, cause) = refused(&format!("nick 2026-12-12 2027-12-12 {written}\n"));
            assert!(matches!(cause, Refused::KeyForm), "{written:?}: {cause:?}");
            assert_eq!(cause.field(), Field::Key);
        }
    }

    #[test]
    fn a_refused_line_refuses_the_whole_list_and_is_said_by_its_number_and_field() {
        // The contract: a list with a line it refuses is refused whole --
        // first, among or last of good lines -- never read without it.
        let good = [
            line("nick", "2026-12-12", "2027-12-12"),
            format!("anna 2026-12-01 2027-12-01 {}\n", KEYS[1]),
        ];
        let bad = format!("eve 2026-12-12 2026-12-01 {}\n", KEYS[2]);
        for at in 0..=good.len() {
            let mut lines = good.to_vec();
            lines.insert(at, bad.clone());
            let text = format!("# Written by atomos: updates.\n{}", lines.concat());
            let error = read(&text).expect_err("refused whole");
            assert!(
                matches!(error, Error::Line { line, .. } if line == at + 2),
                "{}",
                atomos_error::said(&error)
            );
            assert_eq!(
                atomos_error::said(&error),
                format!(
                    "line {} is refused at its `expires`: eve's key is said to expire on \
                     2026-12-01, not after the day it was made, 2026-12-12: a key that signs on \
                     no day",
                    at + 2
                )
            );
        }
        // And a list of nobody, or of a header alone.
        for nobody in ["", "# nobody\n", "\n\n"] {
            assert!(matches!(read(nobody), Err(Error::Nobody)), "{nobody:?}");
        }
        assert!(
            Error::Nobody
                .to_string()
                .contains("carries no administrator")
        );
    }

    #[test]
    fn the_cause_of_each_refusal_is_said_once_by_its_field() {
        // Each refusal's text, as the updater says it: the line and the
        // field in the line's error, the cause beneath it, said once -- a
        // day's, a key's or the days' own reason as the vault says it.
        let said = |text: &str| atomos_error::said(&read(text).expect_err("refused"));
        assert_eq!(
            said("nick 2026-12-12\n"),
            "line 1 is refused at its `expires`: the line ends before it: a line is the name, \
             the day the key was made, the day it expires and the key, a single space between \
             each"
        );
        assert_eq!(
            said(&line("Nick", "2026-12-12", "2027-12-12")),
            "line 1 is refused at its `name`: \"Nick\" is not a name of the project's: \
             lowercase letters, digits and hyphens, a letter first, no hyphen last, 63 at most"
        );
        assert_eq!(
            said(&line("nick", "2026-02-30", "2027-12-12")),
            "line 1 is refused at its `created`: \"2026-02-30\" is not a date of the calendar, \
             written YYYY-MM-DD"
        );
        assert!(
            said("nick 2026-12-12 2027-12-12 ssh-rsa AAAA\n").starts_with(
                "line 1 is refused at its `key`: this is not an administrator's key: "
            )
        );
        assert_eq!(
            said(&line("nick", "2026-12-12", "2027-12-13")),
            "line 1 is refused at its `expires`: nick's key is said to be good from 2026-12-12 \
             to the day before 2027-12-13: longer than a key is good for, a year at most \
             (Q-389)"
        );
        assert_eq!(
            said(&format!(
                "{}{}",
                line("nick", "2026-12-12", "2027-12-12"),
                line("anna", "2026-12-12", "2027-12-12")
            )),
            "line 2 is refused at its `key`: the key is listed on line 1 already: a key is one \
             person's"
        );
        assert_eq!(
            said(&format!(
                "{}{}",
                line("nick", "2026-12-12", "2027-12-12"),
                line("nick", "2026-12-12", "2027-12-12")
            )),
            "line 2 is refused at its `name`: nick is listed on line 1 already: each \
             administrator is listed once"
        );
        assert_eq!(
            said(&format!("nick 2026-12-12 2027-12-12 {} x\n", KEYS[0])),
            "line 1 is refused at its `key`: the key is not written as OpenSSH writes it: \
             `ssh-ed25519 <base64>`, alone"
        );
    }

    #[test]
    fn the_numbers_a_caller_gives_are_the_numbers_said() {
        // A list of lines numbered by its caller -- an update's manifest
        // numbers them by its own lines.
        let text = line("nick", "2026-12-12", "2026-12-12");
        let error = listed([(13, text.trim_end())]).expect_err("refused");
        assert!(
            matches!(error, Error::Line { line: 13, .. }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(matches!(listed([]), Err(Error::Nobody)));
    }

    #[test]
    fn the_recovery_key_is_one_key_after_the_header() {
        let public = KEYS[0].clone();
        let text = format!("# Written by atomos: updates.\n\n{public}\n");
        assert_eq!(recovery(&text).expect("read"), public);
        for wrong in [
            "# header\n".to_owned(),
            format!("{public}\n{public}\n"),
            "ssh-ed25519 AAAA\n".to_owned(),
            format!("{public} comment\n"),
            // Boundary of the line's end: a carriage return before it is
            // no part of the one form, as in the manifest's line.
            format!("# Written by atomos: updates.\r\n{public}\r\n"),
        ] {
            assert!(
                matches!(recovery(&wrong), Err(Error::Recovery)),
                "{wrong:?}"
            );
        }
        assert!(Error::Recovery.to_string().contains("one key"));
    }

    /// A list the grammar allows: distinct names of the project's, each
    /// with a key of its own, made on some day and good for a day to a
    /// year from it.
    fn lists() -> impl proptest::strategy::Strategy<Value = Vec<Administrator>> {
        use proptest::prelude::Strategy as _;
        let names =
            proptest::collection::btree_set("[a-z]([a-z0-9-]{0,61}[a-z0-9])?", 1..=KEYS.len());
        let days = proptest::collection::vec((0_i64..80_000, 1_i64..=365), KEYS.len());
        (
            names,
            days,
            proptest::sample::subsequence(KEYS.clone(), KEYS.len()),
        )
            .prop_map(|(names, days, keys)| {
                names
                    .into_iter()
                    .zip(days)
                    .zip(keys)
                    .map(|((name, (made, good)), key)| {
                        let created = Day::at(0).days_later(made);
                        Administrator {
                            name,
                            key,
                            created,
                            expires: created.days_later(good),
                        }
                    })
                    .collect::<Vec<_>>()
            })
            .prop_shuffle()
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_list_written_reads_back_as_itself(list in lists()) {
            // Property, oracle the grammar: what the one writer writes,
            // the one reader reads as the same list, in its order -- and
            // writes again to the same text.
            let text = written(&list);
            let again = read(&format!("# Written by atomos: updates.\n\n{text}")).expect("read");
            proptest::prop_assert_eq!(&again, &list);
            proptest::prop_assert_eq!(written(&again), text);
        }
    }
}
