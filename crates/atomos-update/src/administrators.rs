// SPDX-License-Identifier: Apache-2.0

//! The project's administrators, as the image carries them: the ones whose
//! signature an update is accepted under (decision 0057, Q-352). The build
//! writes those the project's file admits -- its admissions checked there,
//! and the file itself a commit an administrator signed -- a line each: the
//! name, the day the key was made, the day it expires, and the key as
//! OpenSSH writes it. Lines beginning with `#` are the header every file
//! atomos writes carries. The build writes the list with [`written`] and
//! the updater reads it with [`read`].

use atomos_vault::administrator::{Administrator, PublicKey};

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
    /// A line that is no administrator.
    #[error("line {line} of the administrators the image carries is {why}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What about it.
        why: String,
    },
    /// The recovery key's file names no key, or more than one.
    #[error(
        "the recovery key the image carries is not one key as OpenSSH writes it, a line after \
         the header"
    )]
    Recovery,
    /// No administrator at all: nobody could sign an update.
    #[error(
        "the image carries no administrator, so no update can be signed for it: the project's \
         file lists its administrators (decision 0057)"
    )]
    Nobody,
}

/// The administrators `text` lists.
///
/// # Errors
///
/// [`Error::Line`] for a line that is not a name, two days and a key, and
/// [`Error::Nobody`] for a list of none.
pub fn read(text: &str) -> Result<Vec<Administrator>, Error> {
    let mut listed = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        listed.push(entry(index + 1, line)?);
    }
    if listed.is_empty() {
        return Err(Error::Nobody);
    }
    Ok(listed)
}

/// The recovery key `text` holds, as the build writes it: a line, the key
/// as OpenSSH writes it, after lines beginning with `#`.
///
/// # Errors
///
/// [`Error::Recovery`] for none, more than one, or what is not a key.
pub fn recovery(text: &str) -> Result<PublicKey, Error> {
    let mut keys = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let (Some(written), None) = (keys.next(), keys.next()) else {
        return Err(Error::Recovery);
    };
    PublicKey::read(written)
        .ok()
        .filter(|key| key.to_string() == written)
        .ok_or(Error::Recovery)
}

/// What the writer refuses: administrators [`read`] would not read back as
/// themselves.
#[derive(Debug, thiserror::Error)]
pub enum Unwritable {
    /// A list the updater would refuse as it reads it.
    #[error("the updater would refuse the administrators the image is to carry")]
    Refused(#[source] Error),
    /// An administrator the updater would read as another, or not at all:
    /// one whose name holds a line's end, begins with `#`, or holds
    /// another administrator's days and key.
    #[error("the updater would read the administrator {name:?} as another, or not at all")]
    Misread {
        /// The administrator's name.
        name: String,
    },
}

/// The list of `administrators` as the build writes it into the image, a
/// line each in their order, as [`Administrator::line`] writes one -- the
/// one way of writing an administrator, which an update's manifest
/// declares too (decision 0097) -- held to the updater's own reader, so
/// that nothing it refuses or reads otherwise is written, and read back by
/// [`read`] as the same administrators. The header every file atomos
/// writes carries is the build's.
///
/// # Errors
///
/// [`Unwritable::Refused`] for a list the updater refuses -- of nobody, or
/// one whose days or key a space in a name puts out of their place -- and
/// [`Unwritable::Misread`] for one it would read as other administrators.
pub fn written(administrators: &[Administrator]) -> Result<String, Unwritable> {
    let mut text = String::new();
    for administrator in administrators {
        text.push_str(&administrator.line());
        text.push('\n');
    }
    let listed = read(&text).map_err(Unwritable::Refused)?;
    // The first administrator not read back in their place: the list reads
    // as these administrators exactly where there is none.
    if let Some((_, one)) = administrators
        .iter()
        .enumerate()
        .find(|(place, one)| listed.get(*place) != Some(*one))
    {
        return Err(Unwritable::Misread {
            name: one.name.clone(),
        });
    }
    Ok(text)
}

/// The administrator line `number` of a list, `text`, says, as
/// [`Administrator::line`] writes them.
///
/// # Errors
///
/// [`Error::Line`] for what is not a name, two days and a key.
pub(crate) fn entry(number: usize, text: &str) -> Result<Administrator, Error> {
    Administrator::read_line(text).map_err(|error| Error::Line {
        line: number,
        why: atomos_error::said(&error),
    })
}

#[cfg(test)]
mod tests {
    use atomos_vault::administrator::{Administrator, PrivateKey};

    use super::{Error, Unwritable, read, recovery, written};

    #[test]
    fn each_line_is_an_administrator_with_their_key_and_its_days() {
        let key = PrivateKey::generate().expect("a key");
        let public = key.public().expect("its public half");
        let text =
            format!("# Written by atomos: updates.\n\nnick 2026-12-12 2027-12-12 {public}\n");
        let listed = read(&text).expect("read");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name, "nick");
        assert_eq!(listed[0].created.to_string(), "2026-12-12");
        assert_eq!(listed[0].expires.to_string(), "2027-12-12");
        assert_eq!(listed[0].key, public);
        // Written as it was read: the one way of writing an entry.
        assert_eq!(
            written(&listed).expect("written"),
            text.lines()
                .last()
                .map(|last| format!("{last}\n"))
                .expect("a line")
        );
    }

    /// Verifies: REQ-UPDATE-185. Technique: partition and boundary -- an
    /// empty file, one byte, a line of a name alone, an administrator
    /// listed twice. Oracle: specification -- a list of nobody is no list,
    /// a line that is no administrator is refused by its number, and an
    /// administrator said twice is read as said, the image's list being
    /// the project's file in its order.
    #[test]
    fn an_empty_list_or_a_line_of_one_word_is_refused() {
        assert!(matches!(read(""), Err(Error::Nobody)));
        assert!(matches!(read("\n"), Err(Error::Nobody)));
        assert!(matches!(read("n"), Err(Error::Line { line: 1, .. })));
        assert!(matches!(
            read("# header\nnick\n"),
            Err(Error::Line { line: 2, .. })
        ));
        let public = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let once = format!("nick 2026-12-12 2027-12-12 {public}\n");
        let listed = read(&once.repeat(2)).expect("read");
        assert_eq!(listed.len(), 2);
        assert_eq!(written(&listed).expect("written"), once.repeat(2));
    }

    #[test]
    fn the_recovery_key_is_one_key_after_the_header() {
        let public = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let text = format!("# Written by atomos: updates.\n\n{public}\n");
        assert_eq!(recovery(&text).expect("read"), public);
        for wrong in [
            "# header\n".to_owned(),
            format!("{public}\n{public}\n"),
            "ssh-ed25519 AAAA\n".to_owned(),
            format!("{public} comment\n"),
        ] {
            assert!(matches!(recovery(&wrong), Err(Error::Recovery)), "{wrong}");
        }
        assert!(Error::Recovery.to_string().contains("one key"));
    }

    #[test]
    fn a_line_that_is_no_administrator_is_refused_by_its_number() {
        let key = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        assert_eq!(
            refused("# header\nnick 2026-12-12\n"),
            "line 2 of the administrators the image carries is not a name, the day its key was \
             made, the day it expires and the key"
        );
        assert!(refused(&format!("nick 2026-02-30 2027-12-12 {key}\n")).contains("2026-02-30"));
        assert!(refused(&format!("nick 2026-12-12 someday {key}\n")).contains("someday"));
        assert!(
            refused("nick 2026-12-12 2027-12-12 ssh-rsa AAAA\n").contains("administrator's key")
        );
        assert!(matches!(read("# nobody\n"), Err(Error::Nobody)));
    }

    /// An administrator named `name`, of `key`, whose key was made on
    /// 2026-12-12 and expires on 2027-12-12.
    fn named(name: &str, key: &atomos_vault::administrator::PublicKey) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: key.clone(),
            created: "2026-12-12".parse().expect("a day"),
            expires: "2027-12-12".parse().expect("a day"),
        }
    }

    /// Verifies: decision 0432 point 2 and REQ-UPDATE-185. Technique:
    /// partition -- a name with a space in it, a list of nobody. Oracle:
    /// specification -- the updater's own reader, over the line laid out
    /// by hand: the writer refuses each with the very refusal the updater
    /// would give on the machine, said whole.
    #[test]
    fn the_writer_refuses_what_the_updater_would_refuse_with_its_refusal() {
        let key = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let by_hand = format!("Nick H 2026-12-12 2027-12-12 {key}\n");
        let updater = atomos_error::said(&read(&by_hand).expect_err("a space"));
        assert!(
            updater.starts_with("line 1 of the administrators"),
            "{updater}"
        );
        let refused = written(&[named("Nick H", &key)]).expect_err("a space");
        assert!(matches!(
            refused,
            Unwritable::Refused(Error::Line { line: 1, .. })
        ));
        assert_eq!(
            atomos_error::said(&refused),
            format!("the updater would refuse the administrators the image is to carry: {updater}")
        );
        assert!(matches!(
            written(&[]),
            Err(Unwritable::Refused(Error::Nobody))
        ));
    }

    /// Verifies: decision 0432 point 2 and REQ-UPDATE-185. Technique:
    /// partition -- a name that holds another administrator's days and
    /// key, one that holds another's whole line and a line's end, one
    /// beginning with `#` after an administrator read as written. Oracle:
    /// specification -- the updater reads each as another administrator,
    /// or as a remark: refused, by the name, never written.
    #[test]
    fn the_writer_refuses_an_administrator_the_updater_would_read_as_another() {
        let key = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let other = PrivateKey::generate()
            .and_then(|key| key.public())
            .expect("a key");
        let misread = |administrators: &[Administrator]| {
            written(administrators).map_err(|refused| atomos_error::said(&refused))
        };
        let said = |name: &str| {
            Err(format!(
                "the updater would read the administrator {name:?} as another, or not at all"
            ))
        };
        let inside = format!("anna 2026-12-12 2027-12-12 {other}");
        assert_eq!(misread(&[named(&inside, &key)]), said(&inside));
        let lined = format!("{}\nanna", named("nick", &other).line());
        assert_eq!(misread(&[named(&lined, &key)]), said(&lined));
        assert_eq!(
            misread(&[named("nick", &key), named("#anna", &other)]),
            said("#anna")
        );
        assert_eq!(
            said("#anna"),
            Err::<String, _>(
                "the updater would read the administrator \"#anna\" as another, or not at all"
                    .to_owned()
            )
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-UPDATE-185. Technique: property (round trip).
        /// Oracle: relation -- any list of administrators, their names
        /// without a space and their days of the calendar's years, written
        /// as the build writes it into the image reads back as the same
        /// administrators in their order.
        #[test]
        fn any_list_written_reads_back_as_the_same_administrators(
            listed in proptest::collection::vec(
                ("[a-z][a-z0-9_.-]{0,31}", 0i64..2_900_000, 0i64..=366),
                1..5,
            ),
        ) {
            let administrators: Vec<_> = listed
                .into_iter()
                .map(|(name, created, days)| atomos_vault::administrator::Administrator {
                    name,
                    key: PrivateKey::generate()
                        .and_then(|key| key.public())
                        .expect("a key"),
                    created: atomos_vault::administrator::Day::at(created * 86_400),
                    expires: atomos_vault::administrator::Day::at((created + days) * 86_400),
                })
                .collect();
            let text = written(&administrators).expect("written");
            proptest::prop_assert_eq!(read(&text).ok(), Some(administrators));
        }

        /// Verifies: decision 0432 point 2. Technique: property. Oracle:
        /// relation -- for any names, spaces, tabs, line ends, `#` and
        /// nothing at all among them, what the writer writes the updater
        /// reads back as the same administrators, and what it refuses is a
        /// list the updater refuses, or reads as others, where the lines
        /// are laid out by hand as the form says.
        #[test]
        fn the_writer_writes_exactly_what_the_updater_reads_back(
            names in proptest::collection::vec("[a-z \\t\\n\\r#]{0,6}", 0..3),
        ) {
            let key = PrivateKey::generate()
                .and_then(|key| key.public())
                .expect("a key");
            let administrators: Vec<Administrator> =
                names.iter().map(|name| named(name, &key)).collect();
            let shown = key.to_string();
            let by_hand: String = names
                .iter()
                .flat_map(|name| [name.as_str(), " 2026-12-12 2027-12-12 ", &shown, "\n"])
                .collect();
            if let Ok(text) = written(&administrators) {
                proptest::prop_assert_eq!(&text, &by_hand);
                proptest::prop_assert_eq!(read(&text).ok(), Some(administrators));
            } else {
                proptest::prop_assert_ne!(read(&by_hand).ok(), Some(administrators));
            }
        }
    }
}
