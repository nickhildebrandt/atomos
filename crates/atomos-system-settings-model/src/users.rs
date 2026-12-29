// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-control-center`: `panels/system/users/cc-user-page.c`,
//! `panels/system/users/cc-user-page.blp`; ported to Rust, the person's own account shown
//! read only.
//!
//! The Users page: GNOME Settings' `panels/system/users/cc-user-page.blp`,
//! the person's own account, made of what accountsservice says of it
//! (`org.freedesktop.Accounts.User`'s `RealName`, `UserName` and
//! `IconFile`; decision 0241).
//!
//! accountsservice reads a person from the C library's name service --
//! `/etc/passwd`, which the system configuration's `users` module writes,
//! or atomos Identity's persons where Identity is switched on (Q-483) --
//! and keeps the picture the login screen and the lock screen show before
//! a home is open. On atomos a person's name is the configuration's or
//! Identity's, never changed on one machine: so the page shows it, read
//! only, with a line that says where it is set. Upstream's other rows --
//! the password, fingerprints, automatic login, administrator, language,
//! another person's account -- are not ported (roadmap M22.78).

use atomos_gettext::Message;

use crate::text::Text;
use crate::view::{Group, Kind, Row, View};

/// The page's messages: upstream's, and the port's own.
pub(crate) mod messages {
    use atomos_gettext::Message;

    /// The name's row.
    pub(crate) const NAME: Message = Message::new("_Name");
    /// Where the name is set: the port's.
    pub(crate) const NAME_LINE: Message =
        Message::new("Set by the system configuration or the organisation's identity service");
}

/// What accountsservice says of the person.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Person {
    /// `RealName`: the name a person is shown by; empty for none.
    pub name: String,
    /// `UserName`: the account's name.
    pub account: String,
    /// `IconFile`: the picture's file, where it has one.
    pub picture: Option<String>,
}

/// The name the person is shown by: their name, or their account's where
/// they have none, as upstream's `get_real_or_user_name` takes it.
impl std::fmt::Display for Person {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.name.trim().is_empty() {
            formatter.write_str(&self.account)
        } else {
            formatter.write_str(&self.name)
        }
    }
}

/// What the page shows of `person`: their picture, or their initials
/// where they have none, and their name.
#[must_use]
pub fn view(person: &Person) -> View {
    let shown = person.to_string();
    View {
        groups: vec![
            Group {
                key: "picture",
                title: None,
                description: None,
                header: Vec::new(),
                rows: vec![Row::new(
                    "picture",
                    Text::verbatim(&shown),
                    Kind::Picture(person.picture.clone()),
                )],
            },
            Group {
                key: "account",
                title: None,
                description: None,
                header: Vec::new(),
                rows: vec![
                    Row::new(
                        "name",
                        Text::of(messages::NAME),
                        Kind::Value(Some(Text::verbatim(&shown))),
                    )
                    .under(Text::of(messages::NAME_LINE)),
                ],
            },
        ],
        status: None,
    }
}

/// The keyword of the text GNOME marks the picture it makes of a person's
/// initials with (`tEXt::source`, upstream's `user-utils.c`).
pub const SOURCE: &[u8] = b"source";

/// The text of [`SOURCE`] on GNOME's picture of the initials.
pub const GENERATED: &[u8] = b"gnome-generated";

/// Whether `picture` is the picture GNOME made of a person's initials,
/// which upstream leaves to the avatar to draw (`setup_avatar_for_user`):
/// a PNG whose first text of the keyword [`SOURCE`] before its first
/// `IDAT` is [`GENERATED`]. That is where and how `GdkPixbuf`, which
/// upstream reads it with, takes a picture's options: the texts libpng
/// has read when the pixels begin, `tEXt`, `zTXt` and `iTXt` alike, the
/// first of a keyword kept. The chunks are walked by the one reader of a
/// PNG's framing (`atomos_png`, decision 0251) and nothing is decoded: a
/// compressed text -- a `zTXt`, a compressed `iTXt` -- is passed over, as
/// no inflater runs in the Settings' process, and the walk ends at the
/// first chunk the reader refuses, where libpng would pass over an
/// ancillary chunk whose CRC-32 is wrong. GNOME writes the mark as a
/// `tEXt`; either narrowing can only show GNOME's own picture of the
/// initials in place of the avatar's. The picture is decoded, if at all,
/// in the decode helper (decision 0247).
#[must_use]
pub fn generated(picture: &[u8]) -> bool {
    let Ok(chunks) = atomos_png::read(picture) else {
        return false;
    };
    chunks
        .map_while(Result::ok)
        .take_while(|chunk| &chunk.kind != b"IDAT")
        .find_map(|chunk| source(&chunk))
        .is_some_and(|text| text == GENERATED)
}

/// The text of `chunk` where it is a text of the keyword [`SOURCE`] that is
/// stored uncompressed: a `tEXt`'s (W3C PNG, third edition, 11.3.3.2), or
/// an `iTXt`'s without compression (11.3.3.4) -- its keyword, a NUL, the
/// compression's flag and method, a language tag and a translated keyword
/// each ended by a NUL, and the text.
fn source<'a>(chunk: &atomos_png::Chunk<'a>) -> Option<&'a [u8]> {
    let (keyword, rest) = nul_ended(chunk.data)?;
    if keyword != SOURCE {
        return None;
    }
    match &chunk.kind {
        b"tEXt" => Some(rest),
        b"iTXt" => match rest {
            [0, _, rest @ ..] => {
                let (_language, rest) = nul_ended(rest)?;
                let (_translated, text) = nul_ended(rest)?;
                Some(text)
            }
            _ => None,
        },
        _ => None,
    }
}

/// `bytes` up to their first NUL, and what follows it; none without one.
fn nul_ended(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = bytes.iter().position(|byte| *byte == 0)?;
    Some((&bytes[..end], &bytes[end + 1..]))
}

/// Every message the page can show.
#[must_use]
pub(crate) fn all() -> Vec<Message> {
    vec![messages::NAME, messages::NAME_LINE]
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Person, all, generated, messages, view};
    use crate::text::Text;
    use crate::view::Kind;

    /// A PNG of the chunks `before` its one `IDAT` and `after` it, each a
    /// kind and its data.
    fn png(before: &[(&[u8; 4], &[u8])], after: &[(&[u8; 4], &[u8])]) -> Vec<u8> {
        let mut png = atomos_png::SIGNATURE.to_vec();
        let header = [0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0];
        let chunks = [(b"IHDR", header.as_slice())]
            .iter()
            .chain(before)
            .chain(&[(b"IDAT", b"pixels".as_slice())])
            .chain(after)
            .chain(&[(b"IEND", b"".as_slice())])
            .copied()
            .collect::<Vec<_>>();
        for (kind, data) in chunks {
            png.extend(atomos_png::framed(*kind, data).unwrap_or_else(|| panic!("a chunk")));
        }
        png
    }

    /// GNOME's mark, `source` = `gnome-generated`, as a `tEXt`'s data.
    const MARK: &[u8] = b"source\0gnome-generated";

    /// The mark as an `iTXt`'s data, its compression's flag `compressed`.
    fn international(compressed: u8) -> Vec<u8> {
        [
            b"source\0".as_slice(),
            &[compressed, 0],
            b"en\0Quelle\0gnome-generated",
        ]
        .concat()
    }

    #[test]
    fn gnome_s_picture_of_the_initials_is_told_by_its_first_source_before_the_pixels() {
        // Partitions of the text's kind, place, order and content, each
        // against GdkPixbuf's options as upstream reads them.
        assert!(generated(&png(&[(b"tEXt", MARK)], &[])));
        assert!(generated(&png(
            &[(b"tEXt", b"Comment\0a picture"), (b"tEXt", MARK)],
            &[]
        )));
        assert!(generated(&png(&[(b"iTXt", &international(0))], &[])));
        // After the pixels, where GdkPixbuf does not take it from.
        assert!(!generated(&png(&[], &[(b"tEXt", MARK)])));
        // The first text of the keyword is the one kept.
        assert!(!generated(&png(
            &[(b"tEXt", b"source\0camera"), (b"tEXt", MARK)],
            &[]
        )));
        assert!(generated(&png(
            &[(b"tEXt", MARK), (b"tEXt", b"source\0camera")],
            &[]
        )));
        // Another keyword, another text, no NUL, a cut iTXt.
        assert!(!generated(&png(
            &[(b"tEXt", b"Source\0gnome-generated")],
            &[]
        )));
        assert!(!generated(&png(
            &[(b"tEXt", b"source gnome-generated")],
            &[]
        )));
        assert!(!generated(&png(&[(b"iTXt", b"source\0\0")], &[])));
        assert!(!generated(&png(&[(b"iTXt", b"source\0\0\0en")], &[])));
        // A compressed text is passed over, never inflated: a later
        // uncompressed one of the keyword decides.
        assert!(!generated(&png(&[(b"zTXt", MARK)], &[])));
        assert!(!generated(&png(&[(b"iTXt", &international(1))], &[])));
        assert!(generated(&png(
            &[(b"zTXt", b"source\0\0compressed"), (b"tEXt", MARK)],
            &[]
        )));
        // No PNG at all, and a chunk the framing refuses before the mark.
        assert!(!generated(b"\xff\xd8\xff\xe0 a JPEG"));
        assert!(!generated(b""));
        let mut broken = png(&[(b"tEXt", MARK)], &[]);
        // The header's CRC-32 broken: the walk stops before the mark.
        broken[29] ^= 1;
        assert!(!generated(&broken));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Any bytes are told without a panic, and only a PNG, by its
        /// signature, is ever GNOME's picture.
        #[test]
        fn any_bytes_are_told_and_only_a_png_is_generated(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            if generated(&bytes) {
                prop_assert!(bytes.starts_with(&atomos_png::SIGNATURE));
            }
        }

        /// The mark is found wherever it stands among texts of other
        /// keywords before the pixels, and nowhere after them (a metamorphic relation of the
        /// chunks' order).
        #[test]
        fn the_mark_counts_before_the_pixels_wherever_among_texts(
            texts in proptest::collection::vec("[a-z]{1,8}\0[a-z ]{0,16}", 0..4),
            place in 0_usize..5,
        ) {
            // Another text of the keyword before the mark would be the one
            // kept: none is drawn.
            prop_assume!(texts.iter().all(|text| !text.starts_with("source\0")));
            let mut chunks: Vec<(&[u8; 4], &[u8])> =
                texts.iter().map(|text| (b"tEXt", text.as_bytes())).collect();
            let place = place.min(chunks.len());
            chunks.insert(place, (b"tEXt", MARK));
            prop_assert!(generated(&png(&chunks, &[])));
            prop_assert!(!generated(&png(&chunks[..place], &chunks[place..])));
        }
    }

    #[test]
    fn the_person_s_picture_and_name_are_shown() {
        let person = Person {
            name: String::from("Ada Lovelace"),
            account: String::from("ada"),
            picture: Some(String::from("/var/lib/AccountsService/icons/ada")),
        };
        let shown = view(&person);
        let picture = shown
            .row("picture", "picture")
            .unwrap_or_else(|| panic!("no picture"));
        assert_eq!(
            picture.kind,
            Kind::Picture(Some(String::from("/var/lib/AccountsService/icons/ada")))
        );
        assert_eq!(picture.title, Text::verbatim("Ada Lovelace"));
        let name = shown
            .row("account", "name")
            .unwrap_or_else(|| panic!("no name"));
        assert_eq!(name.title, Text::of(messages::NAME));
        assert_eq!(name.kind, Kind::Value(Some(Text::verbatim("Ada Lovelace"))));
        assert_eq!(name.subtitle, Some(Text::of(messages::NAME_LINE)));
        assert_eq!(all().len(), 2);
    }

    #[test]
    fn a_person_without_a_name_is_shown_by_their_account() {
        let person = Person {
            name: String::from("  "),
            account: String::from("ada"),
            picture: None,
        };
        assert_eq!(person.to_string(), "ada");
        let shown = view(&person);
        assert_eq!(
            shown.row("picture", "picture").map(|row| row.kind.clone()),
            Some(Kind::Picture(None))
        );
        assert_eq!(
            shown.row("account", "name").map(|row| row.kind.clone()),
            Some(Kind::Value(Some(Text::verbatim("ada"))))
        );
    }
}
