// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! What the reader said an archive holds, checked again by the engine
//! before anything of it is believed (decision 0114 as amended
//! 2026-12-20: "the parent re-validates every name, size and link").
//!
//! The reader is a process a hostile archive may have taken over, so each
//! [`Member`] it answers is held here to the same rules the engine held
//! its own readers to: places rising, never more entries than the limit,
//! every name read as a [`Name`] -- no `..`, no zero byte, no deeper
//! or longer than the limits, a leading `/` dropped -- or refused and
//! listed as refused; a symbolic link's target at most the limit and never
//! empty, a hard link's original an entry's name, or the entry is listed
//! as a special file that is never made; a folder without a size. Nothing
//! the reader said about a name is taken on trust: a name it cut is too
//! long, whatever the limit.

use std::path::Path;

use atomos_archive::name::{Form, Name, Refusal};

use crate::control::Limits;
use crate::entry::{Entry, EntryKind, Refused};
use crate::error::Error;
use crate::format::{self, Container, Format};
use crate::protocol::{Member, MemberKind, Named};
use crate::time::Modified;

/// The members of the archive at `path`, of `format`, checked one at a
/// time as its reader lists them -- the engine's checks run beside the
/// reader's work rather than after it -- into its entries and those whose
/// names were refused.
///
/// A single compressed file's one entry is named once it is whole, from
/// the file's own name without its extension, and dated when the file was
/// modified: the reader is handed a descriptor and knows no name.
#[derive(Debug)]
pub(crate) struct Validator<'a> {
    /// The archive's file.
    path: &'a Path,
    /// Its format.
    format: Format,
    /// The limits.
    limits: &'a Limits,
    /// The entries taken.
    entries: Vec<Entry>,
    /// The entries whose names were refused.
    refused: Vec<Refused>,
    /// A single compressed file's one member.
    single: Option<Member>,
    /// The place of the last member taken.
    last: Option<u64>,
}

impl<'a> Validator<'a> {
    /// A validator of the members of the archive at `path`, of `format`.
    pub(crate) fn new(path: &'a Path, format: Format, limits: &'a Limits) -> Self {
        Self {
            path,
            format,
            limits,
            entries: Vec::new(),
            refused: Vec::new(),
            single: None,
            last: None,
        }
    }

    /// The place after the last member taken: the least count a listing
    /// may end with.
    pub(crate) fn next_place(&self) -> u64 {
        self.last.map_or(0, |last| last.saturating_add(1))
    }

    /// `member`, checked and taken.
    ///
    /// # Errors
    ///
    /// [`Error::TooManyEntries`] beyond the limits, as a
    /// [`Validation::Error`], and a [`Validation::Unexpected`] for a member
    /// out of turn.
    pub(crate) fn take(&mut self, member: Member) -> Result<(), Validation> {
        let taken = self.entries.len() + self.refused.len() + usize::from(self.single.is_some());
        if taken >= self.limits.entries {
            return Err(Validation::Error(Error::TooManyEntries {
                limit: self.limits.entries,
            }));
        }
        if self.format.container == Container::Single {
            if self.single.is_some() {
                return Err(Validation::Unexpected(
                    "other than one member of a single file",
                ));
            }
            self.single = Some(member);
            return Ok(());
        }
        if self.last.is_some_and(|last| member.position <= last) {
            return Err(Validation::Unexpected("a place not after the one before"));
        }
        self.last = Some(member.position);
        // Every place a reader can say is one on a machine of 64 bits, the
        // only machines atomos runs on.
        let position = usize::try_from(member.position).unwrap_or(usize::MAX);
        if self.format.container == Container::Zip && member.kind == MemberKind::HardLink {
            return Err(Validation::Unexpected("a hard link in a ZIP archive"));
        }
        match name(&member.name, self.limits) {
            Ok(named) => self
                .entries
                .push(entry(&member, named, position, self.limits)),
            Err(refusal) => self.refused.push(Refused {
                name: String::from_utf8_lossy(&member.name.bytes).into_owned(),
                refusal,
                position,
            }),
        }
        Ok(())
    }

    /// The entries taken, and those whose names were refused, of an
    /// archive whose file was last `modified`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a single compressed file whose name
    /// leaves no entry's, as a [`Validation::Error`], and a
    /// [`Validation::Unexpected`] for a single file's member that is none
    /// or not its file.
    pub(crate) fn finished(
        self,
        modified: Option<i64>,
    ) -> Result<(Vec<Entry>, Vec<Refused>), Validation> {
        if self.format.container == Container::Single {
            return single(self.path, self.single.as_ref(), modified, self.limits);
        }
        Ok((self.entries, self.refused))
    }
}

/// Why the members could not be taken.
#[derive(Debug)]
pub(crate) enum Validation {
    /// What the archive is, said as the engine says it.
    Error(Error),
    /// What no reader may say: the reader is ended.
    Unexpected(&'static str),
}

/// A name, read as an entry's: one the reader cut is too long, whatever
/// the limit, as the bytes that would say otherwise never came.
fn name(named: &Named, limits: &Limits) -> Result<Name, Refusal> {
    if named.is_cut() {
        return Err(Refusal::TooLong);
    }
    Name::read(&named.bytes, Form::Normalised, limits.names)
}

/// The entry of `member`, named `path`, at `position`: its kind checked
/// again, and a folder sizeless.
fn entry(member: &Member, path: Name, position: usize, limits: &Limits) -> Entry {
    let kind = kind(member, limits);
    let folder = kind == EntryKind::Folder;
    Entry {
        path,
        size: if folder { None } else { member.size },
        packed: if folder { None } else { member.packed },
        modified: member.modified,
        mode: member.mode.map(|mode| mode & 0o7777),
        encrypted: member.encrypted,
        position,
        kind,
    }
}

/// What `member` is, as the engine takes it: a symbolic link whose target
/// is empty, cut or longer than the limit, and a hard link whose original
/// is no entry's name, are special files, listed and never made.
fn kind(member: &Member, limits: &Limits) -> EntryKind {
    let link = &member.link;
    match member.kind {
        MemberKind::File => EntryKind::File,
        MemberKind::Folder => EntryKind::Folder,
        MemberKind::SymbolicLink => {
            if !link.bytes.is_empty() && !link.is_cut() && link.bytes.len() <= limits.link_bytes {
                EntryKind::SymbolicLink(link.bytes.clone())
            } else {
                EntryKind::Special
            }
        }
        MemberKind::HardLink => name(link, limits).map_or(EntryKind::Special, EntryKind::HardLink),
        MemberKind::Special => EntryKind::Special,
    }
}

/// The one entry of the single compressed file at `path`: named as the
/// file without its extension, its size not known, dated as the file.
fn single(
    path: &Path,
    member: Option<&Member>,
    modified: Option<i64>,
    limits: &Limits,
) -> Result<(Vec<Entry>, Vec<Refused>), Validation> {
    let Some(member) = member else {
        return Err(Validation::Unexpected(
            "other than one member of a single file",
        ));
    };
    if member.position != 0 || member.kind != MemberKind::File {
        return Err(Validation::Unexpected(
            "a single file's member other than its file",
        ));
    }
    let name = path
        .file_name()
        .map_or_default(|name| name.to_string_lossy().into_owned());
    let named = Name::read(
        format::stem(&name).as_bytes(),
        Form::Normalised,
        limits.names,
    )
    .map_err(|_| {
        Validation::Error(Error::Unsupported {
            path: path.to_owned(),
        })
    })?;
    Ok((
        vec![Entry {
            path: named,
            kind: EntryKind::File,
            size: None,
            packed: None,
            modified: modified.map(Modified::Unix),
            mode: None,
            encrypted: false,
            position: 0,
        }],
        Vec::new(),
    ))
}

#[cfg(test)]
mod tests {
    //! The engine's second look at what a reader said, held to the
    //! specification of an entry's name (`path`) for every reader's answer,
    //! however hostile: the technique is property-based, the oracle the
    //! rules of the module's documentation, restated here independently.

    use std::path::Path;

    use atomos_archive::name::{Bounds, Refusal};
    use proptest::prelude::*;

    use super::{Validation, Validator};
    use crate::control::Limits;
    use crate::entry::{Entry, EntryKind, Refused};
    use crate::format::{Compression, Container, Format};
    use crate::protocol::{MAXIMUM_NAME, Member, MemberKind, Named};

    /// What a test's failure says of a validation that failed: all of it.
    fn said(validation: &Validation) -> String {
        match validation {
            Validation::Error(error) => atomos_error::said(error),
            Validation::Unexpected(why) => (*why).to_owned(),
        }
    }

    /// The entries of `members`, each taken in turn, as a listing of the
    /// archive at `path`, of `format`, takes them.
    fn validated(
        path: &Path,
        format: Format,
        members: Vec<Member>,
        modified: Option<i64>,
        limits: &Limits,
    ) -> Result<(Vec<Entry>, Vec<Refused>), Validation> {
        let mut validator = Validator::new(path, format, limits);
        for member in members {
            validator.take(member)?;
        }
        validator.finished(modified)
    }

    /// A tar archive's format, plain.
    const TAR: Format = Format {
        container: Container::Tar,
        compression: Compression::None,
    };

    /// The limits these tests hold names to: small, so that the
    /// generators reach them.
    fn limits() -> Limits {
        Limits {
            entries: 64,
            names: Bounds {
                bytes: 24,
                depth: 3,
            },
            link_bytes: 16,
        }
    }

    /// A component a hostile archive names: the climbing and the empty
    /// ones, a zero byte, a separator, ordinary words, and look-alikes of
    /// `.`, `..` and `/` that the desktop's matching folds into them
    /// (`atomos_matching::folded`: U+2024, U+2025, U+FF0E, U+FF0F).
    fn component() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            Just(b"..".to_vec()),
            Just(b".".to_vec()),
            Just(Vec::new()),
            Just(b"a\0b".to_vec()),
            Just(b"word".to_vec()),
            Just("\u{2025}".as_bytes().to_vec()),
            Just("\u{2024}\u{2024}".as_bytes().to_vec()),
            Just("\u{ff0e}\u{ff0e}".as_bytes().to_vec()),
            Just("a\u{ff0f}b".as_bytes().to_vec()),
            proptest::collection::vec(any::<u8>(), 0..6),
        ]
    }

    /// A hostile name: components joined by `/`, perhaps absolute.
    fn name() -> impl Strategy<Value = Vec<u8>> {
        (any::<bool>(), proptest::collection::vec(component(), 0..6)).prop_map(
            |(absolute, components)| {
                let mut name = if absolute { b"/".to_vec() } else { Vec::new() };
                name.extend(components.join(&b'/'));
                name
            },
        )
    }

    /// What the specification says of `raw`: the name it is, or why not.
    fn specified(raw: &[u8], limits: &Limits) -> Result<Vec<u8>, Refusal> {
        if raw.contains(&0) {
            return Err(Refusal::Nul);
        }
        if raw.len() > limits.names.bytes {
            return Err(Refusal::TooLong);
        }
        // Read from the left: the first component that breaks a rule says
        // which.
        let mut kept: Vec<&[u8]> = Vec::new();
        for component in raw.split(|byte| *byte == b'/') {
            match component {
                b"" | b"." => {}
                b".." => return Err(Refusal::Parent),
                _ if kept.len() == limits.names.depth => return Err(Refusal::TooDeep),
                other => kept.push(other),
            }
        }
        if kept.is_empty() {
            return Err(Refusal::Empty);
        }
        Ok(kept.join(&b'/'))
    }

    /// A member of `kind` named `name`, linking `link`, at `position`.
    fn member(position: u64, kind: MemberKind, name: &[u8], link: &[u8]) -> Member {
        let linked = matches!(kind, MemberKind::SymbolicLink | MemberKind::HardLink);
        Member {
            position,
            kind,
            name: Named::of(name),
            link: if linked {
                Named::of(link)
            } else {
                Named::default()
            },
            size: Some(7),
            packed: None,
            modified: None,
            mode: Some(0o104_755),
            encrypted: false,
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_name_a_reader_says_is_an_entry_s_by_the_specification_or_refused(
            names in proptest::collection::vec((name(), 0..5_u8, name()), 1..12),
        ) {
            let limits = limits();
            let members: Vec<Member> = names
                .iter()
                .enumerate()
                .map(|(at, (raw, kind, link))| {
                    let kind = MemberKind::ALL[usize::from(*kind)];
                    member(u64::try_from(at * 3).unwrap_or(0), kind, raw, link)
                })
                .collect();
            let (entries, refused) = match validated(Path::new("a.tar"), TAR, members, None, &limits) {
                Ok(validated) => validated,
                Err(error) => return Err(TestCaseError::fail(format!("{error:?}"))),
            };
            prop_assert_eq!(entries.len() + refused.len(), names.len());
            for entry in &entries {
                let (raw, kind, link) = &names[entry.position / 3];
                prop_assert_eq!(specified(raw, &limits), Ok(entry.path.as_bytes().to_vec()));
                // A look-alike of `..` or `/` is kept as its bytes: never
                // folded, never split, never a step up.
                prop_assert!(entry.path.components().all(|part| part != b".." && !part.is_empty()));
                prop_assert_eq!(entry.mode, Some(0o4755));
                match &entry.kind {
                    EntryKind::Folder => prop_assert_eq!(entry.size, None),
                    EntryKind::SymbolicLink(target) => {
                        prop_assert_eq!(*kind, MemberKind::SymbolicLink.code());
                        prop_assert!(!target.is_empty() && target.len() <= limits.link_bytes);
                        prop_assert_eq!(target, link);
                    }
                    EntryKind::HardLink(original) => {
                        prop_assert_eq!(specified(link, &limits), Ok(original.as_bytes().to_vec()));
                    }
                    EntryKind::Special => prop_assert!(*kind >= MemberKind::SymbolicLink.code()),
                    EntryKind::File => prop_assert_eq!(*kind, MemberKind::File.code()),
                }
            }
            for refusal in &refused {
                let (raw, _, _) = &names[refusal.position / 3];
                prop_assert_eq!(specified(raw, &limits), Err(refusal.refusal));
            }
        }

        #[test]
        fn a_look_alike_the_matching_folds_into_a_separator_or_a_climb_stays_one_name(
            parts in proptest::collection::vec(
                prop_oneof![Just("\u{2025}"), Just("\u{ff0e}\u{ff0e}"), Just("a\u{ff0f}b")],
                1..4,
            ),
        ) {
            let raw = parts.concat();
            let folded = atomos_matching::folded(&raw);
            // The oracle that it is a look-alike: the desktop's matching
            // reads it as climbing or parting.
            prop_assert!(folded.contains("..") || folded.contains('/'));
            let limits = Limits::default();
            let (entries, refused) = validated(
                Path::new("a.tar"),
                TAR,
                vec![member(0, MemberKind::File, raw.as_bytes(), b"")],
                None,
                &limits,
            )
            .map_err(|error| TestCaseError::fail(format!("{error:?}")))?;
            prop_assert!(refused.is_empty());
            prop_assert_eq!(entries[0].path.as_bytes(), raw.as_bytes());
            prop_assert_eq!(entries[0].path.depth(), 1);
        }
    }

    #[test]
    fn a_name_the_reader_cut_is_too_long_whatever_the_limit() {
        let long = vec![b'a'; MAXIMUM_NAME + 1];
        let limits = Limits {
            names: Bounds {
                bytes: usize::MAX,
                ..Bounds::default()
            },
            ..Limits::default()
        };
        let symbolic = member(1, MemberKind::SymbolicLink, b"link", &long);
        let (entries, refused) = validated(
            Path::new("a.tar"),
            TAR,
            vec![member(0, MemberKind::File, &long, b""), symbolic],
            None,
            &limits,
        )
        .unwrap_or_else(|validation| panic!("{}", said(&validation)));
        assert_eq!(refused.len(), 1);
        assert_eq!(refused[0].refusal, Refusal::TooLong);
        // A link cut is no link the engine makes.
        assert_eq!(entries[0].kind, EntryKind::Special);
    }

    #[test]
    fn what_no_reader_may_say_is_refused_and_ends_it() {
        let limits = limits();
        let file = |position| member(position, MemberKind::File, b"a", b"");
        let zip = Format {
            container: Container::Zip,
            compression: Compression::None,
        };
        let single = Format {
            container: Container::Single,
            compression: Compression::Gzip,
        };
        for (format, members, said) in [
            (
                TAR,
                vec![file(2), file(2)],
                "a place not after the one before",
            ),
            (
                TAR,
                vec![file(3), file(1)],
                "a place not after the one before",
            ),
            (
                zip,
                vec![member(0, MemberKind::HardLink, b"a", b"b")],
                "a hard link in a ZIP archive",
            ),
            (
                single,
                vec![file(0), file(1)],
                "other than one member of a single file",
            ),
            (single, Vec::new(), "other than one member of a single file"),
            (
                single,
                vec![member(0, MemberKind::Folder, b"", b"")],
                "a single file's member other than its file",
            ),
            (
                single,
                vec![file(1)],
                "a single file's member other than its file",
            ),
        ] {
            let refused = validated(Path::new("a.gz"), format, members, None, &limits);
            assert!(
                matches!(refused, Err(Validation::Unexpected(why)) if why == said),
                "{said}: {refused:?}"
            );
        }
        let many: Vec<Member> = (0..65).map(file).collect();
        assert!(matches!(
            validated(Path::new("a.tar"), TAR, many, None, &limits),
            Err(Validation::Error(crate::error::Error::TooManyEntries {
                limit: 64
            }))
        ));
    }

    #[test]
    fn a_single_file_s_entry_is_named_by_its_file_and_dated_as_it() {
        let file = member(0, MemberKind::File, b"ignored", b"");
        let single = Format {
            container: Container::Single,
            compression: Compression::Xz,
        };
        let (entries, refused) = validated(
            Path::new("/home/ada/notes.txt.xz"),
            single,
            vec![file.clone()],
            Some(86_400),
            &Limits::default(),
        )
        .unwrap_or_else(|validation| panic!("{}", said(&validation)));
        assert_eq!(refused, []);
        assert_eq!(entries[0].path.as_bytes(), b"notes.txt");
        assert_eq!(entries[0].size, None);
        assert_eq!(
            entries[0].modified,
            Some(crate::time::Modified::Unix(86_400))
        );
        // A file whose name leaves nothing is of no type that is read.
        let unnamed = validated(Path::new("/"), single, vec![file], None, &Limits::default());
        assert!(matches!(
            unnamed,
            Err(Validation::Error(crate::error::Error::Unsupported { .. }))
        ));
    }
}
