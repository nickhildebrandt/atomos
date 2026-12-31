// SPDX-License-Identifier: MIT OR Apache-2.0

//! A program's messages in its person's language, looked up in Rust
//! ([`Domain`]): the catalogues of one domain -- `atomos-files` -- for the
//! languages the session names, each an MO file looked up in place
//! ([`mo::Lookup`]), and a message the first of them holds answered from
//! it, as the C library's `dcigettext.c` answers it (decision 0393, the
//! user interface library's plan; the coordinator's ruling on the owner's
//! question F4: the PO files stay, the lookup is ours). Neither libc's
//! `gettext(3)` nor a process-wide locale or domain is asked: a domain is a
//! value, and two in one process never take each other's.
//!
//! A catalogue is mapped where it is a file of the machine's verified
//! layer that root alone may write (`atomos_syscall_process::mapping`,
//! the uimmap block's one call; SC-20): its pages shared through the page
//! cache with every program that maps it. Anywhere else -- a test's
//! directory, a machine without the layer's record -- it is read, bounded
//! by [`mo::LARGEST`].
//!
//! The languages are the caller's, in their order: the session's
//! `LANGUAGE` list where it names one, else the locale of `LC_MESSAGES`,
//! each read by the one reader of a locale's name ([`crate::locale`]).
//! Each language is looked up in the directories its name gives, the most
//! particular first ([`Locale::lookup_order`]), and a message the first
//! catalogue does not hold is looked for in the next, then in the next
//! language's -- as the C library walks a domain's successors and then
//! `LANGUAGE`'s list. An untranslated locale (`C`, `C.UTF-8`) ends the
//! list, as it ends the C library's: what follows it is never asked.
//!
//! And the one lookup a shared library of the desktop is handed
//! ([`Translation`]) -- the writer of times, the writer of quantities --
//! by the program that bound its domain, by a test with a catalogue it
//! read ([`Catalogue`]), or by the command line in English ([`English`])
//! (coretech-r9, R9-1).

use std::io::Read as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::Errno;
use atomos_syscall_process::mapping::{self, ReadOnly, ReadOnlyFile};

use crate::locale::Locale;
use crate::mo::{self, Lookup};
use crate::text::Text;
use crate::{Catalogue, Entry, Message};

/// How a program says one of a domain's messages in the person's language.
pub trait Translation {
    /// `message` in the person's language: its translation, or the message
    /// itself where there is none.
    fn text(&self, message: &Message) -> String;

    /// The form of the plural `message` the person's language uses for
    /// `count`: its translation, or the English form for `count` where
    /// there is none.
    fn counted(&self, message: &Message, count: u64) -> String;
}

/// The messages as they are written, in English: the command line's
/// language, and a program's wherever its catalogue has no translation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct English;

impl Translation for English {
    fn text(&self, message: &Message) -> String {
        message.english(None).to_owned()
    }

    fn counted(&self, message: &Message, count: u64) -> String {
        message.english(Some(count)).to_owned()
    }
}

/// A catalogue read whole -- a test's, a tool's -- as a translation: a
/// message translated where its entry is, neither fuzzy nor empty, its
/// plural's form the one the header's plural rule chooses
/// ([`Catalogue::plural_form`]); else its English -- a plural's English
/// too where the header's rule does not read.
impl Translation for Catalogue {
    fn text(&self, message: &Message) -> String {
        translated(self, message)
            .and_then(|entry| entry.translations.first().cloned())
            .unwrap_or_else(|| message.english(None).to_owned())
    }

    fn counted(&self, message: &Message, count: u64) -> String {
        // An unreadable rule chooses no form: the C library's Germanic rule
        // in its place is not the language's.
        let Ok(form) = self.plural_form(count) else {
            return message.english(Some(count)).to_owned();
        };
        translated(self, message)
            .and_then(|entry| entry.translations.get(form?).cloned())
            .unwrap_or_else(|| message.english(Some(count)).to_owned())
    }
}

/// The entry of `catalogue` that translates `message` whole.
fn translated<'a>(catalogue: &'a Catalogue, message: &Message) -> Option<&'a Entry> {
    catalogue.entries.iter().find(|entry| {
        entry.identifier == message.identifier
            && entry.context.as_deref() == message.context
            && entry.plural.as_deref() == message.plural
            && entry.translated()
    })
}

/// A catalogue's bytes: its file mapped, or read.
#[derive(Debug)]
enum Bytes {
    /// A file of the verified layer, mapped read-only.
    Mapped(ReadOnly),
    /// Any other file, read.
    Read(Vec<u8>),
}

impl AsRef<[u8]> for Bytes {
    fn as_ref(&self) -> &[u8] {
        match self {
            Self::Mapped(mapping) => mapping,
            Self::Read(bytes) => bytes,
        }
    }
}

/// Why a catalogue that is there is not looked up in: its messages are
/// then shown as the next catalogue or the original says them, as the C
/// library shows them, and the caller says why.
#[derive(Debug, thiserror::Error)]
pub enum Unloaded {
    /// The file could not be opened, judged or mapped: it is no regular
    /// file, or the kernel refused.
    #[error("{path} could not be mapped")]
    Unmapped {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: mapping::Error,
    },
    /// The file could not be read.
    #[error("{path} could not be read")]
    Unread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The file is no MO file a lookup takes.
    #[error("{path} is no catalogue a lookup takes")]
    Refused {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: mo::Error,
    },
}

/// A domain's catalogues for a session's languages, in the order a message
/// is looked for in them.
#[derive(Debug)]
pub struct Domain {
    catalogues: Vec<Lookup<Bytes>>,
}

impl Domain {
    /// The catalogues of the domain `name` under `directory`
    /// (`/usr/share/locale`) for `languages`, in their order, each
    /// language's from its most particular directory to its language's
    /// own: `<directory>/<name of the order>/LC_MESSAGES/<name>.mo`, each
    /// that is there. The list ends at its first untranslated locale. With
    /// it, why each catalogue that is there but cannot be looked up in was
    /// passed over.
    #[must_use]
    pub fn open(name: &str, directory: &Path, languages: &[Locale]) -> (Self, Vec<Unloaded>) {
        let mut catalogues = Vec::new();
        let mut passed = Vec::new();
        let mut seen: Vec<PathBuf> = Vec::new();
        for language in languages
            .iter()
            .take_while(|language| !language.untranslated())
        {
            for directory_name in language.lookup_order() {
                let path = directory
                    .join(directory_name)
                    .join("LC_MESSAGES")
                    .join(format!("{name}.mo"));
                if seen.contains(&path) {
                    continue;
                }
                let taken =
                    taken(&path, ReadOnlyFile::open(&path), ReadOnly::of_file).and_then(|bytes| {
                        bytes
                            .map(|bytes| {
                                Lookup::new(bytes).map_err(|source| Unloaded::Refused {
                                    path: path.clone(),
                                    source,
                                })
                            })
                            .transpose()
                    });
                match taken {
                    Ok(Some(lookup)) => catalogues.push(lookup),
                    Ok(None) => {}
                    Err(error) => passed.push(error),
                }
                seen.push(path);
            }
        }
        (Self { catalogues }, passed)
    }

    /// The domain of the catalogues `catalogues`, in their order, each
    /// written as its MO file and looked up in as one: a language a test or
    /// a tool holds in memory, never read from a file.
    ///
    /// # Errors
    ///
    /// [`mo::Error`] where a catalogue's MO file is no file a lookup takes:
    /// a header that declares another charset than UTF-8.
    pub fn of(catalogues: &[Catalogue]) -> Result<Self, mo::Error> {
        let catalogues = catalogues
            .iter()
            .map(|catalogue| Lookup::new(Bytes::Read(catalogue.mo())))
            .collect::<Result<_, _>>()?;
        Ok(Self { catalogues })
    }

    /// `message` in the domain's language, or its original where no
    /// catalogue holds it.
    #[must_use]
    pub fn message(&self, message: &Message) -> &str {
        self.looked_up(message, None)
    }

    /// `message` in the form its count chooses: the catalogue's form by
    /// its plural rule, or the original's English form where no catalogue
    /// holds it (`ngettext`).
    #[must_use]
    pub fn counted(&self, message: &Message, count: u64) -> &str {
        self.looked_up(message, Some(count))
    }

    /// `text` in the domain's language, filled ([`Text::filled`]).
    #[must_use]
    pub fn text(&self, text: &Text) -> String {
        text.filled(&|message: &Message, count| self.looked_up(message, count).to_owned())
    }

    /// `message` for `count` from the first catalogue that holds it, or
    /// the original's form for the count.
    fn looked_up(&self, message: &Message, count: Option<u64>) -> &str {
        self.catalogues
            .iter()
            .find_map(|catalogue| catalogue.message(message, count))
            .unwrap_or_else(|| message.english(count))
    }
}

/// The bytes of the catalogue at `path`, as [`ReadOnlyFile::open`] found
/// it (`opened`): mapped by `map` where it is a file of the verified
/// layer, read where it is another, and none where there is no such file.
fn taken<F>(
    path: &Path,
    opened: Result<F, mapping::Error>,
    map: impl FnOnce(&F) -> Result<ReadOnly, mapping::Error>,
) -> Result<Option<Bytes>, Unloaded> {
    let unmapped = |source| Unloaded::Unmapped {
        path: path.to_owned(),
        source,
    };
    match opened {
        Ok(file) => map(&file)
            .map(|mapping| Some(Bytes::Mapped(mapping)))
            .map_err(unmapped),
        Err(mapping::Error::Unopened(errno)) if errno == Errno::NOENT => Ok(None),
        Err(mapping::Error::Unverified { .. } | mapping::Error::Writable { .. }) => {
            read(path).map(|bytes| Some(Bytes::Read(bytes)))
        }
        Err(source) => Err(unmapped(source)),
    }
}

/// The file at `path` read, one byte past [`mo::LARGEST`] at most, so that
/// a longer one is refused by its length rather than read whole.
fn read(path: &Path) -> Result<Vec<u8>, Unloaded> {
    let unread = |source| Unloaded::Unread {
        path: path.to_owned(),
        source,
    };
    let file = std::fs::File::open(path).map_err(unread)?;
    let mut bytes = Vec::new();
    file.take(u64::try_from(mo::LARGEST).unwrap_or(u64::MAX) + 1)
        .read_to_end(&mut bytes)
        .map_err(unread)?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::path::PathBuf;

    use atomos_syscall_process::Errno;
    use atomos_syscall_process::mapping::{self, ReadOnly};

    use super::{Bytes, Domain, English, Translation, Unloaded, taken};
    use crate::text::{Text, Typed};
    use crate::{Catalogue, Entry, Message, mo};

    fn entry(
        context: Option<&str>,
        identifier: &str,
        plural: Option<&str>,
        forms: &[&str],
    ) -> Entry {
        Entry {
            context: context.map(str::to_owned),
            identifier: identifier.to_owned(),
            plural: plural.map(str::to_owned),
            translations: forms.iter().map(|form| (*form).to_owned()).collect(),
            ..Entry::default()
        }
    }

    fn catalogue(header: &str, entries: Vec<Entry>) -> Catalogue {
        let mut all = vec![entry(None, "", None, &[header])];
        all.extend(entries);
        Catalogue { entries: all }
    }

    const UTF_8: &str = "Content-Type: text/plain; charset=UTF-8\n";

    fn german() -> Catalogue {
        catalogue(
            &format!("{UTF_8}Plural-Forms: nplurals=2; plural=(n != 1);\n"),
            vec![
                entry(None, "File", None, &["Datei"]),
                entry(Some("verb"), "Open", None, &["\u{d6}ffnen"]),
                entry(
                    None,
                    "%d file",
                    Some("%d files"),
                    &["%d Datei", "%d Dateien"],
                ),
            ],
        )
    }

    /// Verifies: R9.1, R9.2. Technique: scenario -- a typed text with a
    /// count, and one with a text of its own. Oracle: the catalogue's
    /// translations, filled by the declaration's names, each value
    /// isolated.
    #[test]
    fn a_text_is_filled_in_the_domain_s_language() {
        const COPIED: Typed<1> =
            Typed::laid_out(Message::counted("%d file", "%d files"), ["count"]);
        const OPENED: Typed<1> = Typed::laid_out(Message::new("Opened %s"), ["file"]);
        let mut german = german();
        german
            .entries
            .push(entry(None, "Opened %s", None, &["%s ge\u{f6}ffnet"]));
        let domain =
            Domain::of(&[german]).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let text = crate::tr!(COPIED, count = 2_u64);
        assert_eq!(domain.text(&text), "\u{2068}2\u{2069} Dateien");
        let nested = crate::tr!(OPENED, file = Text::of(Message::new("File")));
        assert_eq!(domain.text(&nested), "\u{2068}Datei\u{2069} ge\u{f6}ffnet");
        let refused = catalogue("Content-Type: text/plain; charset=ISO-8859-1\n", Vec::new());
        assert!(matches!(
            Domain::of(&[refused]),
            Err(mo::Error::Charset { .. })
        ));
    }

    /// Verifies: R9.2. Technique: scenario -- an Arabic and a Hebrew
    /// catalogue, each value of the other direction. Oracle: UAX 9's
    /// isolates around each value, and Arabic's six forms by its rule.
    #[test]
    fn a_value_of_the_other_direction_is_isolated_in_arabic_and_hebrew() {
        const DELETED: Typed<1> = Typed::laid_out(Message::new("Deleted %s"), ["file"]);
        const COUNTED: Typed<1> =
            Typed::laid_out(Message::counted("%d file", "%d files"), ["count"]);
        let arabic = catalogue(
            "Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=6; plural=n==0 ? 0 : n==1 ? 1 : n==2 ? 2 : n%100>=3 && n%100<=10 ? 3 : n%100>=11 ? 4 : 5;\n",
            vec![
                entry(
                    None,
                    "Deleted %s",
                    None,
                    &["\u{62a}\u{645} \u{62d}\u{630}\u{641} %s"],
                ),
                entry(
                    None,
                    "%d file",
                    Some("%d files"),
                    &["0 %d", "1 %d", "2 %d", "few %d", "many %d", "other %d"],
                ),
            ],
        );
        let arabic =
            Domain::of(&[arabic]).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            arabic.text(&crate::tr!(DELETED, file = "notes.txt")),
            "\u{62a}\u{645} \u{62d}\u{630}\u{641} \u{2068}notes.txt\u{2069}"
        );
        let forms: Vec<String> = [0_u64, 1, 2, 3, 11, 100]
            .into_iter()
            .map(|count| arabic.text(&crate::tr!(COUNTED, count = count)))
            .collect();
        assert_eq!(
            forms,
            [
                "0 \u{2068}0\u{2069}",
                "1 \u{2068}1\u{2069}",
                "2 \u{2068}2\u{2069}",
                "few \u{2068}3\u{2069}",
                "many \u{2068}11\u{2069}",
                "other \u{2068}100\u{2069}"
            ]
        );
        let hebrew = catalogue(
            "Content-Type: text/plain; charset=UTF-8\nPlural-Forms: nplurals=2; plural=(n != 1);\n",
            vec![entry(
                None,
                "Deleted %s",
                None,
                &["\u{5e0}\u{5de}\u{5d7}\u{5e7} %s"],
            )],
        );
        let hebrew =
            Domain::of(&[hebrew]).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            hebrew.text(&crate::tr!(DELETED, file = "report 2026.pdf")),
            "\u{5e0}\u{5de}\u{5d7}\u{5e7} \u{2068}report 2026.pdf\u{2069}"
        );
    }

    /// The path a process names its own descriptor `file` by.
    fn own(file: &impl AsRawFd) -> PathBuf {
        PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
    }

    /// Verifies: SC-20. Technique: decision table -- each way the judge of
    /// the verified layer answers. Oracle: the mapping module's contract: a
    /// file of the layer mapped, any other read, none where there is none,
    /// and every other refusal said.
    #[test]
    fn a_catalogue_is_mapped_where_the_layer_vouches_for_it_and_read_elsewhere() {
        let bytes = german().mo();
        let memory = atomos_syscall::fs::memfd_sealed("atomos-gettext-taken", &bytes)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let path = own(&memory);
        let mapped = taken(&path, Ok(&memory), |file: &&std::fs::File| {
            ReadOnly::of_memory_file(*file)
        });
        assert!(
            matches!(&mapped, Ok(Some(Bytes::Mapped(mapping))) if **mapping == *bytes),
            "{mapped:?}"
        );
        // The mapping is what the lookup reads, in place.
        if let Ok(Some(mapped)) = mapped {
            let lookup = mo::Lookup::new(mapped)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(lookup.translation(None, "File"), Some("Datei"));
        }
        let no_map = |_: &&std::fs::File| -> Result<ReadOnly, mapping::Error> {
            Err(mapping::Error::Unmapped(Errno::NOMEM))
        };
        for judged in [
            mapping::Error::Unverified { device: 1 },
            mapping::Error::Writable {
                owner: 1000,
                mode: 0o100_664,
            },
        ] {
            let read = taken(&path, Err(judged), no_map);
            assert!(
                matches!(&read, Ok(Some(Bytes::Read(read))) if *read == bytes),
                "{read:?}"
            );
        }
        assert!(matches!(
            taken(&path, Err(mapping::Error::Unopened(Errno::NOENT)), no_map),
            Ok(None)
        ));
        assert!(matches!(
            taken(
                &path,
                Err(mapping::Error::Irregular { found: 0o040_000 }),
                no_map
            ),
            Err(Unloaded::Unmapped { .. })
        ));
        assert!(matches!(
            taken(&path, Ok(&memory), no_map),
            Err(Unloaded::Unmapped {
                source: mapping::Error::Unmapped(Errno::NOMEM),
                ..
            })
        ));
        // A descriptor the process does not have names no file.
        let gone = PathBuf::from(format!("/proc/self/fd/{}", i32::MAX));
        assert!(matches!(
            taken(&gone, Err(mapping::Error::Unverified { device: 1 }), no_map),
            Err(Unloaded::Unread { .. })
        ));
        // A file longer than any catalogue is read one byte past the bound,
        // and refused by its length.
        let long =
            atomos_syscall::fs::memfd_sealed("atomos-gettext-long", &vec![0_u8; mo::LARGEST + 10])
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let read = super::read(&own(&long))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read.len(), mo::LARGEST + 1);
        assert!(matches!(
            mo::Lookup::new(read),
            Err(mo::Error::Large { length }) if length == mo::LARGEST + 1
        ));
    }

    const FILES: Message = Message::counted("%d file", "%d files");

    #[test]
    fn english_says_each_message_as_it_is_written() {
        assert_eq!(English.text(&Message::new("Open")), "Open");
        assert_eq!(English.counted(&FILES, 1), "%d file");
        assert_eq!(English.counted(&FILES, 0), "%d files");
    }

    #[test]
    fn a_catalogue_says_its_translation_and_its_language_s_form() {
        let catalogue = crate::read(
            "msgid \"\"\nmsgstr \"Plural-Forms: nplurals=3; plural=(n%10==1 && n%100!=11 ? 0 : n%10>=2 && n%10<=4 && (n%100<10 || n%100>=20) ? 1 : 2);\\n\"\n\n\
             msgid \"Open\"\nmsgstr \"Otkryt'\"\n\n\
             msgid \"%d file\"\nmsgid_plural \"%d files\"\nmsgstr[0] \"%d fajl\"\nmsgstr[1] \"%d fajla\"\nmsgstr[2] \"%d fajlov\"\n\n\
             #, fuzzy\nmsgid \"Close\"\nmsgstr \"Zakryt'\"\n"
                .as_bytes(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(catalogue.text(&Message::new("Open")), "Otkryt'");
        assert_eq!(catalogue.text(&Message::new("Close")), "Close");
        assert_eq!(catalogue.text(&Message::new("Save")), "Save");
        assert_eq!(catalogue.counted(&FILES, 1), "%d fajl");
        assert_eq!(catalogue.counted(&FILES, 3), "%d fajla");
        assert_eq!(catalogue.counted(&FILES, 11), "%d fajlov");
        assert_eq!(catalogue.counted(&FILES, 21), "%d fajl");
        assert_eq!(crate::Catalogue::default().counted(&FILES, 3), "%d files");
        // A rule that does not read chooses no form: the English one.
        let unreadable = crate::read(
            "msgid \"\"\nmsgstr \"Plural-Forms: nplurals=3; plural=n%10=1 ? 0 : 1;\\n\"\n\n\
             msgid \"%d file\"\nmsgid_plural \"%d files\"\nmsgstr[0] \"%d fajl\"\nmsgstr[1] \"%d fajla\"\nmsgstr[2] \"%d fajlov\"\n"
                .as_bytes(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(unreadable.counted(&FILES, 1), "%d file");
        assert_eq!(unreadable.counted(&FILES, 3), "%d files");
    }
}
