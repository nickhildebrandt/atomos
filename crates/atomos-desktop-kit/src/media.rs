// SPDX-License-Identifier: Apache-2.0

//! The media types of the shared MIME database as the process's data
//! directories hold it: the compiled cache, `mime/mime.cache`, of each --
//! the person's data home's before those of `XDG_DATA_DIRS`, as
//! [`installed::directories`](crate::installed::directories) orders them --
//! read by atomos-mime, the one reader of the cache, each bounded and
//! refused whole beyond its bound; a directory without one passed over.
//! What an app asks of them is whether one type is another ([`Types::is_a`]),
//! as GIO's `g_content_type_is_a` answers it over the same caches: an app's
//! actions on files are offered for a file's type by it.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use atomos_desktop_entry::installed;
use atomos_directories::{Base, Directories};
use atomos_mime::Database;
use atomos_syscall_process::file::{Irregular, regular};

use crate::followed;

/// The cache's path below a data directory.
const CACHE: &str = "mime/mime.cache";

/// The directory of a data directory the cache is in.
const MIME: &str = "mime";

/// The most bytes a cache may hold: some fifty times shared-mime-info
/// 2.4's own, 164 KiB, which every package's types beside it would not
/// reach. A longer file is refused whole, never read in part.
pub const LONGEST: usize = 8 * 1024 * 1024;

/// Why a data directory's cache was not read.
#[derive(Debug, thiserror::Error)]
pub enum Refusal {
    /// Its file could not be read.
    #[error("the MIME cache {} could not be read", file.display())]
    Unread {
        /// The file.
        file: PathBuf,
        /// What the system said.
        #[source]
        source: io::Error,
    },
    /// It names no regular file -- a directory, a named pipe, a device, a
    /// symbolic link --, judged by the descriptor opened without waiting.
    #[error("the MIME cache {} is no regular file", file.display())]
    NoFile {
        /// The file.
        file: PathBuf,
    },
    /// Its file is longer than [`LONGEST`].
    #[error("the MIME cache {} is longer than {LONGEST} bytes", file.display())]
    TooLong {
        /// The file.
        file: PathBuf,
    },
    /// Its bytes are no cache of version 1.2.
    #[error("the MIME cache {} is refused", file.display())]
    Refused {
        /// The file.
        file: PathBuf,
        /// What is wrong with it.
        #[source]
        source: atomos_mime::Unread,
    },
}

impl Refusal {
    /// What the refusal says, its causes after it: what a program tells
    /// its journal.
    #[must_use]
    pub fn said(&self) -> String {
        atomos_error::said(self)
    }
}

/// The media types of the caches read, each cache's database in the order
/// of precedence of its directory; shared by a clone, not copied.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Types {
    /// Each cache's database, the first directory's first.
    databases: Arc<Vec<Database>>,
}

impl Types {
    /// Whether `mime_type` is `ancestor` or a subclass of it, over every
    /// cache read at once, as GIO reads the data directories' caches: each
    /// type by its own name, the first cache that names it an alias
    /// winning; its parents as any cache names them; and the
    /// specification's rules, which hold without any cache -- every `text`
    /// type is `text/plain`, every type but the `inode` ones is
    /// `application/octet-stream`, and every type of a media is that
    /// media's `*`, `image/*` say ([`Database::is_a`]).
    #[must_use]
    pub fn is_a(&self, mime_type: &str, ancestor: &str) -> bool {
        // No cache's database: the rules alone, asked of each type reached.
        let rules = Database::default();
        let ancestor = self.unaliased(ancestor);
        let mut seen = BTreeSet::new();
        let mut open = vec![self.unaliased(mime_type)];
        while let Some(reached) = open.pop() {
            if rules.is_a(reached, ancestor) {
                return true;
            }
            for parent in self
                .databases
                .iter()
                .flat_map(|database| database.parents(reached))
            {
                let parent = self.unaliased(parent);
                if seen.insert(parent) {
                    open.push(parent);
                }
            }
        }
        false
    }

    /// The type `mime_type` is an alias of in the first cache that names it
    /// one, or itself where none does.
    fn unaliased<'a>(&'a self, mime_type: &'a str) -> &'a str {
        self.databases
            .iter()
            .map(|database| database.unaliased(mime_type))
            .find(|unaliased| *unaliased != mime_type)
            .unwrap_or(mime_type)
    }
}

/// The media types of the process's data directories, the person's data
/// home's first, and the caches refused.
#[must_use]
pub fn read() -> (Types, Vec<Refusal>) {
    let directories = Directories::of_this_process();
    read_in(&directories.search(Base::Data))
}

/// The media types followed: read again while it is held.
#[derive(Debug)]
pub struct Followed {
    /// The types of the last read.
    types: Rc<RefCell<Types>>,
    /// The follow of the caches, held: dropped, it watches no more.
    _following: followed::Followed,
}

impl Followed {
    /// The types of the last read.
    #[must_use]
    pub fn types(&self) -> Types {
        self.types.borrow().clone()
    }
}

/// The media types of the process's data directories ([`read`]), read at
/// once and again whenever a cache changes -- `update-mime-database`
/// writing one anew, in a package's trigger or in the person's own data
/// home --, while the follow is held, each read's refusals handed to
/// `refused`: what changed within one turn of GLib's loop is read once, as
/// the loop goes idle.
#[must_use]
pub fn follow(refused: impl Fn(Vec<Refusal>) + 'static) -> Followed {
    let directories = Directories::of_this_process();
    follow_in(&directories.search(Base::Data), refused)
}

/// [`follow`] of the caches of `data`, data directories in their order of
/// precedence, on the thread's default main context: what a test follows.
/// Each data directory's `mime` is watched where it is a directory, else
/// the data directory itself, in which it may be made.
#[must_use]
pub fn follow_in<Data: AsRef<Path>>(
    data: &[Data],
    refused: impl Fn(Vec<Refusal>) + 'static,
) -> Followed {
    let data: Vec<PathBuf> = data
        .iter()
        .map(|directory| directory.as_ref().to_path_buf())
        .collect();
    let types = Rc::new(RefCell::new(Types::default()));
    let (watched, read, kept) = (data.clone(), data, Rc::clone(&types));
    let following = followed::follow(
        move || watched_of(&watched),
        move || {
            let (now, unread) = read_in(&read);
            kept.replace(now);
            refused(unread);
        },
    );
    Followed {
        types,
        _following: following,
    }
}

/// The directories a follow of `data`'s caches watches: each data
/// directory's `mime`, where it is a directory; else the data directory,
/// where it is one; else the nearest directory above it that is
/// (`installed::existing_above`) -- never a path not there, which GIO's
/// file monitor polls every few seconds until it appears.
fn watched_of(data: &[PathBuf]) -> Vec<PathBuf> {
    data.iter()
        .filter_map(|directory| {
            let mime = directory.join(MIME);
            if mime.is_dir() {
                Some(mime)
            } else if directory.is_dir() {
                Some(directory.clone())
            } else {
                installed::existing_above(directory)
            }
        })
        .collect()
}

/// [`read`] of the caches of `data`, data directories in their order of
/// precedence: what a test reads.
#[must_use]
pub fn read_in<Data: AsRef<Path>>(data: &[Data]) -> (Types, Vec<Refusal>) {
    let mut databases = Vec::new();
    let mut refused = Vec::new();
    for directory in data {
        match cached(&directory.as_ref().join(CACHE)) {
            Ok(Some(database)) => databases.push(database),
            Ok(None) => {}
            Err(refusal) => refused.push(refusal),
        }
    }
    let types = Types {
        databases: Arc::new(databases),
    };
    (types, refused)
}

/// The database of the cache `file`, read to [`LONGEST`] at most; none
/// where there is no such file.
fn cached(file: &Path) -> Result<Option<Database>, Refusal> {
    // Opened first, without waiting and through no symbolic link at its
    // name, and judged by what the descriptor is: a named pipe put in the
    // cache's place at any time is refused at once, never waited on by
    // the app's thread -- no look at the name comes before the open.
    let mut bytes = Vec::new();
    let limit = u64::try_from(LONGEST).unwrap_or(u64::MAX);
    let read = regular(file).and_then(|opened| opened.take(limit + 1).read_to_end(&mut bytes));
    match read {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) if Irregular::of(&error).is_some() => {
            return Err(Refusal::NoFile {
                file: file.to_owned(),
            });
        }
        Err(source) => {
            return Err(Refusal::Unread {
                file: file.to_owned(),
                source,
            });
        }
    }
    if bytes.len() > LONGEST {
        return Err(Refusal::TooLong {
            file: file.to_owned(),
        });
    }
    match atomos_mime::read(&bytes) {
        Ok(database) => Ok(Some(database)),
        Err(source) => Err(Refusal::Refused {
            file: file.to_owned(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::rc::Rc;
    use std::time::Instant;

    use atomos_directories::{Base, Directories};
    use atomos_testkit::faults::{Placed, placed};
    use atomos_testkit::timeout::Timeout;

    use super::{CACHE, LONGEST, Refusal, Types, follow, follow_in, read, read_in, watched_of};

    /// A note, named a memo too, a subclass of a jotting.
    const NOTES: &str = "<mime-type type=\"text/x-note\">\
           <comment>Note</comment>\
           <glob pattern=\"*.note\"/>\
           <alias type=\"text/x-memo\"/>\
           <sub-class-of type=\"application/x-jotting\"/>\
         </mime-type>";

    /// A jotting, a subclass of a writing; and a draft, which a memo names
    /// here.
    const WRITINGS: &str = "<mime-type type=\"application/x-jotting\">\
           <comment>Jotting</comment>\
           <sub-class-of type=\"application/x-writing\"/>\
         </mime-type>\
         <mime-type type=\"application/x-draft\">\
           <comment>Draft</comment>\
           <alias type=\"text/x-memo\"/>\
         </mime-type>";

    /// A type of two parents whose parents are one type's subclasses.
    const DIAMOND: &str = "<mime-type type=\"application/x-both\">\
           <comment>Both</comment>\
           <sub-class-of type=\"application/x-left\"/>\
           <sub-class-of type=\"application/x-right\"/>\
         </mime-type>\
         <mime-type type=\"application/x-left\">\
           <comment>Left</comment>\
           <sub-class-of type=\"application/x-root\"/>\
         </mime-type>\
         <mime-type type=\"application/x-right\">\
           <comment>Right</comment>\
           <sub-class-of type=\"application/x-root\"/>\
         </mime-type>";

    /// `definitions`, `mime-type` elements of one package of
    /// shared-mime-info's, compiled by atomos-mime's writer into the cache
    /// of the data directory `data`.
    fn cache_compiled_into(data: &Path, definitions: &str) {
        let package = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
             <mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n\
             {definitions}\n\
             </mime-info>\n"
        );
        let files = atomos_mime::compiled(&[("test.xml", package.as_bytes())])
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        cache_laid(data, &files["mime.cache"]);
    }

    /// `bytes` laid as the cache of the data directory `data`.
    fn cache_laid(data: &Path, bytes: &[u8]) {
        let file = data.join(CACHE);
        let folder = file.parent().unwrap_or_else(|| panic!("no folder"));
        fs::create_dir_all(folder).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        fs::write(&file, bytes).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// What each of `refused` says.
    fn refusals_said(refused: &[Refusal]) -> Vec<String> {
        refused.iter().map(Refusal::said).collect()
    }

    /// A data directory of the test's own.
    fn data_directory() -> tempfile::TempDir {
        tempfile::tempdir().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// Verifies: R23.17. Technique: equivalence classes -- a type itself,
    /// its alias, its parent, the rules of `text/plain`, of
    /// `application/octet-stream` and of a media's `*`, and none. Oracle:
    /// specification (the shared MIME-info database's "Subclassing";
    /// GIO's `g_content_type_is_a` over a cache atomos-mime writes).
    #[test]
    fn a_cache_atomos_mime_writes_is_read_and_asked_whether_a_type_is_another() {
        let data = data_directory();
        cache_compiled_into(data.path(), NOTES);
        let (types, refused) = read_in(&[data.path()]);
        assert_eq!(refusals_said(&refused), Vec::<String>::new());
        for (kind, ancestor) in [
            ("text/x-note", "text/x-note"),
            ("text/x-memo", "text/x-note"),
            ("text/x-note", "text/x-memo"),
            ("text/x-memo", "application/x-jotting"),
            ("text/x-note", "text/plain"),
            ("text/x-note", "application/octet-stream"),
            ("application/x-jotting", "application/*"),
            ("text/x-note", "text/*"),
        ] {
            assert!(types.is_a(kind, ancestor), "{kind} is {ancestor}");
        }
        for (kind, ancestor) in [
            ("text/x-note", "application/x-writing"),
            ("application/x-jotting", "text/x-note"),
            ("text/x-note", "image/*"),
            ("inode/directory", "application/octet-stream"),
        ] {
            assert!(!types.is_a(kind, ancestor), "{kind} is no {ancestor}");
        }
    }

    /// Verifies: R23.17. Technique: boundary -- a type reached by two of
    /// its subclasses, asked of once, and of a type none of them is.
    /// Oracle: specification (the shared MIME-info database's
    /// "Subclassing": a type may have several parents, and the relation is
    /// transitive).
    #[test]
    fn a_type_reached_twice_is_asked_of_once() {
        let data = data_directory();
        cache_compiled_into(data.path(), DIAMOND);
        let (types, refused) = read_in(&[data.path()]);
        assert_eq!(refusals_said(&refused), Vec::<String>::new());
        assert!(types.is_a("application/x-both", "application/x-root"));
        assert!(types.is_a("application/x-both", "application/x-right"));
        assert!(!types.is_a("application/x-both", "image/png"));
        assert!(!types.is_a("application/x-root", "application/x-both"));
    }

    /// Verifies: R23.17. Technique: scenario -- a subclass named only by
    /// the second directory's cache, reached from a type of the first; an
    /// alias both name, the first's winning; each directory alone.
    /// Oracle: specification (GIO's reading of every data directory's
    /// cache, the first's alias before a later one's).
    #[test]
    fn a_subclass_of_a_later_directory_s_cache_counts_and_the_first_alias_wins() {
        let (first, second) = (data_directory(), data_directory());
        cache_compiled_into(first.path(), NOTES);
        cache_compiled_into(second.path(), WRITINGS);
        let (both, refused) = read_in(&[first.path(), second.path()]);
        assert_eq!(refusals_said(&refused), Vec::<String>::new());
        assert!(both.is_a("text/x-memo", "application/x-writing"));
        assert!(both.is_a("application/x-jotting", "application/x-writing"));
        assert!(!both.is_a("text/x-memo", "application/x-draft"));
        let (first_alone, _) = read_in(&[first.path()]);
        assert!(!first_alone.is_a("text/x-memo", "application/x-writing"));
        let (second_alone, _) = read_in(&[second.path()]);
        assert!(second_alone.is_a("text/x-memo", "application/x-draft"));
        assert!(!second_alone.is_a("text/x-note", "application/x-writing"));
    }

    /// Verifies: R23.17. Technique: boundary -- a data directory without a
    /// cache, and no data directory. Oracle: specification (a directory
    /// without a cache holds no types; the specification's rules hold
    /// without any, as GIO's do).
    #[test]
    fn a_directory_without_a_cache_is_passed_over_and_the_rules_still_hold() {
        let data = data_directory();
        let (types, refused) = read_in(&[data.path()]);
        assert_eq!(refusals_said(&refused), Vec::<String>::new());
        assert_eq!(types, Types::default());
        let (none, refused) = read_in::<&Path>(&[]);
        assert_eq!(refusals_said(&refused), Vec::<String>::new());
        assert_eq!(none, Types::default());
        assert!(types.is_a("image/png", "image/png"));
        assert!(types.is_a("image/png", "image/*"));
        assert!(types.is_a("text/x-anything", "text/plain"));
        assert!(types.is_a("image/png", "application/octet-stream"));
        assert!(!types.is_a("image/png", "text/plain"));
        assert!(!types.is_a("inode/directory", "application/octet-stream"));
    }

    /// Verifies: R23.17. Technique: equivalence classes of a cache refused
    /// -- a directory of its name, a `mime` that is a file, one byte past
    /// [`LONGEST`], bytes that are no cache -- each beside a directory
    /// whose cache is read. Oracle: specification (a file refused whole,
    /// never read in part, and said; the other directories' types kept).
    #[test]
    fn a_cache_that_cannot_be_read_is_refused_and_the_others_are_kept() {
        let good = data_directory();
        cache_compiled_into(good.path(), NOTES);
        let refused_by = |data: &Path| {
            let (types, mut refused) = read_in(&[data, good.path()]);
            assert!(types.is_a("text/x-memo", "application/x-jotting"));
            assert_eq!(refused.len(), 1, "{:?}", refusals_said(&refused));
            refused.remove(0)
        };
        let folder = data_directory();
        fs::create_dir_all(folder.path().join(CACHE))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refusal = refused_by(folder.path());
        assert!(
            matches!(&refusal, Refusal::NoFile { file } if *file == folder.path().join(CACHE)),
            "{}",
            atomos_error::said(&refusal)
        );
        // A named pipe nobody writes and a symbolic link, each in the
        // cache's place: refused at once by what the descriptor opened
        // without waiting is, the link never followed.
        for kind in [Placed::NamedPipe, Placed::Link] {
            let odd = data_directory();
            fs::create_dir_all(odd.path().join("mime"))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            placed(kind, &odd.path().join(CACHE));
            let refusal = refused_by(odd.path());
            assert!(
                matches!(&refusal, Refusal::NoFile { file } if *file == odd.path().join(CACHE)),
                "{kind:?}: {}",
                refusal.said()
            );
        }
        let blocked = data_directory();
        fs::write(blocked.path().join("mime"), b"")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let refusal = refused_by(blocked.path());
        assert!(
            matches!(&refusal, Refusal::Unread { file, .. } if *file == blocked.path().join(CACHE)),
            "{}",
            atomos_error::said(&refusal)
        );
        let long = data_directory();
        cache_laid(long.path(), &vec![0; LONGEST + 1]);
        let refusal = refused_by(long.path());
        assert!(
            matches!(&refusal, Refusal::TooLong { file } if *file == long.path().join(CACHE)),
            "{}",
            atomos_error::said(&refusal)
        );
        assert_eq!(
            refusal.said(),
            format!(
                "the MIME cache {} is longer than 8388608 bytes",
                long.path().join(CACHE).display()
            )
        );
        let other = data_directory();
        cache_laid(other.path(), b"no cache\n");
        let refusal = refused_by(other.path());
        assert!(
            matches!(&refusal, Refusal::Refused { file, .. } if *file == other.path().join(CACHE)),
            "{}",
            atomos_error::said(&refusal)
        );
        // The longest cache is read whole, its bytes no cache.
        let longest = data_directory();
        cache_laid(longest.path(), &vec![0; LONGEST]);
        let refusal = refused_by(longest.path());
        assert!(
            matches!(&refusal, Refusal::Refused { .. }),
            "{}",
            atomos_error::said(&refusal)
        );
    }

    /// Verifies: R23.17. Technique: equivalence -- the process's own data
    /// directories. Oracle: specification (atomos-directories' order of
    /// them, the person's data home first, as `installed` reads them).
    #[test]
    fn the_process_s_types_are_those_of_its_data_directories() {
        let directories = Directories::of_this_process();
        let (types, refused) = read();
        let (named, named_refused) = read_in(&directories.search(Base::Data));
        assert_eq!(types, named);
        assert_eq!(refused.len(), named_refused.len());
        glib::MainContext::new()
            .with_thread_default(|| {
                let followed = follow(|_| {});
                assert_eq!(followed.types(), types);
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Verifies: R23.17. Technique: partition (a data directory with its
    /// `mime` directory, one without, one not there below a directory not
    /// there either). Oracle: specification (GIO's file monitor polls a
    /// path not there: only directories that are there are watched).
    #[test]
    fn a_follow_watches_only_directories_that_are_there() {
        let root = data_directory();
        let (with, without) = (root.path().join("with"), root.path().join("without"));
        cache_compiled_into(&with, NOTES);
        fs::create_dir_all(&without)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let gone = root.path().join("gone").join("share");
        assert_eq!(
            watched_of(&[with.clone(), without.clone(), gone]),
            [with.join("mime"), without, root.path().to_path_buf()]
        );
        assert_eq!(
            watched_of(&[PathBuf::from("relative")]),
            Vec::<PathBuf>::new()
        );
    }

    /// Verifies: R23.17. Technique: scenario (a data directory not there,
    /// below a directory not there either, followed; its cache laid with
    /// every directory above it). Oracle: specification (GIO reads the
    /// caches again once they change, a data directory made after the
    /// start too).
    #[test]
    fn a_cache_under_a_data_directory_made_after_the_follow_is_read() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let root = data_directory();
                let data = root.path().join("later").join("share");
                let followed = follow_in(&[&data], |_| {});
                assert!(
                    !followed
                        .types()
                        .is_a("text/x-memo", "application/x-jotting")
                );
                let deadline = Instant::now() + Timeout::Answer.duration();
                let wake = glib::timeout_source_new(
                    Timeout::Answer.duration(),
                    None,
                    glib::Priority::DEFAULT,
                    || glib::ControlFlow::Break,
                );
                wake.attach(Some(&context));
                cache_compiled_into(&data, NOTES);
                while !followed
                    .types()
                    .is_a("text/x-memo", "application/x-jotting")
                {
                    assert!(Instant::now() < deadline, "not read: {followed:?}");
                    context.iteration(true);
                }
                wake.destroy();
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }

    /// Verifies: R23.17. Technique: scenario (a data directory without its
    /// `mime` directory, followed; a cache written there after; another
    /// written over it; one refused). Oracle: specification (GIO reads the
    /// caches again once they change: a subclass the new cache names is
    /// one from then on, without the app's restart or a change of the
    /// applications installed).
    #[test]
    fn a_cache_written_after_the_follow_is_read() {
        let context = glib::MainContext::new();
        context
            .with_thread_default(|| {
                let data = data_directory();
                let told: Rc<RefCell<Vec<usize>>> = Rc::default();
                let kept = Rc::clone(&told);
                let followed = follow_in(&[data.path()], move |refused| {
                    kept.borrow_mut().push(refused.len());
                });
                assert_eq!(*told.borrow(), [0]);
                let shown = format!("{followed:?}");
                assert!(
                    shown.contains("types") && shown.contains("monitors"),
                    "{shown}"
                );
                assert!(
                    !followed
                        .types()
                        .is_a("text/x-memo", "application/x-jotting")
                );
                // The loop woken at the deadline at the latest, where no
                // change comes.
                let deadline = Instant::now() + Timeout::Answer.duration();
                let wake = glib::timeout_source_new(
                    Timeout::Answer.duration(),
                    None,
                    glib::Priority::DEFAULT,
                    || glib::ControlFlow::Break,
                );
                wake.attach(Some(&context));
                let until = |holds: &dyn Fn(&Types) -> bool| {
                    while !holds(&followed.types()) {
                        assert!(Instant::now() < deadline, "not read again: {followed:?}");
                        context.iteration(true);
                    }
                };
                // Made with its `mime` directory, which the data directory's
                // watch sees.
                cache_compiled_into(data.path(), NOTES);
                until(&|types| types.is_a("text/x-memo", "application/x-jotting"));
                // Written over, in the `mime` directory watched from the
                // read on.
                cache_compiled_into(data.path(), DIAMOND);
                until(&|types| types.is_a("application/x-both", "application/x-root"));
                assert!(
                    !followed
                        .types()
                        .is_a("text/x-memo", "application/x-jotting")
                );
                // Refused: the types are none, and the refusal told.
                cache_laid(data.path(), b"no cache\n");
                until(&|types| !types.is_a("application/x-both", "application/x-root"));
                assert_eq!(told.borrow().last(), Some(&1));
                wake.destroy();
            })
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    }
}
