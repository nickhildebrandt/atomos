// SPDX-License-Identifier: Apache-2.0

//! The parts read from their files and renewed at their directories'
//! events: what the machine's source publishes for its judgements to take,
//! read beside the handshakes and never inside one.

#![expect(
    clippy::disallowed_types,
    reason = "the revocation check inside a TLS handshake, which runs on any thread and has no loop to take a FileWatch, watches its list's directories itself: one of the three places that keep an inotify instance of their own (decision 0415, ci/owners.tsv)"
)]

use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_cryptography::tls::revocation::Roots;
use atomos_syscall::fs::OFlags;
use atomos_syscall::fs::inotify::{self, CreateFlags, EventFlags, WatchFlags};
use atomos_syscall::malformed::Unreadable;

use super::{Place, Unread, View};
use crate::list::List;
use crate::standing::{self, Standing, Table};

/// What a directory's events are watched for: a file renamed into place,
/// written in place, or taken away, and the directory itself taken away.
pub(crate) const TOLD: WatchFlags = WatchFlags::MOVED_TO
    .union(WatchFlags::CLOSE_WRITE)
    .union(WatchFlags::DELETE)
    .union(WatchFlags::MOVED_FROM)
    .union(WatchFlags::DELETE_SELF)
    .union(WatchFlags::MOVE_SELF);

/// What a directory not there yet is waited for by, through the directory
/// above it: a name made or moved in.
pub(crate) const ABOVE: WatchFlags = WatchFlags::CREATE.union(WatchFlags::MOVED_TO);

/// What ends a watch: the directory removed or moved away, or the kernel's
/// word that the watch is gone.
const UNWATCHED: EventFlags = EventFlags::DELETE_SELF
    .union(EventFlags::MOVE_SELF)
    .union(EventFlags::IGNORED);

/// A read of the directories' events: room for many, and at least one
/// whole event of the longest name (inotify(7)). One buffer of this size,
/// on the stack, is every read of a renewal's.
pub(crate) const EVENTS_READ: usize = 4096;

/// The reads of the directories' events one renewal makes at most, each of
/// the one buffer of [`EVENTS_READ`] bytes.
pub(crate) const READS: usize = 4;

/// K, the events one renewal reads at most: [`READS`] reads of
/// [`EVENTS_READ`] bytes, each event at least the 16 bytes of its header --
/// 1,024. Where the last of the reads still finds events, more may wait
/// unread, and every part is read anew, as after the kernel's own word that
/// events were lost (`IN_Q_OVERFLOW`): never "nothing changed" where a
/// change may be unread.
#[cfg(test)]
pub(crate) const MOST_EVENTS: usize = READS * EVENTS_READ / 16;

/// A part the source reads, each from a directory of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Part {
    /// The revocation list, in its fetcher's directory.
    List,
    /// The register's table of standing, in its writer's directory.
    Table,
    /// The project's root, which tells a chain to it apart.
    Root,
}

impl Part {
    /// Every part, in the order [`Reader::watches`] keeps them.
    pub(crate) const ALL: [Self; 3] = [Self::List, Self::Table, Self::Root];

    /// Its place in [`Reader::watches`].
    const fn index(self) -> usize {
        self as usize
    }
}

impl Place {
    /// The directory `part` lies in, and its name there: none for a root
    /// the place does not read.
    pub(crate) fn of(&self, part: Part) -> Option<(&Path, &OsStr)> {
        match part {
            Part::List => Some((&self.lists, OsStr::new(LIST))),
            Part::Table => Some((&self.standing, OsStr::new(PROJECT))),
            Part::Root => {
                let root = self.root.as_deref()?;
                Some((root.parent()?, root.file_name()?))
            }
        }
    }

    /// The list's path in its directory.
    pub(crate) fn list(&self) -> PathBuf {
        self.lists.join(LIST)
    }

    /// The table's path in its directory.
    pub(crate) fn project(&self) -> PathBuf {
        self.standing.join(PROJECT)
    }
}

/// The list's name in its directory: [`crate::list::PATH`]'s.
const LIST: &str = "list";

/// The table's name in its directory: [`standing::PATH`]'s.
const PROJECT: &str = "project";

/// How a part's directory is watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum Watch {
    /// Not: the kernel refused the watch of it and of the directory above,
    /// which each renewal tries again.
    #[default]
    Not,
    /// Its own directory, by the number inotify gave the watch.
    Directory(i32),
    /// The directory above it, while it is not there: it is watched once
    /// it is made.
    Above(i32),
}

/// The parts as read, their directories' events, and what did not read.
#[derive(Debug)]
pub(crate) struct Reader {
    /// Where the parts lie.
    place: Place,
    /// The directories' events, one inotify instance read without waiting;
    /// none while the kernel gives none, which [`Reader::unread`] says.
    events: Option<OwnedFd>,
    /// Each part's watch, by [`Part::index`].
    watches: [Watch; 3],
    /// The project's roots, as last read.
    roots: Arc<Roots>,
    /// The organisations' roots the project trusts: none until
    /// 05-privaterevocation reads them.
    organisation: Arc<Roots>,
    /// The list: the image's floor, or a newer one of the machine's.
    list: Option<Arc<Listed>>,
    /// Whether the list held is the machine's, not the floor.
    listed: bool,
    /// The standing, followed from table to table.
    standing: Option<Standing>,
    /// The refusals of what did not read, the newest of each file.
    unread: Vec<Unread>,
}

impl Reader {
    /// The parts `place` holds, chains told apart by the project's root it
    /// names and by `organisation`: the directories watched first, then
    /// each part read, so that no part renamed into place between the two
    /// is missed.
    pub(crate) fn new(place: Place, organisation: Roots) -> Self {
        let mut reader = Self {
            place,
            events: None,
            watches: [Watch::Not; 3],
            roots: Arc::default(),
            organisation: Arc::new(organisation),
            list: None,
            listed: false,
            standing: None,
            unread: Vec::new(),
        };
        reader.rewatched([false; 3]);
        reader.read_floor();
        reader.read_list();
        reader.read_table();
        reader.read_root();
        reader
    }

    /// What the judgements take: the parts as read now.
    pub(crate) fn view(&self) -> View {
        View {
            list: self.list.clone(),
            standing: self.standing.clone().map(Arc::new),
            roots: Arc::clone(&self.roots),
            organisation: Arc::clone(&self.organisation),
        }
    }

    /// The refusals of the parts that did not read, the newest of each
    /// file.
    pub(crate) fn unread(&self) -> &[Unread] {
        &self.unread
    }

    /// The directories' events, which become readable at each change of
    /// a part: none where the kernel gave no instance.
    pub(crate) fn events(&self) -> Option<BorrowedFd<'_>> {
        self.events.as_ref().map(AsFd::as_fd)
    }

    /// Its events given up, as where the kernel gives no instance: what a
    /// test of a reader with nothing to wait on makes.
    #[cfg(test)]
    pub(crate) fn without_events(&mut self) {
        self.events = None;
    }

    /// Each part's directory not watched watched anew -- and one whose
    /// directory above told it was `made` --: which are watched now, each
    /// part then to be read again. A directory not there is waited for
    /// through the directory above it; where neither can be watched, why
    /// is kept to be said, in place of its last refusal.
    fn rewatched(&mut self, made: [bool; 3]) -> [bool; 3] {
        let mut anew = [false; 3];
        let due: Vec<(Part, PathBuf)> = Part::ALL
            .into_iter()
            .filter_map(|part| Some((part, self.place.of(part)?.0.to_path_buf())))
            .filter(|(part, _)| match self.watches[part.index()] {
                Watch::Not => true,
                Watch::Above(_) => made[part.index()],
                Watch::Directory(_) => false,
            })
            .collect();
        if due.is_empty() {
            return anew;
        }
        // The instance, made where there is none yet: where the kernel
        // gives none, each directory is said not watched by its answer.
        let events = match self.events.take() {
            Some(events) => Ok(events),
            #[expect(
                clippy::disallowed_methods,
                reason = "the revocation check inside a TLS handshake, which runs on any thread and has no loop to take a FileWatch: one of the three places that keep an inotify instance of their own (decision 0415, ci/owners.tsv)"
            )]
            None => inotify::init(CreateFlags::NONBLOCK),
        };
        for (part, directory) in due {
            let watch = &mut self.watches[part.index()];
            let told = events
                .as_ref()
                .map_err(|errno| *errno)
                .and_then(|events| inotify::add_watch(events, directory.as_path(), TOLD));
            match told {
                Ok(number) => {
                    self.unread.retain(|unread| unread.path != directory);
                    *watch = Watch::Directory(number);
                    anew[part.index()] = true;
                }
                Err(errno) => {
                    *watch = events
                        .as_ref()
                        .ok()
                        .zip(directory.parent())
                        .and_then(|(events, above)| inotify::add_watch(events, above, ABOVE).ok())
                        .map_or(Watch::Not, Watch::Above);
                    refused(&mut self.unread, &directory, errno, *watch != Watch::Not);
                }
            }
        }
        self.events = events.ok();
        anew
    }

    /// The parts renewed by their directories' events since the last
    /// renewal: each part a name of which was told read again, in its own
    /// directory alone. Waits for nothing, and reads at most K, 1,024,
    /// events ([`drained`]). A directory made where it was waited for is
    /// watched, and its part read; a watch the directory's removal ended is
    /// dropped, its part read again, and the directory waited for anew. A
    /// queue that overflowed lost names, and one not read empty within the
    /// bound may hold more: every part is read again, and every directory
    /// waited for looked at again.
    pub(crate) fn renewed(&mut self) {
        let mut new = self.rewatched([false; 3]);
        let (mut made, mut ended) = ([false; 3], [false; 3]);
        let (place, watches) = (&self.place, &self.watches);
        let anew = self.events.as_ref().is_some_and(|events| {
            let mut buffer = [0_u8; EVENTS_READ];
            drained(
                |buffer| inotify::read_events(events, buffer),
                &mut buffer,
                |event| {
                    let gone = event.mask.intersects(UNWATCHED);
                    for part in Part::ALL {
                        let Some((directory, name)) = place.of(part) else {
                            continue;
                        };
                        let index = part.index();
                        match watches[index] {
                            Watch::Directory(number) if number == event.watch => {
                                ended[index] |= gone;
                                new[index] |= gone || event.name.as_deref() == Some(name);
                            }
                            Watch::Above(number) if number == event.watch => {
                                ended[index] |= gone;
                                made[index] |= event.name.as_deref() == directory.file_name();
                            }
                            Watch::Directory(_) | Watch::Above(_) | Watch::Not => {}
                        }
                    }
                },
            )
        });
        if anew {
            (new, made) = ([true; 3], [true; 3]);
        }
        for part in Part::ALL {
            if ended[part.index()] {
                self.watches[part.index()] = Watch::Not;
            }
        }
        if made.contains(&true) || ended.contains(&true) {
            let anew = self.rewatched(made);
            new = std::array::from_fn(|index| new[index] || anew[index]);
        }
        if new[Part::List.index()] {
            self.read_list();
        }
        if new[Part::Table.index()] {
            self.read_table();
        }
        if new[Part::Root.index()] {
            self.read_root();
        }
    }

    /// The machine's list read again: taken where it is no older than the
    /// list held by its filters' moment -- the image's floor at the start
    /// --, refused and said where it is older, so that nothing rolls the
    /// check back to a list before one it took; where it does not read,
    /// the one held answers, the floor where none is.
    fn read_list(&mut self) {
        let path = self.place.list();
        let holding = self.listed;
        match listed(&mut self.unread, &path, holding) {
            Some(list) => match self.list.as_ref().map(|taken| taken.crlite_moment()) {
                Some(taken) if list.crlite_moment() < taken => self.unread.push(Unread {
                    why: format!(
                        "older than the list taken, of {} (milliseconds since 1970): not taken",
                        taken.0
                    ),
                    path,
                }),
                Some(_) | None => {
                    self.list = Some(Arc::new(list));
                    self.listed = true;
                }
            },
            None if self.list.is_none() => self.read_floor(),
            None => {}
        }
    }

    /// The image's list, the floor, read and held: at the start, and where
    /// no list is held -- it cannot change while the machine runs.
    fn read_floor(&mut self) {
        if let Some(floor) = listed(&mut self.unread, &self.place.floor, false) {
            self.list = Some(Arc::new(floor));
            self.listed = false;
        }
    }

    /// The table read again and followed: what it takes away at once, what
    /// it grants as [`Standing::follow`] says.
    fn read_table(&mut self) {
        let path = self.place.project();
        let read = bounded(&path, standing::LONGEST)
            .map_err(|error| atomos_error::said(&error))
            .and_then(|bytes| Table::read(&bytes).map_err(|unread| atomos_error::said(&unread)));
        let holding = self.standing.is_some();
        if let Some(table) = kept(&mut self.unread, &path, read, holding) {
            match &mut self.standing {
                Some(standing) => {
                    standing.follow(table);
                }
                None => self.standing = Some(Standing::new(table)),
            }
        }
    }

    /// The project's root read again, where the place names one: the roots
    /// it holds, none where it is not there; where it does not read, the
    /// roots last read, and the refusal kept to be said.
    fn read_root(&mut self) {
        let Some(path) = &self.place.root else {
            return;
        };
        self.unread.retain(|unread| &unread.path != path);
        let read = match bounded(path, LONGEST_ROOTS) {
            Ok(pem) if pem.len() > LONGEST_ROOTS => Err(format!(
                "longer than the {LONGEST_ROOTS} bytes a file of roots may be"
            )),
            Ok(pem) => Roots::read(&pem).map_err(|error| atomos_error::said(&error)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Roots::default()),
            Err(error) => Err(atomos_error::said(&error)),
        };
        match read {
            Ok(roots) => self.roots = Arc::new(roots),
            Err(why) => self.unread.push(Unread {
                path: path.clone(),
                why,
            }),
        }
    }
}

/// What the directories told since the last renewal, each event handed to
/// `each` in the kernel's order: `read` -- a read of the instance without
/// waiting, `inotify::read_events` -- made at most [`READS`] times, each
/// into the one fixed `buffer`, so that a renewal reads at most K events,
/// [`READS`] reads of [`EVENTS_READ`] bytes at 16 bytes an event at the
/// least -- 1,024 --, and holds no more of them than one read's.
/// Whether every part is to be read anew: the kernel lost events
/// (`IN_Q_OVERFLOW`), the last read still found some, so that more may
/// wait, or the kernel refused a read for another reason than that nothing
/// is there, or wrote bytes that are no events -- never "nothing
/// changed" where a change may be unread.
pub(crate) fn drained(
    mut read: impl FnMut(&mut [u8]) -> Result<Vec<inotify::Event>, Unreadable>,
    buffer: &mut [u8; EVENTS_READ],
    mut each: impl FnMut(&inotify::Event),
) -> bool {
    let mut lost = false;
    for _ in 0..READS {
        match read(buffer) {
            Ok(events) if !events.is_empty() => {
                for event in &events {
                    lost |= event.mask.contains(EventFlags::Q_OVERFLOW);
                    each(event);
                }
            }
            Ok(_) | Err(Unreadable::Kernel(atomos_syscall_process::Errno::AGAIN)) => return lost,
            Err(_) => return true,
        }
    }
    true
}

/// `directory` not watched, as the kernel answered `errno` -- and whether
/// the directory `above` it is watched for it: said in `unread`, in place
/// of its last refusal.
fn refused(
    unread: &mut Vec<Unread>,
    directory: &Path,
    errno: atomos_syscall_process::Errno,
    above: bool,
) {
    unread.retain(|unread| unread.path != directory);
    let waited = if above {
        "; waited for through the directory above it"
    } else {
        ""
    };
    unread.push(Unread {
        path: directory.to_path_buf(),
        why: format!("not watched: {}{waited}", atomos_error::said(&errno)),
    });
}

/// The list at `path`, where it reads; its refusal kept in `unread` where
/// it does not ([`kept`]), and its removal where a list read from it is
/// `holding`.
fn listed(unread: &mut Vec<Unread>, path: &Path, holding: bool) -> Option<Listed> {
    let read = regular(path)
        .map_err(|error| atomos_error::said(&error))
        .and_then(|file| Opened::open(file).map_err(|error| atomos_error::said(&error)))
        .and_then(|opened| List::read(opened).map_err(|unread| atomos_error::said(&unread)))
        .and_then(|list| {
            if list.place().intact() {
                Ok(list)
            } else {
                Err("it changed in place while it was read".to_owned())
            }
        });
    kept(unread, path, read, holding)
}

/// A list where it lies: its file, kept open from its reading on and read
/// by position, a few bytes a read, from the page cache every program
/// shares (decision 0415 item 5). The fetcher replaces a list by renaming
/// a new file over it and never writes one in place, so that the file
/// held stays the list that was read, whatever is renamed over its name,
/// until the next renewal takes the new one; a file changed in place
/// since it was read is told by its stamp ([`Opened::intact`]).
#[derive(Debug)]
pub(crate) struct Opened {
    /// The file, open for reading.
    file: File,
    /// Its stamp when it was opened.
    stamp: Stamp,
}

/// What tells a file changed in place: its length, and the moments its
/// contents and its inode last changed, as the kernel stamps them; and
/// how many names it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    /// Its length in bytes.
    length: u64,
    /// When its contents last changed: seconds and nanoseconds.
    modified: (i64, i64),
    /// When its inode last changed: seconds and nanoseconds.
    changed: (i64, i64),
    /// Its names in the file system: nought once a file was renamed over
    /// it.
    links: u64,
}

impl Stamp {
    /// `file`'s stamp now.
    fn of(file: &File) -> Result<Self, std::io::Error> {
        let metadata = file.metadata()?;
        Ok(Self {
            length: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
            links: metadata.nlink(),
        })
    }

    /// Whether `now`, the stamp of the same file later, tells it is still
    /// the file stamped: its length and contents' moment unchanged, and
    /// its inode's moment too while it has a name. A rename over the file
    /// unlinks it, which moves its inode's moment (ext4, tmpfs and ZFS
    /// alike) and leaves it no name: no name opens it to write in place
    /// from then on, so that its inode's moment tells nothing more of its
    /// contents (review R1, 2026-12-30). While it has a name, the inode's
    /// moment tells a write in place that set the contents' moment back.
    fn holds(&self, now: &Self) -> bool {
        now.length == self.length
            && now.modified == self.modified
            && (now.changed == self.changed || now.links == 0)
    }
}

impl Opened {
    /// `file`, stamped as it is now.
    fn open(file: File) -> Result<Self, std::io::Error> {
        let stamp = Stamp::of(&file)?;
        Ok(Self { file, stamp })
    }

    /// Whether the file is still the one opened: its stamp holding
    /// ([`Stamp::holds`]) -- not cut short, not written over in place --
    /// and still answering. A list's parts were checked once, at its
    /// reading; what a write in place leaves is no longer that list, and
    /// every answer taken from it since is said unreadable. A list renamed
    /// over it leaves it intact: it answers on until the next renewal takes
    /// the new list, and on for good where that one does not read. One
    /// `fstat(2)` a question. A write within the kernel's tick of a stamp
    /// before it -- the coarse clock of the file system's timestamps -- of
    /// the same length is not told; the fetcher never writes in place.
    pub(crate) fn intact(&self) -> bool {
        Stamp::of(&self.file).is_ok_and(|now| self.stamp.holds(&now))
    }
}

/// The machine's list, as a renewal took it.
pub(crate) type Listed = List<Opened>;

impl atomos_clubcard::Place for Opened {
    fn length(&self) -> Result<u64, std::io::Error> {
        Ok(self.stamp.length)
    }

    fn copy_at(&self, at: u64, into: &mut [u8]) -> Result<(), std::io::Error> {
        self.file.read_exact_at(into, at)
    }
}

/// The longest file of roots read: a project's root, or an organisation's
/// few, in PEM -- some kilobytes each.
const LONGEST_ROOTS: usize = 1 << 20;

/// `path`'s bytes, at most `bound` and one more -- what a reader refuses
/// as too long --, or what the system answered ([`regular`]).
pub(crate) fn bounded(path: &Path, bound: usize) -> Result<Vec<u8>, std::io::Error> {
    let file = regular(path)?;
    let mut bytes = Vec::new();
    let most = u64::try_from(bound).unwrap_or(u64::MAX).saturating_add(1);
    file.take(most).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// `path` opened for reading, where it is a regular file: opened without
/// waiting, so that nothing put in its place -- a FIFO -- holds the
/// reader.
fn regular(path: &Path) -> Result<File, std::io::Error> {
    let file = File::options()
        .read(true)
        .custom_flags(OFlags::NONBLOCK.bits().cast_signed())
        .open(path)?;
    let kind = file.metadata()?.file_type();
    if !kind.is_file() {
        let what = if kind.is_dir() {
            "a directory, not a file"
        } else {
            "not a regular file"
        };
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, what));
    }
    Ok(file)
}

/// `read` of `path`: its value, the file's refusal forgotten; or none, its
/// refusal kept in `unread`. A file that is not there is no refusal -- the
/// verdict says no part is there --, unless a part read from it is
/// `holding`: then its removal is said, the last that read answering.
fn kept<T>(
    unread: &mut Vec<Unread>,
    path: &Path,
    read: Result<T, String>,
    holding: bool,
) -> Option<T> {
    unread.retain(|unread| unread.path != path);
    match read {
        Ok(value) => Some(value),
        Err(why) => {
            if path.exists() {
                unread.push(Unread {
                    path: path.to_path_buf(),
                    why,
                });
            } else if holding {
                unread.push(Unread {
                    path: path.to_path_buf(),
                    why: "not there any more: the last that read answers".to_owned(),
                });
            }
            None
        }
    }
}
