// SPDX-License-Identifier: Apache-2.0

//! The service's interface on the person's session bus, as its calls and
//! their answers are written (Q-629: D-Bus between the apps and the
//! desktop; decision 0335).
//!
//! One service serves each person: it owns [`NAME`] and serves
//! [`INTERFACE`] at [`PATH`]:
//!
//! | Method | Arguments | Answer |
//! | --- | --- | --- |
//! | `Copy` | `aay` sources, `ay` destination, `s` conflict ([`Conflict::word`]), `a{ss}` words ([`WORD_KEYS`]), `h` the destination's descriptor, `h` the proof that the app may write there, `ah` each source folder's ([`Copy::folders`]) | `s` the work's id |
//! | `List` | | `a(ssssttsay)` the caller's work ([`described`]) |
//! | `Watch` | | as `List`, and from then on `Changed` and `Removed` for the caller's work, sent to the caller alone |
//! | `Resume` | `s` id, `h` the destination's descriptor, `h` the proof, `ah` each source folder's | |
//! | `Discard` | `s` id, `h` the destination's descriptor, `h` the proof | |
//! | `Cancel`, `Dismiss` | `s` id | |
//!
//! **Descriptors, never paths, are what the service reaches.** The app
//! opens the destination folder and each folder the sources are in,
//! `O_RDONLY | O_DIRECTORY`, and hands them over with the call -- a folder
//! for many sources, as one message carries 253 descriptors at the most
//! ([`work::FOLDERS`]); the paths name them, for the person and for the
//! app that hands them again after a restart, which closes every
//! descriptor. The service opens nothing of the person's; the job's
//! helper reads the named sources beneath their folders and writes
//! beneath the destination, and reaches nothing else
//! (`storage::Anchored`).
//!
//! **Who is served.** The person's own programs and the apps that ask the
//! service, and no other caller, each told by the unit its process runs
//! in, which the service reads through the process's descriptor the bus
//! hands over -- never by what the caller says:
//!
//! - a program in a login's session, or in a unit named as a terminal's
//!   shell (`atomos_peer::unit::is_terminal`), served as the person: what
//!   runs there has the person's rights. A program started from a terminal
//!   counts as the terminal's only while it truly runs in the shell's unit:
//!   one the bus or the service manager started runs in a unit of its own,
//!   and is judged by that. A program that confines itself there -- a
//!   sandbox started from a terminal -- is served as the person all the
//!   same: the service does not see that confinement, and the work's
//!   helper reads by the person's rights, so such a program hands the
//!   service no folder it is to be kept from. The unit's name is a hurdle
//!   within one user, not a wall: a process of the person's may take a
//!   terminal's name or join its group, which is nothing while every such
//!   process is unconfined (roadmap M22.3, its part 3, denies it a confined
//!   app);
//! - an app in its own unit, claimed by that unit's name
//!   (`atomos_peer::unit::Placement::claim`) and proven by the person's
//!   service manager, which runs the caller's process in that unit and
//!   describes it as the image installed it
//!   (`atomos_systemd_client::unit::Unit::granted`), whose program needs the
//!   service in atomos's one table of its programs
//!   (`service::asks_the_service`). An app started from Files runs in its
//!   own unit, which the bus starts it in, never in Files' (decision
//!   0238; atomos-cli's acceptance test
//!   `a_file_opened_in_files_opens_in_its_app`).
//!
//! Every other caller is refused, saying why, and said to the journal once
//! a connection.
//!
//! **A handed folder says where, never what may be read.** The service
//! holds no folder handed over to be the app's right to what is in it: a
//! process whose confinement lets it list a folder may be refused its
//! files, and the helper reads beneath the folder by its own rights. No
//! app is confined by a view of the files yet (roadmap M22.3, its part 3),
//! and no app such a view confines is to be served until the view is laid
//! on the work's helper before it opens anything, so that the kernel
//! judges each open as the app's: a test holds that no app asks the
//! service before then (`tests/service.rs`,
//! `no_app_asks_the_service_before_an_app_s_view_can_be_laid_on_its_helper`). A folder opened as a path alone (`O_PATH`) is
//! refused, and the destination must take an unnamed file (`O_TMPFILE`,
//! opened for writing through its descriptor), which leaves nothing
//! behind: the service holds each descriptor to this before it takes the
//! work (`service`).
//!
//! A piece of work is described as `(id, kind, title, state, done,
//! total, detail, folder)`: the state one of [`Shown::word`]'s, the bytes
//! written and to write, the detail the interruption's word
//! ([`Interruption::word`]) or the failure said whole, and the folder it
//! writes into. `Changed` carries one such description, at most ten times
//! a second for each work; `Removed` the id of one that is gone.
//!
//! The service reads every call as a stranger's: each argument is held
//! to its signature and to [`Work::checked`], and what fails is refused
//! with the bus's `InvalidArgs` before anything is done
//! (`fuzz/targets/operations_request.rs`).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::ReverseDomainName;

use crate::recovery::Interruption;
use crate::work::{self, Conflict, Copy, Kind, Words, Work};

/// The name the service owns on the person's session bus, atomos's own
/// (decision 0319).
pub const NAME: ReverseDomainName = atomos_namespace::name!("Operations");

/// The interface.
pub const INTERFACE: ReverseDomainName = atomos_namespace::name!("Operations1");

/// Its object.
pub const PATH: &str = atomos_namespace::reverse_domain_path!("Operations1");

/// The signal each change of a piece of work is told by.
pub const CHANGED: &str = "Changed";

/// The signal a piece of work that is gone is told by.
pub const REMOVED: &str = "Removed";

/// The keys of a work's words, as [`Words`] holds them.
pub const WORD_KEYS: [&str; 4] = ["title", "interrupted", "resume", "discard"];

/// What a piece of work is, as the app is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// It waits for its device's queue.
    Queued,
    /// It writes.
    Running,
    /// It puts what it wrote on the disk and gives it its names.
    Finishing,
    /// It waits for the person to resume or discard it.
    Interrupted(Interruption),
    /// It finished.
    Finished,
    /// It failed.
    Failed,
    /// It was cancelled.
    Cancelled,
}

impl Shown {
    /// The word it is written with.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Running => "running",
            Self::Finishing => "finishing",
            Self::Interrupted(_) => "interrupted",
            Self::Finished => "finished",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }
}

/// A piece of work, described for the app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    /// Its id.
    pub id: String,
    /// Its kind's word.
    pub kind: &'static str,
    /// Its title, in the app's words.
    pub title: String,
    /// What it is.
    pub shown: Shown,
    /// The bytes written.
    pub done: u64,
    /// The bytes to write.
    pub total: u64,
    /// Why it failed, said whole, where it did.
    pub failure: Option<String>,
    /// The folder it writes into.
    pub folder: PathBuf,
}

/// `description` as the bus carries it: `(ssssttsay)`.
#[must_use]
pub fn described(description: &Description) -> Value {
    let detail = match (description.shown, &description.failure) {
        (Shown::Interrupted(interruption), _) => interruption.word().to_owned(),
        (_, Some(failure)) => failure.clone(),
        (_, None) => String::new(),
    };
    Value::Struct(vec![
        description.id.as_str().into(),
        description.kind.into(),
        description.title.as_str().into(),
        description.shown.word().into(),
        Value::Uint64(description.done),
        Value::Uint64(description.total),
        detail.into(),
        bytes(&description.folder),
    ])
}

/// `descriptions` as the bus carries them: `a(ssssttsay)`.
#[must_use]
pub fn listed(descriptions: &[Description]) -> Value {
    let element = Type::Struct(vec![
        Type::String,
        Type::String,
        Type::String,
        Type::String,
        Type::Uint64,
        Type::Uint64,
        Type::String,
        Type::Array(Box::new(Type::Byte)),
    ]);
    Array::new(element, descriptions.iter().map(described).collect())
        .map_or(Value::Boolean(false), Value::Array)
}

atomos_error::error! {
    /// Why a call's arguments are refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refusal {
        /// They are not of the method's signature, a word is missing or
        /// unknown, or the descriptors are not one for each item.
        #[error("the arguments are not of the method's signature")]
        Signature,
        /// The work they describe may not start.
        #[error(transparent)]
        Work(#[from] work::Error),
    }
}

/// Which of a call's descriptors are which: their indices among those the
/// message carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handles {
    /// The destination folder's.
    pub destination: u32,
    /// The proof's: an unnamed file the app made beneath the destination.
    pub proof: u32,
    /// Each source folder's, in [`Copy::folders`]' order.
    pub folders: Vec<u32>,
}

/// The work a call of `Copy` with `arguments` describes, and which of its
/// descriptors are which.
///
/// # Errors
///
/// [`Refusal`] for arguments not of `(aayaysa{ss}hhah)`, a conflict or a
/// key of the words that is unknown, a word missing, a work that may not
/// start, and a source folder without a descriptor or one too many.
pub fn read(arguments: &[Value]) -> Result<(Work, Handles), Refusal> {
    let [
        Value::Array(sources),
        Value::Array(destination),
        Value::String(conflict),
        Value::Array(words),
        Value::UnixFd(destination_handle),
        Value::UnixFd(proof),
        Value::Array(source_handles),
    ] = arguments
    else {
        return Err(Refusal::Signature);
    };
    let sources = sources
        .items()
        .iter()
        .map(|source| source.array().and_then(path))
        .collect::<Option<Vec<_>>>()
        .ok_or(Refusal::Signature)?;
    let destination = path(destination).ok_or(Refusal::Signature)?;
    let conflict = Conflict::of(conflict).ok_or(Refusal::Signature)?;
    let mut said: [Option<String>; 4] = Default::default();
    for (key, value) in words.entries() {
        let index = key
            .string()
            .and_then(|key| WORD_KEYS.iter().position(|known| *known == key))
            .ok_or(Refusal::Signature)?;
        said[index] = Some(value.string().ok_or(Refusal::Signature)?.to_owned());
    }
    let [Some(title), Some(interrupted), Some(resume), Some(discard)] = said else {
        return Err(Refusal::Signature);
    };
    let work = Work {
        kind: Kind::Copy(Copy {
            sources,
            destination,
            conflict,
        }),
        words: Words {
            title,
            interrupted,
            resume,
            discard,
        },
    }
    .checked()?;
    let Kind::Copy(copy) = &work.kind;
    let handles = handles(
        *destination_handle,
        *proof,
        source_handles,
        copy.folders().len(),
    )?;
    Ok((work, handles))
}

/// The id and descriptors a call of `Resume` with `arguments` hands: the
/// service holds them to its work's folders.
///
/// # Errors
///
/// [`Refusal::Signature`] for arguments not of `(shhah)`.
pub fn resumption(arguments: &[Value]) -> Result<(String, Handles), Refusal> {
    let [
        Value::String(id),
        Value::UnixFd(destination),
        Value::UnixFd(proof),
        Value::Array(sources),
    ] = arguments
    else {
        return Err(Refusal::Signature);
    };
    Ok((
        id.clone(),
        handles(*destination, *proof, sources, sources.items().len())?,
    ))
}

/// The id and the descriptors a call of `Discard` with `arguments` hands:
/// the destination's, and the proof's; no source folder's.
///
/// # Errors
///
/// [`Refusal::Signature`] for arguments not of `(shh)`.
pub fn discarding(arguments: &[Value]) -> Result<(String, Handles), Refusal> {
    let [
        Value::String(id),
        Value::UnixFd(destination),
        Value::UnixFd(proof),
    ] = arguments
    else {
        return Err(Refusal::Signature);
    };
    Ok((
        id.clone(),
        Handles {
            destination: *destination,
            proof: *proof,
            folders: Vec::new(),
        },
    ))
}

/// The handles `destination`, `proof` and `folders`, one for each of
/// `count` folders.
fn handles(
    destination: u32,
    proof: u32,
    folders: &Array,
    count: usize,
) -> Result<Handles, Refusal> {
    let folders = folders
        .items()
        .iter()
        .map(Value::unix_fd)
        .collect::<Option<Vec<u32>>>()
        .filter(|folders| folders.len() == count)
        .ok_or(Refusal::Signature)?;
    Ok(Handles {
        destination,
        proof,
        folders,
    })
}

/// The path an `ay` holds: none where it holds anything but bytes.
fn path(bytes: &Array) -> Option<PathBuf> {
    bytes
        .items()
        .iter()
        .map(|byte| match byte {
            Value::Byte(byte) => Some(*byte),
            _ => None,
        })
        .collect::<Option<Vec<u8>>>()
        .map(|bytes| PathBuf::from(OsStr::from_bytes(&bytes)))
}

/// `path` as an `ay`.
fn bytes(path: &Path) -> Value {
    Value::Array(Array::of_bytes(path.as_os_str().as_bytes()))
}

/// The handles an app writes: the destination's descriptor first, the
/// proof's second, then each of `folders` source folders', in the order
/// the message carries them.
fn written_handles(folders: usize) -> [Value; 3] {
    let count = u32::try_from(folders).unwrap_or(u32::MAX).saturating_add(1);
    [
        Value::UnixFd(0),
        Value::UnixFd(1),
        Array::new(Type::UnixFd, (2..=count).map(Value::UnixFd).collect())
            .map_or(Value::Boolean(false), Value::Array),
    ]
}

/// The arguments of a call of `Copy` for `work`, as an app writes them:
/// its message then carries the destination's descriptor, the proof's and
/// each source folder's ([`Copy::folders`]), in that order.
#[must_use]
pub fn written(work: &Work) -> Vec<Value> {
    let Kind::Copy(copy) = &work.kind;
    let sources = Array::new(
        Type::Array(Box::new(Type::Byte)),
        copy.sources.iter().map(|source| bytes(source)).collect(),
    )
    .map_or(Value::Boolean(false), Value::Array);
    let words = Array::string_dictionary(WORD_KEYS.iter().map(|key| (*key).to_owned()).zip([
        work.words.title.clone(),
        work.words.interrupted.clone(),
        work.words.resume.clone(),
        work.words.discard.clone(),
    ]));
    let [destination, proof, handles] = written_handles(copy.folders().len());
    vec![
        sources,
        bytes(&copy.destination),
        copy.conflict.word().into(),
        Value::Array(words),
        destination,
        proof,
        handles,
    ]
}

/// The arguments of a call of `Resume` of work `id` whose sources are in
/// `folders` folders, as an app writes them: its message carries the
/// descriptors as a `Copy`'s does.
#[must_use]
pub fn resumed(id: &str, folders: usize) -> Vec<Value> {
    let [destination, proof, handles] = written_handles(folders);
    vec![id.into(), destination, proof, handles]
}

/// The arguments of a call of `Discard` of work `id`, as an app writes
/// them: its message carries the destination's descriptor and the
/// proof's, in that order.
#[must_use]
pub fn discarded(id: &str) -> Vec<Value> {
    vec![id.into(), Value::UnixFd(0), Value::UnixFd(1)]
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::PathBuf;

    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};
    use proptest::prelude::*;

    use super::{
        Description, Handles, Refusal, Shown, described, discarded, discarding, listed, read,
        resumed, resumption, written,
    };
    use crate::recovery::Interruption;
    use crate::work::{self, Conflict, Copy, Kind, Words, Work};

    fn work(sources: Vec<PathBuf>) -> Work {
        Work {
            kind: Kind::Copy(Copy {
                sources,
                destination: PathBuf::from("/home/ada/Bilder"),
                conflict: Conflict::Replace,
            }),
            words: Words {
                title: "Kopieren".to_owned(),
                interrupted: "Unterbrochen".to_owned(),
                resume: "Fortsetzen".to_owned(),
                discard: "Verwerfen".to_owned(),
            },
        }
    }

    /// Verifies: REQ-OPS-6. Technique: partition. Oracle: relation.
    #[test]
    fn a_copy_written_as_an_app_writes_it_is_read_as_the_same_work_and_descriptors() {
        let foreign = PathBuf::from(OsStr::from_bytes(b"/home/ada/\xffname"));
        let work = work(vec![
            PathBuf::from("/home/ada/a"),
            foreign,
            PathBuf::from("/media/stick/b"),
        ]);
        let handles = Handles {
            destination: 0,
            proof: 1,
            folders: vec![2, 3],
        };
        assert_eq!(read(&written(&work)), Ok((work, handles.clone())));
        assert_eq!(
            resumption(&resumed("00000000000000ff", 2)),
            Ok(("00000000000000ff".to_owned(), handles))
        );
        assert_eq!(
            discarding(&discarded("00000000000000ff")),
            Ok((
                "00000000000000ff".to_owned(),
                Handles {
                    destination: 0,
                    proof: 1,
                    folders: Vec::new()
                }
            ))
        );
    }

    /// Verifies: REQ-OPS-6. Technique: boundary value (a work in as many
    /// folders as one may be). Oracle: specification (one message carries
    /// every descriptor its call names: `SCM_MAX_FD`).
    #[test]
    fn a_work_in_as_many_folders_as_may_be_names_as_many_descriptors_as_a_message_carries() {
        let sources = (0..work::FOLDERS)
            .map(|folder| PathBuf::from(format!("/home/ada/{folder}/{folder}")))
            .collect();
        let written = written(&work(sources));
        let (_, handles) = read(&written).expect("read");
        assert_eq!(
            2 + handles.folders.len(),
            atomos_syscall::net::MAX_DESCRIPTORS
        );
        assert_eq!(
            handles.folders.iter().max().map(|&last| last as usize + 1),
            Some(atomos_syscall::net::MAX_DESCRIPTORS)
        );
    }

    /// Verifies: REQ-OPS-6. Technique: syntax. Oracle: specification.
    #[test]
    fn a_call_not_of_its_signature_is_refused_before_anything_is_done() {
        let good = written(&work(vec![PathBuf::from("/a")]));
        let mut cases: Vec<Vec<Value>> = vec![Vec::new(), good[..6].to_vec()];
        let mut replaced = |index: usize, value: Value| {
            let mut arguments = good.clone();
            arguments[index] = value;
            cases.push(arguments);
        };
        replaced(0, Value::Boolean(true));
        replaced(
            0,
            Value::Array(Array::new(Type::String, vec!["/a".into()]).expect("an array")),
        );
        replaced(
            1,
            Value::Array(Array::new(Type::String, vec!["/d".into()]).expect("an array")),
        );
        replaced(2, "keep-both".into());
        replaced(
            3,
            Value::Array(Array::string_dictionary([(
                "title".to_owned(),
                "t".to_owned(),
            )])),
        );
        let mut unknown: Vec<(String, String)> = super::WORD_KEYS
            .iter()
            .map(|key| ((*key).to_owned(), "w".to_owned()))
            .collect();
        unknown.push(("colour".to_owned(), "red".to_owned()));
        replaced(3, Value::Array(Array::string_dictionary(unknown)));
        replaced(
            3,
            Value::Array(Array::variant_dictionary(
                super::WORD_KEYS
                    .iter()
                    .map(|key| ((*key).to_owned(), Value::Uint32(1))),
            )),
        );
        // No proof, a folder without its descriptor, one too many, and none
        // of the descriptor's type.
        replaced(5, Value::Uint32(1));
        replaced(
            6,
            Value::Array(Array::new(Type::UnixFd, Vec::new()).expect("an array")),
        );
        replaced(
            6,
            Value::Array(
                Array::new(Type::UnixFd, vec![Value::UnixFd(2), Value::UnixFd(3)])
                    .expect("an array"),
            ),
        );
        replaced(
            6,
            Value::Array(Array::new(Type::Uint32, vec![Value::Uint32(2)]).expect("an array")),
        );
        for arguments in cases {
            assert_eq!(read(&arguments), Err(Refusal::Signature), "{arguments:?}");
        }
        assert_eq!(
            read(&written(&work(Vec::new()))),
            Err(Refusal::Work(work::Error::Empty))
        );
        assert_eq!(resumption(&["id".into()]), Err(Refusal::Signature));
        assert_eq!(
            resumption(&["id".into(), Value::UnixFd(0), Value::UnixFd(1)]),
            Err(Refusal::Signature)
        );
        assert_eq!(discarding(&["id".into()]), Err(Refusal::Signature));
        assert_eq!(
            discarding(&["id".into(), Value::UnixFd(0)]),
            Err(Refusal::Signature)
        );
    }

    /// Verifies: REQ-OPS-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_work_is_described_with_its_state_detail_and_folder() {
        let mut description = Description {
            id: "00000000000000ff".to_owned(),
            kind: "copy",
            title: "Kopieren".to_owned(),
            shown: Shown::Running,
            done: 5,
            total: 10,
            failure: None,
            folder: PathBuf::from("/home/ada/Bilder"),
        };
        let fields = |description: &Description| {
            described(description)
                .fields()
                .expect("a structure")
                .to_vec()
        };
        assert_eq!(
            fields(&description),
            [
                Value::from("00000000000000ff"),
                "copy".into(),
                "Kopieren".into(),
                "running".into(),
                Value::Uint64(5),
                Value::Uint64(10),
                "".into(),
                Value::Array(Array::of_bytes(b"/home/ada/Bilder")),
            ]
        );
        description.shown = Shown::Interrupted(Interruption::Restart);
        assert_eq!(
            fields(&description)[3..7],
            [
                "interrupted".into(),
                Value::Uint64(5),
                Value::Uint64(10),
                "restart".into()
            ]
        );
        description.shown = Shown::Failed;
        description.failure = Some("reading /a: gone".to_owned());
        assert_eq!(fields(&description)[6], Value::from("reading /a: gone"));
        assert_eq!(
            [
                Shown::Queued,
                Shown::Finishing,
                Shown::Finished,
                Shown::Cancelled
            ]
            .map(Shown::word),
            ["queued", "finishing", "finished", "cancelled"]
        );
        let list = listed(&[description.clone(), description]);
        assert_eq!(list.array().expect("an array").items().len(), 2);
        assert_eq!(list.type_of().to_string(), "a(ssssttsay)");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-OPS-6. Technique: property. Oracle: invariant.
        #[test]
        fn any_paths_and_words_are_read_back_or_refused_as_the_work_would_be(
            sources in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..12), 0..4),
            title in ".{0,8}",
        ) {
            let mut work = work(
                sources
                    .iter()
                    .map(|bytes| PathBuf::from(OsStr::from_bytes(bytes)))
                    .collect(),
            );
            work.words.title = title;
            let expected = work.clone().checked().map_err(Refusal::Work).map(|work| {
                let Kind::Copy(copy) = &work.kind;
                let count = u32::try_from(copy.folders().len()).expect("few");
                (work, Handles { destination: 0, proof: 1, folders: (2..=count + 1).collect() })
            });
            prop_assert_eq!(read(&written(&work)), expected);
        }
    }
}
