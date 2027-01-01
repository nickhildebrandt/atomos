// SPDX-License-Identifier: Apache-2.0

//! Each kind of call atomos's backup programs make of `zfs`
//! (`atomos-modules`, `src/backup/programs/mod.rs`), as data, and what OpenZFS
//! answered to them, recorded: [`STEPS`] and [`ANSWERS`]. A transcript of
//! the calls made of a `zfs` -- made by this crate's test target
//! `zfs_answers`, below a dataset of their own, made there and destroyed
//! again -- is said here, normalised, and held to the recording, which
//! names the first line that differs. Two `zfs` are held to it: the model of
//! `zfs` the backup's programs' tests run against (`data/zfs-answers/model`),
//! on every host, and the OpenZFS of a machine with a pool, to which a QEMU
//! test hands the test target's program to run as root (`atomos-cli`,
//! `tests/acceptance/pooled.rs`). A model that drifts from OpenZFS, or an
//! OpenZFS that answers otherwise than it did, fails there.
//!
//! What starts `zfs` is the test target's, never this module's: it holds
//! what is pure -- the calls, the normalisation, the holding. The calls are
//! made in their order, each with its arguments as they are: no shell
//! stands between, and a pipeline is two programs joined by a pipe. The
//! transcript says of each call:
//!
//! ```text
//! $ zfs <the call>
//! > <a line it printed>
//! ! <a line it complained of>
//! exit <how it ended>
//! ```
//!
//! and of a pipeline, `$ zfs <send> | zfs <receive>`, what the send
//! complained of, `sent <how it ended>`, then the receive as a call.
//!
//! What a pool makes its own is said by what it equals, not by its digits
//! (the normalisation, each rule a test of its own, so that none hides a
//! difference that is real):
//!
//! - a GUID or a transaction group in a column a step names
//!   ([`Own::Identity`]) is `#N`, numbered as each is first seen across the
//!   whole transcript: two that are equal stay equal, two that differ stay
//!   apart;
//! - a time in a column a step names ([`Own::Time`]) is `TIME`;
//! - a size in a column a step names ([`Own::Size`]) is `SIZE` where it is
//!   digits alone, and stays as it is otherwise;
//! - a column holding `-`, ZFS's word for no value, stays `-`;
//! - what a call prints in no order ZFS promises -- datasets beside each
//!   other, listed as its hash of their names has them -- is said sorted by
//!   its bytes ([`Step::Call`]'s `ordered`), every other in its order;
//! - the dataset the calls are made below is said `ROOT`, and the directory
//!   of the work, which holds the key, `WORK`.
//!
//! Every other character is held as it is: a line is split at its newline
//! alone, a carriage return or a space at its end is part of it.

use std::collections::BTreeMap;
use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;

/// What OpenZFS 2.4.5 answered to [`STEPS`], made below `backups` on a
/// test's backup hub (the pool `atomos-cli`'s `data/machines/backup`
/// project's `keeper` holds), normalised as this module says.
pub const ANSWERS: &str = include_str!("../data/zfs-answers/answers.txt");

/// The moment of the first snapshots, as the backup's programs name one:
/// the snapshot a hold may be left on, let go before the root is destroyed.
pub const ONE: &str = "atomos-20261222T183000Z";

/// A column of what a call prints, by its number from 1, whose value a
/// pool makes its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    /// A GUID or a transaction group: `#N`, by first sight.
    Identity(usize),
    /// A time: `TIME`.
    Time(usize),
    /// A size: `SIZE`, where it is digits alone.
    Size(usize),
}

/// One step of the transcript.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// `zfs <words>`.
    Call {
        /// Its arguments, split at each space, `ROOT` and `WORK` standing
        /// for the dataset the calls are made below and the work's
        /// directory.
        words: &'static str,
        /// The columns of what it prints that a pool makes its own.
        own: &'static [Own],
        /// Whether ZFS promises the order of the lines it prints.
        ordered: bool,
    },
    /// `zfs <send> | zfs <receive>`, each as a call's words: what the
    /// receive left of the stream, refusing it at its first record, read
    /// to its end, so that the send ends as it would have, not by a pipe
    /// closed under it.
    Piped {
        /// The send's words.
        send: &'static str,
        /// The receive's words.
        receive: &'static str,
    },
}

/// A call whose answer a pool makes nothing of its own in.
const fn call(words: &'static str) -> Step {
    Step::Call {
        words,
        own: &[],
        ordered: true,
    }
}

/// A call printing in its order, its columns `own` a pool's own.
const fn read(words: &'static str, own: &'static [Own]) -> Step {
    Step::Call {
        words,
        own,
        ordered: true,
    }
}

/// A call printing in no order ZFS promises, its columns `own` a pool's
/// own.
const fn unordered(words: &'static str, own: &'static [Own]) -> Step {
    Step::Call {
        words,
        own,
        ordered: false,
    }
}

/// `zfs <send> | zfs <receive>`.
const fn piped(send: &'static str, receive: &'static str) -> Step {
    Step::Piped { send, receive }
}

/// The transcript, whole and in its order: what the backup's programs ask
/// of `zfs`, each the way they ask it, and the refusals they read.
pub const STEPS: &[Step] = &[
    // A pool's datasets: its key's root, encrypted by a raw key, and one
    // below it, which takes its key from there.
    call("create -u -o canmount=off -o mountpoint=none ROOT"),
    call("create -u -o encryption=on -o keyformat=raw -o keylocation=file://WORK/key ROOT/data"),
    call("create -u ROOT/data/home"),
    call("create -u ROOT/data/home"),
    call("create -u ROOT/nothing/below"),
    call("create -u -p ROOT/hub/received/files/data"),
    call("get -H -o value encryption ROOT/data/home"),
    call("get -H -o value keyformat ROOT/data/home"),
    call("get -H -o value encryptionroot ROOT/data/home"),
    call("get -H -o value origin ROOT/data/home"),
    call("get -H -o value encryption ROOT"),
    // A property of atomos's own: set, read where it is set and where it
    // is not, read with every other set there, and taken away.
    call("set atomos:restore-moment=atomos-20261222T183000Z ROOT/data"),
    call("get -H -o value -s local atomos:restore-moment ROOT/data"),
    call("get -H -o value -s local atomos:restore-moment ROOT/data/home"),
    call("get -H -p -o property,value -s local all ROOT/data"),
    call("inherit atomos:restore-moment ROOT/data"),
    call("get -H -o value -s local atomos:restore-moment ROOT/data"),
    call("get -H -o value -s local atomos:restore-moment ROOT/nothing"),
    read("get -H -p -o value used ROOT/data", &[Own::Size(1)]),
    read("get -H -p -o value available ROOT/data", &[Own::Size(1)]),
    // Snapshots at one moment, bookmarked and signed.
    call("snapshot ROOT/data@atomos-20261222T183000Z ROOT/data/home@atomos-20261222T183000Z"),
    call("snapshot ROOT/data@atomos-20261222T183000Z"),
    call("bookmark ROOT/data@atomos-20261222T183000Z ROOT/data#atomos-20261222T183000Z"),
    call("bookmark ROOT/data@atomos-20261222T183000Z ROOT/data#atomos-20261222T183000Z"),
    call("set atomos:backup-signed=c2lnbmVk ROOT/data@atomos-20261222T183000Z"),
    read(
        "list -H -p -o name,guid -t snapshot -s createtxg -d 1 ROOT/data",
        &[Own::Identity(2)],
    ),
    read(
        "list -H -p -o name,guid -t bookmark -s createtxg -d 1 ROOT/data",
        &[Own::Identity(2)],
    ),
    read(
        "list -H -p -o name,guid -t bookmark -d 1 ROOT/data",
        &[Own::Identity(2)],
    ),
    read(
        "list -H -p -o name,guid,atomos:backup-signed -t snapshot -s createtxg ROOT/data \
         ROOT/data/home",
        &[Own::Identity(2)],
    ),
    read(
        "get -H -p -o value guid ROOT/data@atomos-20261222T183000Z",
        &[Own::Identity(1)],
    ),
    read(
        "get -H -p -o value guid ROOT/data#atomos-20261222T183000Z",
        &[Own::Identity(1)],
    ),
    call("get -H -o value -s local atomos:backup-signed ROOT/data@atomos-20261222T183000Z"),
    call("list -H -o name -t snapshot -d 1 ROOT/data"),
    call("list -H -o name -t snapshot -s createtxg -r ROOT/data"),
    call("list -H -o name -t snapshot,bookmark -s createtxg -d 1 ROOT/data"),
    // Each snapshot dated by the trusted time, the snapshots and the
    // bookmarks listed with their creation and their date, which a bookmark
    // holds none of.
    call("set atomos:backup-taken=1797290000 ROOT/data@atomos-20261222T183000Z"),
    read(
        "list -H -p -o name,creation,atomos:backup-taken -t snapshot -s createtxg -d 1 ROOT/data",
        &[Own::Time(2)],
    ),
    read(
        "list -H -p -o name,creation,atomos:backup-taken -t bookmark -s createtxg -d 1 ROOT/data",
        &[Own::Time(2)],
    ),
    unordered("list -H -o name -t filesystem -d 1 ROOT", &[]),
    unordered("list -H -o name -t filesystem -d 2 ROOT", &[]),
    unordered("list -H -o name -t filesystem -d 3 ROOT", &[]),
    call("list -H -o name -t filesystem -s createtxg -d 1 ROOT/hub/received/files"),
    call("list -H -o name ROOT/data"),
    call("list -H -o name ROOT/nothing"),
    // The newest held, and what a hold keeps.
    call("hold atomos-newest ROOT/data@atomos-20261222T183000Z"),
    call("hold atomos-newest ROOT/data@atomos-20261222T183000Z"),
    read(
        "holds -H ROOT/data@atomos-20261222T183000Z",
        &[Own::Time(3)],
    ),
    call("list -H -o name,userrefs -t snapshot -r ROOT/data"),
    call("destroy ROOT/data@atomos-20261222T183000Z"),
    call("release atomos-newest ROOT/data@atomos-20261222T183000Z"),
    call("release atomos-newest ROOT/data@atomos-20261222T183000Z"),
    call("list -H -o name,userrefs -t snapshot -r ROOT/data"),
    // A second moment, and what a hub receives of both: the first whole,
    // the second from the first's bookmark, raw.
    call("snapshot ROOT/data@atomos-20261222T190000Z ROOT/data/home@atomos-20261222T190000Z"),
    piped(
        "send -w ROOT/data@atomos-20261222T183000Z",
        "receive -u ROOT/hub/received/files/data/atomos-20261222T183000Z",
    ),
    piped(
        "send -w -i ROOT/data#atomos-20261222T183000Z ROOT/data@atomos-20261222T190000Z",
        "receive -u ROOT/hub/received/files/data/atomos-20261222T183000Z",
    ),
    piped(
        "send -w -i ROOT/data#atomos-20261222T183000Z ROOT/data@atomos-20261222T190000Z",
        "receive -u ROOT/hub/received/files/data/atomos-20261222T183000Z",
    ),
    piped(
        "send -w -i ROOT/data@atomos-20261222T183000Z ROOT/data@atomos-20261222T190000Z",
        "receive -u ROOT/hub/received/files/data/atomos-20261222T190000Z",
    ),
    piped(
        "send ROOT/data@atomos-20261222T190000Z",
        "receive -u ROOT/hub/received/files/data/plain",
    ),
    piped(
        "send -w ROOT/data@nothing",
        "receive -u ROOT/hub/received/files/data/none",
    ),
    unordered(
        "list -H -p -o name,guid,createtxg -t all -r ROOT/hub/received/files",
        &[Own::Identity(2), Own::Identity(3)],
    ),
    call("get -H -o value encryption ROOT/hub/received/files/data/atomos-20261222T183000Z"),
    call("get -H -o value keyformat ROOT/hub/received/files/data/atomos-20261222T183000Z"),
    call("get -H -o value encryptionroot ROOT/hub/received/files/data/atomos-20261222T183000Z"),
    call("get -H -o value origin ROOT/hub/received/files/data/atomos-20261222T183000Z"),
    call(
        "get -H -o property -s received all \
         ROOT/hub/received/files/data/atomos-20261222T183000Z",
    ),
    call(
        "set atomos:backup-received=1797290000 \
         ROOT/hub/received/files/data/atomos-20261222T183000Z@atomos-20261222T183000Z",
    ),
    call(
        "get -H -p -o value -s local atomos:backup-received \
         ROOT/hub/received/files/data/atomos-20261222T183000Z@atomos-20261222T183000Z",
    ),
    call(
        "get -H -p -o value -s local atomos:backup-received \
         ROOT/hub/received/files/data/atomos-20261222T183000Z@atomos-20261222T190000Z",
    ),
    // A received snapshot's name marked to be judged, the snapshots listed
    // with the mark in the order the hub received them, the mark taken away
    // and listed again; a snapshot asked for by its name, there and not.
    call(
        "set atomos:backup-name-unjudged=yes \
         ROOT/hub/received/files/data/atomos-20261222T183000Z@atomos-20261222T190000Z",
    ),
    call(
        "list -H -o name,atomos:backup-name-unjudged -t snapshot -s createtxg -r \
         ROOT/hub/received/files/data",
    ),
    call(
        "inherit atomos:backup-name-unjudged \
         ROOT/hub/received/files/data/atomos-20261222T183000Z@atomos-20261222T190000Z",
    ),
    call(
        "list -H -o name,atomos:backup-name-unjudged -t snapshot -s createtxg -r \
         ROOT/hub/received/files/data",
    ),
    call(
        "list -H -o name ROOT/hub/received/files/data/atomos-20261222T183000Z@atomos-20261222T190000Z",
    ),
    call(
        "list -H -o name ROOT/hub/received/files/data/atomos-20261222T183000Z@atomos-20261222T170000Z",
    ),
    // Renamed, destroyed, and the key let go and taken up again.
    call(
        "rename ROOT/hub/received/files/data/atomos-20261222T183000Z \
         ROOT/hub/received/files/data/moved",
    ),
    // Generations in the order they were made, whatever their names: the
    // one made last, named first, listed last.
    call("create -u ROOT/hub/received/files/data/atomos-20261222T170000Z"),
    call("list -H -o name -t filesystem -s createtxg -d 1 ROOT/hub/received/files/data"),
    call("rename ROOT/data/home ROOT/data"),
    call("rename ROOT/nothing ROOT/data/elsewhere"),
    call("create -u -p ROOT/parent/child"),
    call("destroy ROOT/parent"),
    call("destroy ROOT/hub/received/files/data/moved@atomos-20261222T183000Z"),
    call("destroy -r ROOT/hub/received/files/data/moved"),
    call("destroy ROOT/nothing/below"),
    call("list -H -o name -t all -r ROOT/hub"),
    // Snapshots of one dataset, unsorted, in the order they were taken,
    // whatever their names.
    call("snapshot ROOT/data@atomos-20261222T170000Z"),
    call("list -H -o name -t snapshot -d 1 ROOT/data"),
    call("unload-key ROOT/data"),
    call("get -H -o value keystatus ROOT/data"),
    call("get -H -o value keystatus ROOT/data/home"),
    // Every key below a dataset, with the root it is loaded at: as the
    // check lists what a check cut short left loaded, let go and loaded.
    unordered(
        "list -H -o name,encryptionroot,keystatus -t filesystem -r ROOT",
        &[],
    ),
    call("load-key -L file://WORK/key ROOT/data"),
    call("load-key -L file://WORK/key ROOT/data"),
    unordered(
        "list -H -o name,encryptionroot,keystatus -t filesystem -r ROOT",
        &[],
    ),
    call("allow -u root snapshot,hold,release ROOT/data"),
    call("unallow -r -u root ROOT/data"),
];

atomos_error::error! {
    /// A transcript held to the answers recorded, where it answered otherwise.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Otherwise {
        /// The first line that differs, by its number from 1: what was
        /// answered, and what the answers recorded say there, if anything.
        #[error(
            "zfs answered otherwise at line {line}:\n  {answered}\nwhere the answers recorded say:\n  {}",
            recorded.as_deref().unwrap_or("(nothing more)")
        )]
        Differs {
            /// Its number, from 1.
            line: usize,
            /// What was answered.
            answered: String,
            /// What the answers recorded say there.
            recorded: Option<String>,
        },
        /// Everything answered as recorded, and the recording goes on at the
        /// line `line`.
        #[error(
            "zfs answered less than the answers recorded say, which go on at line {line}:\n  {recorded}"
        )]
        Less {
            /// Its number, from 1.
            line: usize,
            /// What the recording says there.
            recorded: String,
        },
    }
}

/// Each line of `text`, split at its newline alone: a carriage return or
/// a space at its end stays, and a last line without a newline is a line.
pub fn lines(text: &str) -> impl Iterator<Item = &str> {
    text.split_terminator('\n')
}

/// `transcript` held to `answers`: line by line, the first that differs
/// said with what each says, or the first the transcript does not reach.
///
/// # Errors
///
/// Where the transcript answered otherwise ([`Otherwise`]).
pub fn held(transcript: &str, answers: &str) -> Result<(), Otherwise> {
    let mut recorded = lines(answers);
    for (number, answered) in lines(transcript).enumerate() {
        let expected = recorded.next();
        if expected != Some(answered) {
            return Err(Otherwise::Differs {
                line: number + 1,
                answered: answered.to_owned(),
                recorded: expected.map(str::to_owned),
            });
        }
    }
    match recorded.next() {
        Some(more) => Err(Otherwise::Less {
            line: lines(transcript).count() + 1,
            recorded: more.to_owned(),
        }),
        None => Ok(()),
    }
}

/// A column's value as the transcript says it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Field {
    /// Said as it is.
    Kept(String),
    /// A GUID or a transaction group, numbered once the lines are in the
    /// order they are said in.
    Counted(String),
}

/// What is said so far, normalised: the transcript's lines, and the GUIDs
/// and transaction groups numbered by first sight.
#[derive(Debug, Default)]
pub struct Said {
    /// The lines said.
    lines: Vec<String>,
    /// Each GUID or transaction group seen, with its number.
    seen: BTreeMap<String, usize>,
    /// The dataset the calls are made below, said `ROOT`.
    root: String,
    /// The work's directory, said `WORK`.
    work: String,
}

impl Said {
    /// Nothing said yet, of calls made below `root` with the work in
    /// `work`.
    #[must_use]
    pub fn below(root: &str, work: &str) -> Self {
        Self {
            root: root.to_owned(),
            work: work.to_owned(),
            ..Self::default()
        }
    }

    /// `text` with the work's directory said `WORK` and the root `ROOT`.
    fn rooted(&self, text: &str) -> String {
        let worked = if self.work.is_empty() {
            text.to_owned()
        } else {
            text.replace(&self.work, "WORK")
        };
        if self.root.is_empty() {
            worked
        } else {
            worked.replace(&self.root, "ROOT")
        }
    }

    /// `line`, said as it is.
    pub fn line(&mut self, line: &str) {
        self.lines.push(line.to_owned());
    }

    /// What a call printed, `printed`, a line each after `> `, its columns
    /// `own` a pool's own, sorted unless `ordered`.
    pub fn printed(&mut self, printed: &str, own: &[Own], ordered: bool) {
        let mut marked: Vec<Vec<Field>> = lines(printed).map(|line| marked(line, own)).collect();
        if !ordered {
            // Sorted as the values are, before any is numbered.
            marked.sort_by_cached_key(|fields| key(fields));
        }
        for fields in marked {
            let said: Vec<String> = fields
                .into_iter()
                .map(|field| match field {
                    Field::Kept(text) => self.rooted(&text),
                    Field::Counted(value) => {
                        let next = self.seen.len() + 1;
                        format!("#{}", self.seen.entry(value).or_insert(next))
                    }
                })
                .collect();
            self.lines.push(format!("> {}", said.join("\t")));
        }
    }

    /// What a call complained of, `complained`, a line each after `! `.
    pub fn complained(&mut self, complained: &str) {
        for line in lines(complained) {
            let said = format!("! {}", self.rooted(line));
            self.lines.push(said);
        }
    }

    /// The transcript said: each line, and a newline after each.
    #[must_use]
    pub fn transcript(&self) -> String {
        let mut transcript = String::new();
        for line in &self.lines {
            transcript.push_str(line);
            transcript.push('\n');
        }
        transcript
    }
}

/// `line`'s columns -- split at each tab -- with those `own` names marked:
/// a GUID or a transaction group to be counted, a time `TIME`, a size of
/// digits alone `SIZE`; a column that is `-`, or not there, as it is, and
/// one named again after it was counted as the first naming made it -- no
/// step of [`STEPS`] names a column twice.
fn marked(line: &str, own: &[Own]) -> Vec<Field> {
    if line.is_empty() {
        return vec![Field::Kept(String::new())];
    }
    let mut fields: Vec<Field> = line
        .split('\t')
        .map(|column| Field::Kept(column.to_owned()))
        .collect();
    for column in own {
        let (Own::Identity(number) | Own::Time(number) | Own::Size(number)) = *column;
        let Some(field) = number.checked_sub(1).and_then(|at| fields.get_mut(at)) else {
            continue;
        };
        let Field::Kept(value) = field else {
            continue;
        };
        let digits = !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit());
        *field = match column {
            _ if value == "-" => continue,
            Own::Identity(_) => Field::Counted(std::mem::take(value)),
            Own::Time(_) => Field::Kept("TIME".to_owned()),
            Own::Size(_) if digits => Field::Kept("SIZE".to_owned()),
            Own::Size(_) => continue,
        };
    }
    fields
}

/// `fields` as they are, the values to be counted among them: what an
/// unordered list is sorted by.
fn key(fields: &[Field]) -> String {
    fields
        .iter()
        .map(|field| match field {
            Field::Kept(text) | Field::Counted(text) => text.as_str(),
        })
        .collect::<Vec<_>>()
        .join("\t")
}

/// How `status` ended, as a shell says it: its code, or 128 and the
/// signal that ended it.
#[must_use]
pub fn ended(status: ExitStatus) -> i32 {
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .unwrap_or(-1)
}

/// The record of a resume token as OpenZFS writes it
/// (`get_receive_resume_token_impl`): the packed name-value list `packed`
/// compressed with zlib at level 6, as its `gzip_compress` compresses it --
/// what a reader of a token is held to, beside the tokens a real OpenZFS
/// wrote.
///
/// # Errors
///
/// What zlib's compressor says, writing into memory.
pub fn resume_record(packed: &[u8]) -> Result<Vec<u8>, std::io::Error> {
    use std::io::Write as _;
    let mut compressing = atomos_archive_encoder::Encoder::new(
        atomos_archive_encoder::Encoding::Zlib(atomos_archive_methods::Zlib(6)),
        Vec::new(),
    )?;
    compressing.write_all(packed)?;
    compressing.finish()
}

/// `words` with `ROOT` and `WORK` for `root` and `work`, split at each
/// space.
#[must_use]
pub fn arguments(words: &str, root: &str, work: &str) -> Vec<String> {
    words
        .split(' ')
        .map(|word| word.replace("WORK", work).replace("ROOT", root))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;
    use std::process::ExitStatus;

    use proptest::prelude::*;

    use super::{
        ANSWERS, Otherwise, Own, STEPS, Said, Step, arguments, call, ended, held, lines, piped,
        read, resume_record, unordered,
    };

    proptest! {
        #![proptest_config(crate::properties::configuration())]
        #[test]
        fn numbering_keeps_equal_values_equal_and_different_values_apart(
            values in proptest::collection::vec(0_u8..6, 1..40),
            ordered: bool,
        ) {
            // Technique: property. The values counted are numbered so
            // that two are said alike exactly where they were alike: the
            // numbering hides no difference and makes none.
            let printed = values
                .iter()
                .enumerate()
                .fold(String::new(), |printed, (at, value)| printed + &format!("{at:03}\t{value}\n"));
            let mut said = Said::below("", "");
            said.printed(&printed, &[Own::Identity(2)], ordered);
            let numbers: Vec<String> = lines(&said.transcript())
                .map(|line| line.rsplit('\t').next().unwrap_or_default().to_owned())
                .collect();
            prop_assert_eq!(numbers.len(), values.len());
            for (one, first) in values.iter().enumerate() {
                for (other, second) in values.iter().enumerate() {
                    prop_assert_eq!(first == second, numbers[one] == numbers[other]);
                }
            }
        }

        #[test]
        fn any_recorded_line_changed_to_any_other_text_is_named(
            at in 0_usize..324,
            text in "[ -~\t\r]{0,40}",
        ) {
            // Technique: property. Whatever one line of the recording is
            // changed to, the holding names that line and both texts.
            let recorded: Vec<&str> = lines(ANSWERS).collect();
            prop_assume!(recorded[at] != text);
            let changed = recorded.iter().enumerate().fold(String::new(), |changed, (other, line)| {
                changed + if other == at { text.as_str() } else { line } + "\n"
            });
            prop_assert_eq!(
                held(ANSWERS, &changed),
                Err(Otherwise::Differs {
                    line: at + 1,
                    answered: recorded[at].to_owned(),
                    recorded: Some(text.clone()),
                })
            );
        }
    }

    #[test]
    fn the_steps_are_the_calls_the_answers_recorded_in_their_order() {
        // Oracle: the recording's own call lines. Each step said is the
        // call line the answers recorded at its place: the table asks what
        // was recorded, nothing more and nothing less.
        let recorded: Vec<&str> = lines(ANSWERS)
            .filter(|line| line.starts_with("$ zfs "))
            .collect();
        let stepped: Vec<String> = STEPS
            .iter()
            .map(|step| match *step {
                Step::Call { words, .. } => format!("$ zfs {words}"),
                Step::Piped { send, receive } => format!("$ zfs {send} | zfs {receive}"),
            })
            .collect();
        assert_eq!(stepped, recorded);
    }

    #[test]
    fn the_answers_held_to_themselves_hold() {
        assert_eq!(held(ANSWERS, ANSWERS), Ok(()));
    }

    #[test]
    fn every_recorded_line_changed_once_fails_naming_that_line_and_both_texts() {
        // Technique: mutation of the oracle, every one of the recording's
        // lines changed once, a line that several calls share once at each
        // of its places. Each fails at its own line, saying what was
        // answered and what the recording says: none is hidden by another.
        let recorded: Vec<&str> = lines(ANSWERS).collect();
        assert_eq!(recorded.len(), 324);
        for (at, line) in recorded.iter().enumerate() {
            let changed = recorded
                .iter()
                .enumerate()
                .fold(String::new(), |changed, (other, text)| {
                    changed + text + if other == at { "~\n" } else { "\n" }
                });
            let otherwise = held(ANSWERS, &changed).expect_err(line);
            assert_eq!(
                otherwise,
                Otherwise::Differs {
                    line: at + 1,
                    answered: (*line).to_owned(),
                    recorded: Some(format!("{line}~")),
                },
            );
            assert_eq!(
                otherwise.to_string(),
                format!(
                    "zfs answered otherwise at line {}:\n  {line}\nwhere the answers recorded \
                     say:\n  {line}~",
                    at + 1
                )
            );
        }
    }

    #[test]
    fn a_transcript_longer_or_shorter_than_the_recording_says_where() {
        // Boundary values: one line more, one line less.
        let more = format!("{ANSWERS}exit 0\n");
        assert_eq!(
            held(&more, ANSWERS).map_err(|otherwise| otherwise.to_string()),
            Err(
                "zfs answered otherwise at line 325:\n  exit 0\nwhere the answers recorded \
                 say:\n  (nothing more)"
                    .to_owned()
            )
        );
        let less = lines(ANSWERS)
            .take(323)
            .fold(String::new(), |less, line| less + line + "\n");
        assert_eq!(
            held(&less, ANSWERS).map_err(|otherwise| otherwise.to_string()),
            Err(
                "zfs answered less than the answers recorded say, which go on at line 324:\n  \
                 exit 0"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_carriage_return_or_a_space_at_a_line_s_end_is_a_difference() {
        // Error guessing: what a reader that trims would hide.
        for answered in ["exit 0\r\n", "exit 0 \n"] {
            assert!(matches!(
                held(answered, "exit 0\n"),
                Err(Otherwise::Differs { line: 1, .. })
            ));
        }
    }

    #[test]
    fn guids_and_transaction_groups_are_numbered_by_first_sight_across_calls() {
        // One rule of the normalisation: equal values stay equal, values
        // that differ stay apart, the number by the first sight of each,
        // across calls, and a column not named keeps its digits.
        let mut said = Said::below("", "");
        said.printed("a\t111\t7\n", &[Own::Identity(2)], true);
        said.printed(
            "b\t222\t222\nc\t111\t-\n",
            &[Own::Identity(2), Own::Identity(3)],
            true,
        );
        assert_eq!(said.transcript(), "> a\t#1\t7\n> b\t#2\t#2\n> c\t#1\t-\n");
    }

    #[test]
    fn a_time_is_time_whatever_it_reads_and_a_dash_stays() {
        let mut said = Said::below("", "");
        said.printed("a\t1797292800\nb\tyesterday\nc\t-\n", &[Own::Time(2)], true);
        assert_eq!(said.transcript(), "> a\tTIME\n> b\tTIME\n> c\t-\n");
    }

    #[test]
    fn a_size_is_size_only_where_it_is_digits_alone() {
        // What is no number of bytes -- a size ZFS said for people, an
        // empty column -- shows as it is.
        let mut said = Said::below("", "");
        said.printed("123\n1.5G\n\n-\n12a\n", &[Own::Size(1)], true);
        assert_eq!(said.transcript(), "> SIZE\n> 1.5G\n> \n> -\n> 12a\n");
    }

    #[test]
    fn a_column_a_line_does_not_have_is_left_and_column_zero_names_none() {
        let mut said = Said::below("", "");
        said.printed("a\n", &[Own::Identity(2), Own::Time(0), Own::Size(3)], true);
        assert_eq!(said.transcript(), "> a\n");
    }

    #[test]
    fn a_column_named_twice_keeps_what_its_first_naming_made_and_no_step_names_one_twice() {
        let mut said = Said::below("", "");
        said.printed(
            "a\t7\n",
            &[Own::Identity(2), Own::Time(2), Own::Size(2)],
            true,
        );
        assert_eq!(said.transcript(), "> a\t#1\n");
        for step in STEPS {
            if let Step::Call { words, own, .. } = step {
                let mut columns: Vec<usize> = own
                    .iter()
                    .map(|(Own::Identity(column) | Own::Time(column) | Own::Size(column))| *column)
                    .collect();
                columns.sort_unstable();
                columns.dedup();
                assert_eq!(columns.len(), own.len(), "{words}");
            }
        }
    }

    #[test]
    fn each_kind_of_step_is_made_as_its_maker_says() {
        // The makers STEPS is written with, each held to the step it makes.
        assert_eq!(
            call("list"),
            Step::Call {
                words: "list",
                own: &[],
                ordered: true
            }
        );
        assert_eq!(
            read("get", &[Own::Size(1)]),
            Step::Call {
                words: "get",
                own: &[Own::Size(1)],
                ordered: true
            }
        );
        assert_eq!(
            unordered("list", &[Own::Identity(2)]),
            Step::Call {
                words: "list",
                own: &[Own::Identity(2)],
                ordered: false
            }
        );
        assert_eq!(
            piped("send", "receive"),
            Step::Piped {
                send: "send",
                receive: "receive"
            }
        );
    }

    #[test]
    fn an_unordered_list_is_sorted_by_its_bytes_before_its_values_are_numbered() {
        // Sorted as the values are, then numbered in the order said; an
        // ordered list keeps the order it was printed in.
        let mut said = Said::below("", "");
        said.printed("b\t9\nB\t8\na\t7\n", &[Own::Identity(2)], false);
        assert_eq!(said.transcript(), "> B\t#1\n> a\t#2\n> b\t#3\n");
        let mut kept = Said::below("", "");
        kept.printed("b\nB\na\n", &[], true);
        assert_eq!(kept.transcript(), "> b\n> B\n> a\n");
    }

    #[test]
    fn the_root_and_the_work_are_said_by_their_names_and_nothing_else_is() {
        let mut said = Said::below("pool/atomos-zfs-answers", "/tmp/work");
        said.printed(
            "file:///tmp/work/key\tpool/atomos-zfs-answers/data\tpool/other\n",
            &[],
            true,
        );
        said.complained("cannot open 'pool/atomos-zfs-answers/x': gone\n");
        said.line("exit 1");
        assert_eq!(
            said.transcript(),
            "> file://WORK/key\tROOT/data\tpool/other\n! cannot open 'ROOT/x': gone\nexit 1\n"
        );
    }

    #[test]
    fn a_status_is_its_code_or_128_and_its_signal() {
        assert_eq!(ended(ExitStatus::from_raw(3 << 8)), 3);
        assert_eq!(ended(ExitStatus::from_raw(15)), 143);
    }

    #[test]
    fn a_call_s_words_have_the_root_and_the_work_in_their_place() {
        assert_eq!(
            arguments("load-key -L file://WORK/key ROOT/data", "p/r", "/w"),
            ["load-key", "-L", "file:///w/key", "p/r/data"]
        );
    }
    #[test]
    fn a_resume_record_is_zlib_at_openzfs_s_level_and_inflates_to_its_list() {
        // Technique: round trip; oracle: RFC 1950 (the header 0x78 0x9c of
        // a stream at the default level, which OpenZFS's level 6 is) and
        // zlib's own inflater, through the one decoder.
        use std::io::Read as _;
        let packed: Vec<u8> = (0..=255_u8).cycle().take(1_000).collect();
        let record = resume_record(&packed).expect("compressed in memory");
        assert_eq!(record.get(..2), Some(&[0x78, 0x9c][..]));
        let everything = atomos_archive_decoder::Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes: atomos_archive_decoder::PRESET_MEMORY,
        };
        let mut inflated = Vec::new();
        atomos_archive_decoder::Decoder::new(
            atomos_archive_methods::Zlib::default(),
            record.as_slice(),
            everything,
        )
        .read_to_end(&mut inflated)
        .expect("a zlib stream");
        assert_eq!(inflated, packed);
    }
}
