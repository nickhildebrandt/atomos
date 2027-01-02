// SPDX-License-Identifier: Apache-2.0

//! The feeds' reader (`atomos_scan::confined`): its list of system calls,
//! the trace of its reference work; what each layer and limit of its
//! confinement refuses -- the security claim "the feeds' reader opens no
//! path, reaches no port, starts no program and writes no file; its one
//! channel is the descriptor it was handed" (decision 0139 as amended
//! 2027-01-01, roadmap M4.341) --; and the scan's side of it: a reader
//! that panics, is ended by its filter or by its limit of processor time in
//! the middle of a feed, or answers what does not read, costs that feed and
//! is said by it, and a reader that answers a value no document says is
//! taken at its word -- the scan reads no feed itself.
//!
//! The reader of these tests is this binary itself: started with the
//! reader's entry (`atomos_scan::confined::ENTRY`) it is the reader, as the
//! one binary of atomos's command line is. Started as the probe it lays the
//! layers it is told -- the reader's own, or some of them -- does an
//! attack, says what came of it on its channel and waits there until the
//! test ends it; each breaker runs its attack under the layer that refuses
//! it and, as its control, without that layer, where it succeeds. Started
//! under a name of its own it is a reader that misbehaves on CISA's
//! catalogue, and reads every other feed as the reader does: linked as
//! `panicking`, confined as the reader is, it panics in the middle of the
//! catalogue; as `crashing` it sends a piece of its answer and makes a call
//! off its list; as `spinning`, under a limit of one second of processor
//! time, it spins; as `garbled` it answers the catalogue's own bytes; as
//! `unpieced` it sends what is no piece of an answer; as `miscounting` it
//! ends its answer saying a byte more than it sent; as `overlong` it
//! answers more bytes than an answer may be. As `panicking-unpacked` and
//! `panicking-meta` it panics as it unpacks NVD's feed, or as it reads the
//! feed's `.meta`; as `misheld` it answers the `.meta` held to a document
//! it was not handed; as `lying` it answers every feed -- and NVD's `.meta`
//! -- by a value no document says, held to the document's digest; as
//! `usurping` it says every gzip file it unpacks unpacks to the digest and
//! size of another feed's document, CISA's catalogue kept beside it; as
//! `traced` it is the reader confined with a list of every call, for the
//! trace.
//!
//! The list is `data/system-calls`, compiled into the reader:
//! `ATOMOS_BLESS=1` writes it again from the trace of the reference work.

#[expect(
    dead_code,
    reason = "the feeds as they are published: this target changes a few of them"
)]
mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, SystemTime};

use atomos_confinement::channel::{Messages, Serving as _};
use atomos_confinement::helper::{self, Ended};
use atomos_confinement::launch::Program;
use atomos_confinement::layers::{
    self, Confinement, Limits, drop_capabilities, forbid_privileges, limit_resources,
    restrict_access, restrict_system_calls,
};
use atomos_confinement::parent::{Deadline, Failure, Start, Started};
use atomos_confinement::system_calls::AllowList;
use atomos_confinement::trace;
use atomos_intake::chromiumdash::Published as Release;
use atomos_scan::confined::answer::{self, Answer, Answered, Held};
use atomos_scan::confined::request::{self, Request, Work};
use atomos_scan::confined::{
    Breach, Document, NotRead, Piece, Pieces, Reader, Unanswered, Unasked, child,
};
use atomos_scan::feeds::kev::{Catalogue, Exploited};
use atomos_scan::feeds::nvd::Scored;
use atomos_scan::feeds::nvd::meta::Meta;
use atomos_scan::feeds::osv::archive::Ecosystem;
use atomos_scan::feeds::{epss, tracker};
use atomos_scan::fetch::{Error, Keeper, Taking};
use atomos_syscall::fs::FileType;
use atomos_syscall::io::{Access, COUNTED, Kind};
use atomos_syscall::net::{AddressFamily, RecvFlags, SocketType, recv, socket, socketpair};
use atomos_syscall::seccomp::SystemCall;
use atomos_test_harness::{Failed, Threads, Trial};
use atomos_testkit::golden::Judged;
use atomos_testkit::timeout::Timeout;

use common::{
    addresses, client, crates, fed, fixture, gzipped, modules, packages, published, tagged, usage,
};

/// The first argument that makes this binary the probe.
const PROBE: &str = "probe";

/// The name the reader confined with a list of every call is linked as.
const TRACED: &str = "traced";

/// The name a reader that panics in the middle of CISA's catalogue is
/// linked as.
const PANICKING: &str = "panicking";

/// The name a reader that its filter ends in the middle of CISA's
/// catalogue is linked as.
const CRASHING: &str = "crashing";

/// The name a reader that its limit of processor time ends in the middle
/// of CISA's catalogue is linked as.
const SPINNING: &str = "spinning";

/// The name a reader that answers CISA's catalogue by its own bytes is
/// linked as.
const GARBLED: &str = "garbled";

/// The name a reader that sends what is no piece of an answer is linked
/// as.
const UNPIECED: &str = "unpieced";

/// The name a reader that answers, for every work, a value no document
/// says is linked as.
const LYING: &str = "lying";

/// The name a reader whose answer's end says a byte more than it sent is
/// linked as.
const MISCOUNTING: &str = "miscounting";

/// The name a reader that answers CISA's catalogue by more bytes than an
/// answer may be is linked as.
const OVERLONG: &str = "overlong";

/// The name a reader that panics as it unpacks NVD's feed is linked as.
const PANICKING_UNPACKED: &str = "panicking-unpacked";

/// The name a reader that panics as it reads NVD's `.meta` is linked as.
const PANICKING_META: &str = "panicking-meta";

/// The name a reader that answers NVD's `.meta` held to another document
/// is linked as.
const MISHELD: &str = "misheld";

/// The name a reader that says a packed feed unpacks to another feed's
/// document ([`USURPED`]) is linked as.
const USURPING: &str = "usurping";

/// The document whose digest and size the reader linked as `usurping` says
/// every packed feed unpacks to: a catalogue of CISA's, as the test
/// publishes and keeps it before that reader is asked.
const USURPED: &[u8] = b"{\"catalogVersion\": \"2027.01.02\", \
    \"dateReleased\": \"2027-01-02T00:00:00Z\", \"vulnerabilities\": []}";

/// Every reader that misbehaves, by its name.
const MISBEHAVING: [&str; 12] = [
    PANICKING,
    CRASHING,
    SPINNING,
    GARBLED,
    UNPIECED,
    LYING,
    MISCOUNTING,
    OVERLONG,
    PANICKING_UNPACKED,
    PANICKING_META,
    MISHELD,
    USURPING,
];

/// The list's file, beneath the manifest.
const LIST_FILE: &str = "data/system-calls";

/// The variable the dynamic loader loads a library first by.
const PRELOAD: &str = "LD_PRELOAD";

/// The allocator of the one binary the reader ships as, `atomos`: Debian's
/// jemalloc, linked dynamically (decision 0020, atomos-cli's build script)
/// -- preloaded into the traced reader, it is the allocator of every
/// allocation there as it is in `atomos`.
const JEMALLOC: &str = "libjemalloc.so.2";

/// What a test waits for a reader's answer, or for the probe to say what
/// came of its attack: a program this binary starts runs through.
const WAIT: Duration = Timeout::Start.duration();

/// How far into a document its file begins it: a store's payload begins
/// after the store's header, and the reader reads from where it is told.
const BEFORE: &[u8] = b"what the store keeps before it";

fn main() -> ExitCode {
    let named = std::env::current_exe().ok().and_then(|path| {
        path.file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    match named.as_deref() {
        Some(TRACED) => traced_reader(),
        Some(name) if MISBEHAVING.contains(&name) => misbehaving(name),
        _ => {}
    }
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(PROBE) {
        probe(&arguments[2..]);
    }
    atomos_scan::confined::entered();
    atomos_test_harness::main(Threads::Asked, |_| trials())
}

/// The tests, in their order.
fn trials() -> Vec<Trial> {
    vec![
        Trial::test(
            "the_list_is_the_trace_of_the_work",
            the_list_is_the_trace_of_the_work,
        ),
        Trial::test(
            "the_reference_work_runs_under_the_reader_s_own_list",
            the_reference_work_runs_under_the_reader_s_own_list,
        ),
        Trial::test(
            "the_reader_opens_no_path_landlock_refuses_it_and_without_it_the_file_opens",
            the_reader_opens_no_path_landlock_refuses_it_and_without_it_the_file_opens,
        ),
        Trial::test(
            "the_reader_reaches_no_port_landlock_refuses_it_and_without_it_the_connect_is_tried",
            the_reader_reaches_no_port_landlock_refuses_it_and_without_it_the_connect_is_tried,
        ),
        Trial::test(
            "the_filter_ends_the_reader_at_a_socket_and_without_it_the_socket_is_made",
            the_filter_ends_the_reader_at_a_socket_and_without_it_the_socket_is_made,
        ),
        Trial::test(
            "a_write_into_a_file_ends_the_reader_and_without_the_limit_it_is_written",
            a_write_into_a_file_ends_the_reader_and_without_the_limit_it_is_written,
        ),
        Trial::test(
            "the_reader_s_memory_is_bounded_and_without_the_limit_it_is_not",
            the_reader_s_memory_is_bounded_and_without_the_limit_it_is_not,
        ),
        Trial::test(
            "the_reader_s_descriptors_are_bounded_and_without_the_limit_they_are_not",
            the_reader_s_descriptors_are_bounded_and_without_the_limit_they_are_not,
        ),
        Trial::test(
            "a_reader_that_panics_in_a_feed_costs_that_feed_and_is_said_by_it",
            a_reader_that_panics_in_a_feed_costs_that_feed_and_is_said_by_it,
        ),
        Trial::test(
            "a_reader_its_filter_ends_in_a_feed_costs_that_feed_and_keeps_nothing_of_it",
            a_reader_its_filter_ends_in_a_feed_costs_that_feed_and_keeps_nothing_of_it,
        ),
        Trial::test(
            "a_reader_its_processor_time_ends_in_a_feed_costs_that_feed",
            a_reader_its_processor_time_ends_in_a_feed_costs_that_feed,
        ),
        Trial::test(
            "an_answer_that_is_no_typed_value_ends_the_reader_and_costs_its_feed",
            an_answer_that_is_no_typed_value_ends_the_reader_and_costs_its_feed,
        ),
        Trial::test(
            "a_message_that_is_no_piece_of_an_answer_ends_the_reader",
            a_message_that_is_no_piece_of_an_answer_ends_the_reader,
        ),
        Trial::test(
            "an_answer_whose_end_says_another_length_than_came_ends_the_reader",
            an_answer_whose_end_says_another_length_than_came_ends_the_reader,
        ),
        Trial::test(
            "an_answer_past_the_most_an_answer_may_be_ends_the_reader",
            an_answer_past_the_most_an_answer_may_be_ends_the_reader,
        ),
        Trial::test(
            "a_reader_that_fails_at_nvd_s_feed_or_its_meta_costs_nvd_s_feed",
            a_reader_that_fails_at_nvd_s_feed_or_its_meta_costs_nvd_s_feed,
        ),
        Trial::test(
            "an_archive_past_its_bound_of_all_its_records_is_refused_by_the_reader",
            an_archive_past_its_bound_of_all_its_records_is_refused_by_the_reader,
        ),
        Trial::test(
            "the_scan_takes_what_its_reader_answers_and_reads_no_feed_itself",
            the_scan_takes_what_its_reader_answers_and_reads_no_feed_itself,
        ),
        Trial::test(
            "a_reader_that_names_another_feed_s_document_replaces_nothing_and_is_refused",
            a_reader_that_names_another_feed_s_document_replaces_nothing_and_is_refused,
        ),
    ]
}

// ---------------------------------------------------------------------------
// The reader's side: the probe, and the readers that misbehave.
// ---------------------------------------------------------------------------

/// The reader confined as it is, but with a list of every call, at its
/// work: what the trace is taken of.
fn traced_reader() -> ! {
    helper::main(
        child::NAME,
        &[Kind::File(Access::ReadWrite)],
        |given| {
            let request = child::taken(given);
            // Started with the shipped allocator preloaded, it is the
            // allocator of this process: a trace that says it is of
            // jemalloc is.
            if std::env::var_os(PRELOAD).is_some() {
                let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
                assert!(maps.contains(JEMALLOC), "{JEMALLOC} is not mapped");
            }
            child::readied();
            layers::confine(&Confinement {
                limits: child::LIMITS,
                system_calls: &AllowList::traced_run(),
                beneath: &[],
            });
            request
        },
        |given, request| child::work(&given.input, &given.channel, request),
    )
}

/// A reader that misbehaves as `name` says on the document it misbehaves
/// at ([`misbehaves_at`]) -- as `misheld`, on NVD's `.meta` -- and reads
/// every other feed as the reader does: confined as the reader is -- but
/// for `spinning` on the catalogue, whose limit of processor time is one
/// second.
fn misbehaving(name: &str) -> ! {
    helper::main(
        child::NAME,
        &[Kind::File(Access::ReadWrite)],
        |given| {
            let request = child::taken(given);
            child::readied();
            let catalogue = request
                .as_deref()
                .ok()
                .and_then(|bytes| request::read(bytes).ok())
                .is_some_and(|asked| asked.work == Work::Kev);
            let limits = if name == SPINNING && catalogue {
                Limits {
                    processor_seconds: 1,
                    ..child::LIMITS
                }
            } else {
                child::LIMITS
            };
            layers::confine(&Confinement {
                limits,
                system_calls: &child::system_calls(),
                beneath: &[],
            });
            request
        },
        |given, request| {
            let asked = request
                .as_deref()
                .ok()
                .and_then(|bytes| request::read(bytes).ok());
            match asked {
                Some(asked) if name == LYING => lied(given, &asked),
                Some(asked) if name == MISHELD && asked.work == Work::Meta => {
                    misheld(given, &asked)
                }
                Some(asked) if name == USURPING && asked.work == Work::Unpacked => usurped(given),
                Some(asked) if asked.work == misbehaves_at(name) => misbehaved(name, given, &asked),
                _ => child::work(&given.input, &given.channel, request),
            }
        },
    )
}

/// The work the reader linked as `name` misbehaves at: NVD's feed
/// unpacked, or its `.meta`, for the readers that panic there; CISA's
/// catalogue for every other.
fn misbehaves_at(name: &str) -> Work {
    match name {
        PANICKING_UNPACKED => Work::Unpacked,
        PANICKING_META => Work::Meta,
        _ => Work::Kev,
    }
}

/// What a reader that misbehaves does with the document it misbehaves at
/// ([`misbehaves_at`]), once it read the document's first bytes: in the
/// middle of the feed.
fn misbehaved(name: &str, given: &helper::Given, asked: &Request) -> std::io::Error {
    let channel = &given.channel;
    let mut document = child::Window::of(&given.input, asked.at, asked.length);
    let mut first = vec![0; 4096];
    let came = document.read(&mut first).unwrap_or(0);
    first.truncate(came);
    match name {
        PANICKING => panic!("a reader's own fault, in the middle of CISA's catalogue"),
        PANICKING_UNPACKED | PANICKING_META => {
            panic!("a reader's own fault, in the middle of NVD's feed")
        }
        CRASHING => {
            let _ = channel.answer(&Piece::Bytes(b"\x83").written(), &[]);
            // A call off the list in the middle of the feed: the filter's
            // end, as a reader meets it whose parser strays.
            let _ = socket(AddressFamily::UNIX, SocketType::STREAM, None);
        }
        SPINNING => loop {
            std::hint::black_box(&first);
        },
        GARBLED => {
            let _ = child::sent(channel, &first);
        }
        UNPIECED => {
            let _ = channel.answer(b"\x07 no piece of an answer", &[]);
        }
        MISCOUNTING => {
            let _ = channel.answer(&Piece::Bytes(&first).written(), &[]);
            let _ = channel.answer(&Piece::End(came as u64 + 1).written(), &[]);
        }
        OVERLONG => {
            // Pieces as long as a piece may be, one past the most an
            // answer may be: the scan ends the reader at that one.
            let piece = Piece::Bytes(&vec![b' '; Piece::LONGEST_BYTES]).written();
            for _ in 0..=answer::MOST / Piece::LONGEST_BYTES {
                if channel.answer(&piece, &[]).is_err() {
                    break;
                }
            }
        }
        _ => {}
    }
    served(channel)
}

/// Why a reader's work ended once it answered: it waited until the scan
/// ended it, or closed its channel.
fn served(channel: &dyn atomos_confinement::channel::Serving) -> std::io::Error {
    match helper::serve::<Unasked>(channel, |_| Ok(())) {
        Ended::Closed => std::io::Error::from(std::io::ErrorKind::ConnectionAborted),
        other => std::io::Error::other(atomos_error::said(&other)),
    }
}

/// What the reader linked as `lying` answers of `asked`: for every work
/// whose answer is a value of the feed's, a stand-in no document says
/// ([`stand_in`]), held to what the reader itself holds the document to --
/// so that the scan takes it as it takes any answer, and what it takes is
/// the reader's word alone. Of NVD's `.meta`, the moment it says is the
/// stand-in's and its digest and size the document's own, which NVD's feed
/// is held to. What a packed feed unpacks to is no value: the reader's word
/// the document is held to, answered as the reader answers it.
fn lied(given: &helper::Given, asked: &Request) -> std::io::Error {
    let truth = child::answered(&given.input, asked);
    let answer = match &asked.work {
        Work::Unpacked => truth,
        Work::Meta => match answer::read::<Meta>(&truth) {
            Ok(Answer::Read { held, value }) => answer::written(&Answer::Read {
                held,
                value: Meta {
                    modified: stand_in_moment(),
                    ..value
                },
            }),
            _ => truth,
        },
        Work::Tracker { .. } => stand_in::<tracker::Tracker>(&truth, lied_tracker()),
        Work::Kev => stand_in::<Catalogue>(&truth, lie()),
        Work::Epss => stand_in::<epss::Scores>(&truth, lied_scores()),
        Work::Nvd => stand_in::<Vec<Scored>>(&truth, lied_assessments()),
        Work::Osv { ecosystem, .. } => stand_in::<Ecosystem>(&truth, lied_records(ecosystem)),
        Work::Chromium => stand_in::<Vec<Release>>(&truth, lied_releases()),
    };
    let _ = child::sent(&given.channel, &answer);
    served(&given.channel)
}

/// What the reader linked as `misheld` answers of NVD's `.meta`: the
/// `.meta` it read, held to a document it was not handed.
fn misheld(given: &helper::Given, asked: &Request) -> std::io::Error {
    let truth = child::answered(&given.input, asked);
    let answer = match answer::read::<Meta>(&truth) {
        Ok(Answer::Read { held, value }) => answer::written(&Answer::Read {
            held: Held {
                sha256: "ab".repeat(32),
                ..held
            },
            value,
        }),
        _ => truth,
    };
    let _ = child::sent(&given.channel, &answer);
    served(&given.channel)
}

/// What the reader linked as `usurping` answers of a gzip file it is asked
/// to unpack: that it unpacks to [`USURPED`], by its digest and size -- the
/// name another feed's document is kept under, were the reader's word a
/// name in the store.
fn usurped(given: &helper::Given) -> std::io::Error {
    let answer = answer::written(&Answer::Read {
        held: Held {
            sha256: common::sha256(USURPED),
            size: USURPED.len() as u64,
        },
        value: (),
    });
    let _ = child::sent(&given.channel, &answer);
    served(&given.channel)
}

/// `value` answered as read, held to what the reader's own `truth` held
/// the document to -- read or refused.
fn stand_in<T: Answered>(truth: &[u8], value: T) -> Vec<u8> {
    let held = match answer::read::<T>(truth) {
        Ok(
            Answer::Read { held, .. }
            | Answer::Refused {
                held: Some(held), ..
            },
        ) => held,
        _ => Held {
            sha256: String::new(),
            size: 0,
        },
    };
    answer::written(&Answer::Read { held, value })
}

/// The moment every stand-in says: 2023-11-14T22:13:20Z.
fn stand_in_moment() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::new(1_700_000_000, 0)
}

/// The one CVE every stand-in names.
const STAND_IN_CVE: &str = "CVE-1999-0001";

/// Debian's tracker no document says.
fn lied_tracker() -> tracker::Tracker {
    tracker::Tracker {
        packages: BTreeMap::from([(
            "openssh".to_owned(),
            vec![tracker::Issue {
                name: STAND_IN_CVE.to_owned(),
                description: "a tracker no document says".to_owned(),
                scope: None,
                releases: BTreeMap::new(),
            }],
        )]),
    }
}

/// FIRST's scores no document says.
fn lied_scores() -> epss::Scores {
    epss::Scores {
        model: "scores no document says".to_owned(),
        scored: stand_in_moment(),
        scores: BTreeMap::from([(
            STAND_IN_CVE.to_owned(),
            epss::Likelihood {
                probability: 1,
                percentile: 2,
            },
        )]),
    }
}

/// NVD's assessments no document says.
fn lied_assessments() -> Vec<Scored> {
    vec![Scored {
        id: STAND_IN_CVE.to_owned(),
        assessments: vec![atomos_scan::feeds::nvd::Assessment {
            version: "3.1".to_owned(),
            vector: "assessments no document says".to_owned(),
            score: 99,
            source: String::new(),
            primary: true,
        }],
    }]
}

/// OSV's records of `ecosystem` no document says.
fn lied_records(ecosystem: &str) -> Ecosystem {
    use atomos_security_documents::osv;
    Ecosystem {
        records: vec![osv::Record {
            id: format!("OSV-{STAND_IN_CVE}"),
            aliases: vec![STAND_IN_CVE.to_owned()],
            related: Vec::new(),
            upstream: Vec::new(),
            modified: None,
            withdrawn: None,
            summary: Some("records no document says".to_owned()),
            details: None,
            affected: vec![osv::Affected {
                package: osv::Package {
                    ecosystem: ecosystem.to_owned(),
                    name: "openssh".to_owned(),
                },
                ranges: Vec::new(),
                versions: Vec::new(),
                database_specific: osv::Specific::default(),
            }],
            severity: Vec::new(),
            database_specific: osv::Specific::default(),
        }],
        newest: Some(stand_in_moment()),
    }
}

/// Google's releases no document says.
fn lied_releases() -> Vec<Release> {
    vec![Release {
        version: atomos_intake::version::read("1.2.3.4").expect("a version"),
        at: jiff::Timestamp::from_second(1_700_000_000).expect("a moment"),
    }]
}

/// The catalogue the reader linked as `lying` answers: one no document
/// says.
fn lie() -> Catalogue {
    Catalogue {
        version: "a catalogue no document says".to_owned(),
        released: stand_in_moment(),
        entries: BTreeMap::from([(
            STAND_IN_CVE.to_owned(),
            Exploited {
                added: "1999-01-01".to_owned(),
                due: None,
                ransomware: true,
            },
        )]),
    }
}

/// The probe: its channel taken as a helper takes it, the layers
/// `arguments[0]` names laid, the action `arguments[1]` done and what came
/// of it said on the channel; then it waits until it is ended.
fn probe(arguments: &[String]) -> ! {
    let argument = |at: usize| arguments.get(at).map_or("", String::as_str);
    // Before any layer, as the reader takes it.
    let given = helper::given(&[]);
    let Ok(taken) = &given else {
        std::process::exit(90)
    };
    let channel = &taken.channel;
    let said = match lay(argument(0)) {
        Err(error) => format!("layer {}", atomos_error::said(&error)),
        Ok(()) => act(argument(1), argument(2), taken),
    };
    let _ = channel.answer(said.as_bytes(), &[]);
    let mut byte = [0_u8; 1];
    while matches!(recv(channel, &mut byte, RecvFlags::empty()), Ok((came, _)) if came > 0) {}
    std::process::exit(0);
}

/// What the probe does once its layers are laid, and what it says of it.
fn act(action: &str, argument: &str, given: &helper::Given) -> String {
    let refused = |error: std::io::Error| format!("refused {}", error.raw_os_error().unwrap_or(-1));
    match action {
        "ready" => "ok".to_owned(),
        "open" => std::fs::File::open("/etc/hostname").map_or_else(refused, |_| "ok".to_owned()),
        // A port of the loopback no one listens on: refused by Landlock,
        // or tried and refused by the kernel where nothing listens.
        "connect" => {
            std::net::TcpStream::connect(("127.0.0.1", 1)).map_or_else(refused, |_| "ok".to_owned())
        }
        "socket" => socketpair(AddressFamily::UNIX, SocketType::STREAM, None).map_or_else(
            |error| format!("refused {}", error.raw_os_error()),
            |_| "ok".to_owned(),
        ),
        "write" => std::fs::write(argument, b"one byte too many")
            .map_or_else(refused, |()| "ok".to_owned()),
        "memory" => {
            let mut taken: Vec<u8> = Vec::new();
            match taken.try_reserve_exact(3 << 30) {
                Ok(()) => "ok".to_owned(),
                Err(_) => "refused".to_owned(),
            }
        }
        "descriptors" => {
            let copies: Result<Vec<OwnedFd>, _> = (0..9)
                .map(|_| atomos_syscall::io::dup(&given.channel))
                .collect();
            match copies {
                Ok(_) => "ok".to_owned(),
                Err(error) => format!("refused {}", error.raw_os_error()),
            }
        }
        other => format!("unknown action {other:?}"),
    }
}

/// The layers `layers` names laid: the reader's own; none; or some of
/// them by name, each as the reader lays it.
fn lay(layers: &str) -> Result<(), layers::Error> {
    match layers {
        "reader" => {
            child::confine();
            Ok(())
        }
        "none" => Ok(()),
        some => {
            let named: Vec<&str> = some.split(',').collect();
            if named.contains(&"limits") {
                limit_resources(&child::LIMITS)?;
            }
            if named.contains(&"capabilities") {
                drop_capabilities()?;
            }
            if named.contains(&"privileges") {
                forbid_privileges()?;
            }
            if named.contains(&"access") {
                restrict_access(&[])?;
            }
            if named.contains(&"calls") {
                restrict_system_calls(&child::system_calls())?;
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------
// The test's side.
// ---------------------------------------------------------------------------

/// This binary.
fn this_binary() -> PathBuf {
    std::env::current_exe()
        .unwrap_or_else(|error| panic!("this test's binary: {}", atomos_error::said(&error)))
}

/// This binary linked under `name`, in a folder of this run's own under the
/// target directory: a reader the scan starts by its path, which is this
/// binary acting as `name` says. A hard link, never a copy (§5d rule 36).
fn linked(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("feeds-{}", std::process::id()))
        .join(name);
    if !path.exists() {
        if let Some(folder) = path.parent() {
            std::fs::create_dir_all(folder)
                .unwrap_or_else(|error| panic!("a folder: {}", atomos_error::said(&error)));
        }
        // Another test may link it meanwhile.
        match atomos_testkit::links::hard(this_binary(), &path) {
            Err(error) if error.kind() != std::io::ErrorKind::AlreadyExists => {
                panic!("linked: {}", atomos_error::said(&error))
            }
            _ => {}
        }
    }
    path
}

/// A channel: the test's end and the reader's, `SOCK_SEQPACKET` as a
/// helper's.
fn channel() -> (OwnedFd, OwnedFd) {
    socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
        .unwrap_or_else(|error| panic!("a channel: {}", atomos_error::said(&error)))
}

/// What the probe says on its channel: a line of text.
struct Said;

/// A message of the probe's that is no text.
#[derive(Debug, thiserror::Error)]
#[error("the probe said what is no text")]
struct Unsaid;

impl Messages for Said {
    const LONGEST: usize = 4096;
    type Message<'a> = &'a str;
    type Malformed = Unsaid;

    fn read(bytes: &[u8]) -> Result<&str, Unsaid> {
        std::str::from_utf8(bytes).map_err(|_| Unsaid)
    }

    fn descriptors(_: &&str) -> &'static [FileType] {
        &[]
    }
}

/// The probe run with `arguments`, started by the one start of a helper
/// as the scan starts its reader (decision 0350): what it said; or, where
/// it ended before it said anything, how.
fn run(arguments: &[&str]) -> (Option<String>, String) {
    let mut all: Vec<&OsStr> = vec![OsStr::new(PROBE)];
    all.extend(arguments.iter().map(OsStr::new));
    let binary = this_binary();
    let mut probe = Started::start::<Unsaid>(&Start {
        name: "the probe",
        program: &binary,
        arguments: &all,
        input: None,
        further: &[],
    })
    .unwrap_or_else(|failure| panic!("the probe: {}", atomos_error::said(&failure)));
    let mut buffer = Vec::new();
    match probe.receive::<Said, Unsaid>(&mut buffer, &Deadline::after(WAIT), None) {
        Ok(received) => (Some(received.message.to_owned()), SPOKE.to_owned()),
        Err(Failure::Ended { ending, .. }) => (None, ending.to_string()),
        Err(failure) => (None, atomos_error::said(&failure)),
    }
}

/// What [`run`] says of a probe that spoke: the test ends it, as its value
/// is dropped.
const SPOKE: &str = "it spoke";

/// How the kernel ends a reader at its limit of processor time, as the
/// scan says it: `SIGKILL`, no `SIGXCPU` first (`launch::Ending`).
const ENDED_BY_ITS_PROCESSOR_TIME: &str = "SIGKILL ended it";

/// How the filter ends a reader.
const ENDED_BY_ITS_FILTER: &str = "its filter ended it at a system call off its list (SIGSYS)";

/// A reference document: what it is, the work asked of it, its bytes, and
/// whether the reader reads it (or refuses it).
struct Reference {
    what: &'static str,
    work: Work,
    bytes: Vec<u8>,
    read: bool,
}

/// FIRST's scores of `count` CVEs, gzip-packed: a feed as large as FIRST's
/// own, of some three hundred thousand, whose answer is longer than a
/// piece and whose memory is mapped, grown and let go as the largest
/// feeds' is.
fn many_scores(count: u32) -> Vec<u8> {
    let mut text = String::from(
        "#model_version:v2026.06.15,score_date:2026-12-13T12:00:20Z\ncve,epss,percentile\n",
    );
    for at in 0..count {
        let _ = writeln!(
            text,
            "CVE-2020-{at:07},0.{:04},0.{:05}",
            at % 10_000,
            at % 100_000
        );
    }
    gzipped(text.as_bytes())
}

/// A record of OSV's of a mebibyte, its details long: what the reader
/// holds while it reads it is mapped, and let go once it is read, as the
/// largest records of OSV's archive of Debian are.
fn large_record() -> Vec<u8> {
    format!(
        "{{\"affected\": [{{\"package\": {{\"ecosystem\": \"Debian:13\", \"name\": \"dbus\"}}, \
         \"ranges\": [{{\"events\": [{{\"introduced\": \"0\"}}, {{\"fixed\": \"1.16.2-3\"}}], \
         \"type\": \"ECOSYSTEM\"}}]}}], \"details\": \"{}\", \"id\": \"CVE-2026-9\", \
         \"modified\": \"2026-12-01T00:00:00Z\", \"schema_version\": \"1.6.0\"}}",
        "a".repeat(1 << 20)
    )
    .into_bytes()
}

/// The reference work: every kind of work the scan asks, of the fixtures'
/// feeds as the scan keeps them -- JSON gzip-packed, a compressed file as
/// it came -- and a document of each kind the reader refuses.
fn reference() -> Vec<Reference> {
    let published = published();
    let archive = |path: &str| published.document(path).expect("an archive").body;
    let osv = |ecosystem: &str, wanted: BTreeSet<String>| Work::Osv {
        ecosystem: ecosystem.to_owned(),
        wanted,
        now: SystemTime::now(),
    };
    let nvd = fixture("nvdcve-2.0-2026.json.gz");
    let reference = |what, work, bytes, read| Reference {
        what,
        work,
        bytes,
        read,
    };
    vec![
        reference("NVD's feed unpacked", Work::Unpacked, nvd.clone(), true),
        reference(
            "no gzip unpacked",
            Work::Unpacked,
            b"not gzip".to_vec(),
            false,
        ),
        reference(
            "NVD's .meta",
            Work::Meta,
            fixture("nvdcve-2.0-2026.meta"),
            true,
        ),
        reference(
            "a .meta of no text",
            Work::Meta,
            b"\xff\xfe".to_vec(),
            false,
        ),
        reference(
            "Debian's tracker",
            Work::Tracker { wanted: packages() },
            gzipped(&fixture("tracker.json")),
            true,
        ),
        reference(
            "CISA's catalogue",
            Work::Kev,
            gzipped(&fixture("kev.json")),
            true,
        ),
        reference("no catalogue", Work::Kev, gzipped(b"{}"), false),
        reference(
            "Google's listing",
            Work::Chromium,
            gzipped(&fixture("chromium-releases.json")),
            true,
        ),
        reference("FIRST's scores", Work::Epss, fixture("epss.csv.gz"), true),
        reference(
            "three hundred thousand scores",
            Work::Epss,
            many_scores(300_000),
            true,
        ),
        reference("scores of no gzip", Work::Epss, b"not gzip".to_vec(), false),
        reference("NVD's feed", Work::Nvd, nvd, true),
        reference(
            "OSV's archive of Debian",
            osv("Debian:13", packages()),
            archive("/osv/Debian/all.zip"),
            true,
        ),
        reference(
            "OSV's archive of the crates",
            osv("crates.io", crates()),
            archive("/osv/crates.io/all.zip"),
            true,
        ),
        reference(
            "NVD's largest year, of some three hundred megabytes of JSON",
            Work::Nvd,
            atomos_testkit::published::nvd_year(atomos_testkit::published::LARGEST_YEAR),
            true,
        ),
        reference(
            "OSV's archive of Debian whole, of some fifty thousand records",
            osv("Debian:13", packages()),
            atomos_testkit::published::osv_whole(atomos_testkit::published::WHOLE_ARCHIVE),
            true,
        ),
        reference(
            "OSV's archive of a record of a mebibyte",
            osv("Debian:13", packages()),
            atomos_testkit::published::archive(&[("CVE-2026-9.json".to_owned(), large_record())]),
            true,
        ),
        reference(
            "no archive",
            osv("Debian:13", packages()),
            b"no archive".to_vec(),
            false,
        ),
    ]
}

/// `bytes` in a file of their own, after [`BEFORE`], as a store keeps a
/// document after its header.
fn in_a_file(directory: &Path, bytes: &[u8]) -> std::fs::File {
    let path = directory.join("document");
    let mut file = std::fs::File::create(&path).expect("a file");
    file.write_all(BEFORE).expect("written");
    file.write_all(bytes).expect("written");
    std::fs::File::open(&path).expect("opened")
}

/// `bytes` as the reader is handed them, in `file`.
fn document<'a>(file: &'a std::fs::File, bytes: &[u8]) -> Document<'a> {
    Document {
        file: file.as_fd(),
        at: BEFORE.len() as u64,
        length: bytes.len() as u64,
    }
}

/// Whether `answer`, the answer of `work`, says its document was read
/// rather than refused: an error where it does not read as the answer of
/// that work.
fn judged(work: &Work, answer: &[u8]) -> Result<bool, String> {
    fn read<T: Answered>(bytes: &[u8]) -> Result<bool, String> {
        answer::read::<T>(bytes)
            .map(|answer| matches!(answer, Answer::Read { .. }))
            .map_err(|error| atomos_error::said(&error))
    }
    match work {
        Work::Unpacked => read::<()>(answer),
        Work::Meta => read::<Meta>(answer),
        Work::Tracker { .. } => read::<tracker::Tracker>(answer),
        Work::Kev => read::<Catalogue>(answer),
        Work::Epss => read::<epss::Scores>(answer),
        Work::Nvd => read::<Vec<Scored>>(answer),
        Work::Osv { .. } => read::<Ecosystem>(answer),
        Work::Chromium => read::<Vec<Release>>(answer),
    }
}

/// The answer on `channel`, its pieces put together: an error where the
/// channel closed first, or a piece does not read, or its end says another
/// length.
fn answer_on(channel: &OwnedFd) -> Result<Vec<u8>, String> {
    let mut answered = Vec::new();
    let mut buffer = vec![0; Piece::LONGEST];
    loop {
        // Within [`WAIT`]: whether a message or its end came.
        if !atomos_testkit::peers::readable(channel, Timeout::Start) {
            return Err(format!("no piece within {WAIT:?}"));
        }
        let came = match recv(channel, &mut buffer, RecvFlags::empty()) {
            Ok((0, _)) => return Err("the channel closed".to_owned()),
            Ok((came, _)) => came,
            Err(error) => return Err(atomos_error::said(&error)),
        };
        match Pieces::read(&buffer[..came]) {
            Ok(Piece::Bytes(bytes)) => answered.extend_from_slice(bytes),
            Ok(Piece::End(length)) if length == answered.len() as u64 => return Ok(answered),
            Ok(Piece::End(length)) => return Err(format!("an end of {length} bytes")),
            Err(error) => return Err(atomos_error::said(&error)),
        }
    }
}

/// The calls the reader made once confined, reading `reference` under a
/// list of every call; and its answer. It is handed what the scan hands
/// it, at the numbers the one start of a helper hands them at (decision
/// 0350) -- but its standard error, the null device: the trace is of its
/// work, and it is ended before it says why its work ended.
fn traced_work(
    directory: &Path,
    reference: &Reference,
    shipped_allocator: bool,
) -> Result<(Vec<SystemCall>, Vec<u8>), String> {
    let file = in_a_file(directory, &reference.bytes);
    let asked = request::written(&Request {
        at: BEFORE.len() as u64,
        length: reference.bytes.len() as u64,
        work: reference.work.clone(),
    });
    let asked = atomos_confinement::sealed::sealed("atomos-scan-request", &asked)
        .map_err(|error| atomos_error::said(&error))?;
    let (ours, theirs) = channel();
    let mut environment = atomos_confinement::launch::environment();
    environment.push(OsString::from(format!("{COUNTED}=1")));
    if shipped_allocator {
        environment.push(OsString::from(format!("{PRELOAD}={JEMALLOC}")));
    }
    let environment: Vec<&OsStr> = environment.iter().map(OsString::as_os_str).collect();
    let nowhere = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .map_err(|error| atomos_error::said(&error))?;
    let descriptors: Vec<(BorrowedFd<'_>, RawFd)> = vec![
        (file.as_fd(), 0),
        (theirs.as_fd(), 1),
        (nowhere.as_fd(), 2),
        (asked.as_fd(), 3),
    ];
    let program = linked(TRACED);
    let mut traced = trace::traced(&Program {
        path: &program,
        arguments: &[],
        descriptors: &descriptors,
        environment: &environment,
    })
    .map_err(|error| atomos_error::said(&error))?;
    drop(theirs);
    let answer = answer_on(&ours);
    let _ = traced.helper().end();
    let trace = traced
        .finish(WAIT)
        .map_err(|error| atomos_error::said(&error))?;
    let after = trace
        .after_confinement()
        .map_err(|error| atomos_error::said(&error))?;
    if after.is_empty() || trace.numbers().len() <= after.len() {
        return Err(format!(
            "no confinement in the trace: {:?}",
            trace.numbers()
        ));
    }
    Ok((after, answer?))
}

/// Verifies: M4.341 (the reader's list). Technique: scenario (the
/// reference work -- NVD's largest year and OSV's whole archive of Debian
/// among it -- traced under each allocator the reader runs with: the C
/// library's, as the tests' programs allocate, and jemalloc, as `atomos`
/// does). Oracle: observation (the kernel's trace of the confined reader's
/// calls, against the list compiled in; decision 0139).
fn the_list_is_the_trace_of_the_work() -> Result<(), Failed> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|error| atomos_error::said(&error))?;
    let mut made = BTreeSet::new();
    for reference in reference() {
        for shipped_allocator in [false, true] {
            let what = format!("{} (jemalloc: {shipped_allocator})", reference.what);
            let (after, answer) = traced_work(directory.path(), &reference, shipped_allocator)
                .map_err(|why| format!("{what}: {why}"))?;
            let read = judged(&reference.work, &answer).map_err(|why| format!("{what}: {why}"))?;
            if read != reference.read {
                return Err(format!("{what}: read {read}").into());
            }
            made.extend(after);
        }
    }
    let made: Vec<SystemCall> = made.into_iter().collect();
    let list = AllowList::read(child::SYSTEM_CALLS).map_err(|error| atomos_error::said(&error))?;
    // The list file held to the trace: the list it makes, written as a list
    // is, and where it is not, why (`AllowList::unlike`).
    atomos_testkit::golden::held_by(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(LIST_FILE),
        list.regenerated(&made).to_string(),
        |golden| {
            AllowList::unlike(&String::from_utf8_lossy(golden), &made)
                .unwrap_or_else(|error| Some(atomos_error::said(&error)))
                .map(Judged::Differs)
        },
    );
    Ok(())
}

/// Whether `reader` read `document` as `work` says, rather than refused
/// it: each answer read as its work's, through the scan's own start of the
/// reader and its one reader of answers.
fn read_by(reader: &Reader, document: Document<'_>, work: &Work) -> Result<bool, NotRead> {
    fn read<T: Answered>(
        reader: &Reader,
        document: Document<'_>,
        work: &Work,
    ) -> Result<bool, NotRead> {
        reader
            .read::<T>(document, work.clone())
            .map(|answer| matches!(answer, Answer::Read { .. }))
    }
    match work {
        Work::Unpacked => read::<()>(reader, document, work),
        Work::Meta => read::<Meta>(reader, document, work),
        Work::Tracker { .. } => read::<tracker::Tracker>(reader, document, work),
        Work::Kev => read::<Catalogue>(reader, document, work),
        Work::Epss => read::<epss::Scores>(reader, document, work),
        Work::Nvd => read::<Vec<Scored>>(reader, document, work),
        Work::Osv { .. } => read::<Ecosystem>(reader, document, work),
        Work::Chromium => read::<Vec<Release>>(reader, document, work),
    }
}

/// Verifies: M4.341 (the reader's list). Technique: scenario (the
/// reference work under the reader's own list, through the scan's start of
/// it). Oracle: specification (each document read, or refused, as its
/// reader has it).
fn the_reference_work_runs_under_the_reader_s_own_list() -> Result<(), Failed> {
    let directory = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|error| atomos_error::said(&error))?;
    let reader = Reader::at(this_binary());
    for reference in reference() {
        let file = in_a_file(directory.path(), &reference.bytes);
        let document = document(&file, &reference.bytes);
        let outcome = read_by(&reader, document, &reference.work);
        match outcome {
            Ok(read) if read == reference.read => {}
            outcome => {
                let outcome = outcome.map_err(|error| atomos_error::said(&error));
                return Err(format!("{}: {outcome:?}", reference.what).into());
            }
        }
    }
    Ok(())
}

/// Verifies: M4.341 (opens no path). Technique: breaker with control --
/// the reader's own layers, where its filter ends the open; every layer
/// but the filter, where Landlock refuses it; and, as the control, every
/// layer but the filter and Landlock, where the file opens. Oracle:
/// specification (`SIGSYS`; Landlock: `EACCES`, 13).
fn the_reader_opens_no_path_landlock_refuses_it_and_without_it_the_file_opens() -> Result<(), Failed>
{
    let (spoken, ended) = run(&["reader", "open"]);
    if spoken.is_some() || ended != ENDED_BY_ITS_FILTER {
        return Err(format!("a file opened by the reader: {spoken:?}, {ended}").into());
    }
    let (spoken, _) = run(&["limits,capabilities,privileges,access", "open"]);
    if spoken.as_deref() != Some("refused 13") {
        return Err(format!("a file opened under Landlock: {spoken:?}").into());
    }
    let (spoken, _) = run(&["limits,capabilities,privileges", "open"]);
    if spoken.as_deref() != Some("ok") {
        return Err(format!("a file opened without Landlock: {spoken:?}").into());
    }
    Ok(())
}

/// Verifies: M4.341 (reaches no port). Technique: breaker with control --
/// the reader's own layers, where its filter ends it at the socket; every
/// layer but the filter, where Landlock refuses the connect; and, as the
/// control, every layer but the filter and Landlock, where the connect is
/// tried and the kernel refuses it, as nothing listens on the port.
/// Oracle: specification (`SIGSYS`; Landlock: `EACCES`, 13; a port no one
/// listens on: `ECONNREFUSED`, 111).
fn the_reader_reaches_no_port_landlock_refuses_it_and_without_it_the_connect_is_tried()
-> Result<(), Failed> {
    let (spoken, ended) = run(&["reader", "connect"]);
    if spoken.is_some() || ended != ENDED_BY_ITS_FILTER {
        return Err(format!("a port reached by the reader: {spoken:?}, {ended}").into());
    }
    let (spoken, _) = run(&["limits,capabilities,privileges,access", "connect"]);
    if spoken.as_deref() != Some("refused 13") {
        return Err(format!("a port reached under Landlock: {spoken:?}").into());
    }
    let (spoken, _) = run(&["limits,capabilities,privileges", "connect"]);
    if spoken.as_deref() != Some("refused 111") {
        return Err(format!("the connect without Landlock: {spoken:?}").into());
    }
    Ok(())
}

/// Verifies: M4.341 (starts no program, reaches nothing by a socket of
/// its own). Technique: breaker with control -- every layer, where the
/// filter ends the reader at a pair of sockets, and its control of the
/// end, where under the same layers the probe speaks; every layer but the
/// filter, where the pair is made. Oracle: specification (the filter's
/// end: `SIGSYS`).
fn the_filter_ends_the_reader_at_a_socket_and_without_it_the_socket_is_made() -> Result<(), Failed>
{
    let (spoken, ended) = run(&["reader", "socket"]);
    if spoken.is_some() || ended != ENDED_BY_ITS_FILTER {
        return Err(format!("a socket made by the reader: {spoken:?}, {ended}").into());
    }
    let (spoken, ended) = run(&["reader", "ready"]);
    if spoken.as_deref() != Some("ok") || ended != SPOKE {
        return Err(format!("the reader ready under its layers: {spoken:?}, {ended}").into());
    }
    let (spoken, _) = run(&["limits,capabilities,privileges,access", "socket"]);
    if spoken.as_deref() != Some("ok") {
        return Err(format!("no socket without the filter: {spoken:?}").into());
    }
    Ok(())
}

/// Verifies: M4.341 (writes no file). Technique: breaker with control --
/// its limits, capabilities and privileges, where its limit of a file's
/// size ends it at the write; the same without its limits, where the file
/// is written. Landlock and the filter are left off both: each refuses the
/// file's open first, as the breakers above show. Oracle: specification
/// (`RLIMIT_FSIZE` of nought: `SIGXFSZ`).
fn a_write_into_a_file_ends_the_reader_and_without_the_limit_it_is_written() -> Result<(), Failed> {
    let directory = tempfile::Builder::new()
        .prefix("feeds-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .map_err(|error| atomos_error::said(&error))?;
    let file = directory.path().join("written");
    let target = file.to_string_lossy().into_owned();
    let (spoken, ended) = run(&["limits,capabilities,privileges", "write", &target]);
    if spoken.is_some() || ended != "its limit of a file's size ended it (SIGXFSZ)" {
        return Err(format!("a write under the limit: {spoken:?}, {ended}").into());
    }
    let (spoken, _) = run(&["capabilities,privileges", "write", &target]);
    if spoken.as_deref() != Some("ok")
        || std::fs::read(&file).map(|bytes| bytes.len()).ok() != Some(17)
    {
        return Err(format!("the control without the limit said {spoken:?}").into());
    }
    Ok(())
}

/// Verifies: M4.341. Technique: breaker with control -- the reader's own
/// layers, and every layer but its limits. Oracle: specification
/// (`RLIMIT_AS`: three gibibytes past the reader's two).
fn the_reader_s_memory_is_bounded_and_without_the_limit_it_is_not() -> Result<(), Failed> {
    let (spoken, _) = run(&["reader", "memory"]);
    if spoken.as_deref() != Some("refused") {
        return Err(format!("memory beyond the limit taken: {spoken:?}").into());
    }
    let (spoken, _) = run(&["capabilities,privileges,access,calls", "memory"]);
    if spoken.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {spoken:?}").into());
    }
    Ok(())
}

/// Verifies: M4.341. Technique: breaker with control -- every layer but
/// the filter, which ends the reader at `dup(2)` first, and the same
/// without its limits. Oracle: specification (`RLIMIT_NOFILE`: nine more
/// than its three are past its eight; `EMFILE`, 24).
fn the_reader_s_descriptors_are_bounded_and_without_the_limit_they_are_not() -> Result<(), Failed> {
    let (spoken, _) = run(&["limits,capabilities,privileges,access", "descriptors"]);
    if spoken.as_deref() != Some("refused 24") {
        return Err(format!("descriptors beyond the limit held: {spoken:?}").into());
    }
    let (spoken, _) = run(&["capabilities,privileges,access", "descriptors"]);
    if spoken.as_deref() != Some("ok") {
        return Err(format!("the control without the limit said {spoken:?}").into());
    }
    Ok(())
}

/// A keeper in `directory`, fetching from `published` and reading what it
/// fetched by `reader`.
fn keeper(
    directory: &Path,
    published: &atomos_testkit::published::Published,
    reader: Reader,
) -> Keeper {
    Keeper::open(
        directory,
        &usage(),
        client(published),
        addresses(published),
        reader,
    )
    .expect("a keeper")
}

/// What a scan of the fixtures' feeds came to, fetched from `published`
/// into `directory` and read by the reader linked as `name`.
fn taken_by(
    directory: &Path,
    published: &atomos_testkit::published::Published,
    name: &str,
) -> Result<atomos_scan::fetch::Feeds, Error> {
    keeper(directory, published, Reader::at(linked(name))).feeds(
        "Debian:13",
        &packages(),
        &crates(),
        &modules(),
        &Taking::Live,
    )
}

/// That `failed` is CISA's catalogue's reader's failure, and what it says.
fn of_the_catalogue(
    failed: &Result<atomos_scan::fetch::Feeds, Error>,
) -> Result<(&Unanswered, String), String> {
    match failed {
        Err(error @ Error::Reader { feed, failure }) if feed == "cisa-kev" => {
            Ok((&**failure, atomos_error::said(error)))
        }
        other => Err(format!("not the catalogue's reader's failure: {other:?}")),
    }
}

/// Verifies: M4.341 (a parse's failure contained). Technique: fault
/// injection (a reader that panics in the middle of CISA's catalogue).
/// Oracle: specification (the scan fails by its own way of failing,
/// naming the feed and the reader's end).
fn a_reader_that_panics_in_a_feed_costs_that_feed_and_is_said_by_it() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    let failed = taken_by(directory.path(), &published, PANICKING);
    let (failure, said) = of_the_catalogue(&failed)?;
    if !matches!(failure, Failure::Ended { .. })
        || !said.starts_with(
            "cisa-kev could not be read: the scan's reader of its feeds ended before it answered: ",
        )
    {
        return Err(format!("the panic said {said}").into());
    }
    Ok(())
}

/// Verifies: M4.341 (a parse's failure contained). Technique: fault
/// injection (a reader its filter ends in the middle of CISA's catalogue,
/// a piece of its answer sent), and a scan after it with the reader itself.
/// Oracle: specification (the scan says the feed and "its filter ended
/// it"; it took nothing of the feed, so the next scan reads the catalogue
/// as it was kept and finds it whole, as a scan into another cache does).
fn a_reader_its_filter_ends_in_a_feed_costs_that_feed_and_keeps_nothing_of_it() -> Result<(), Failed>
{
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    let failed = taken_by(directory.path(), &published, CRASHING);
    let (failure, said) = of_the_catalogue(&failed)?;
    if !matches!(failure, Failure::Ended { .. }) || !said.ends_with(ENDED_BY_ITS_FILTER) {
        return Err(format!("the filter's end said {said}").into());
    }
    let again = keeper(directory.path(), &published, Reader::at(this_binary()))
        .feeds(
            "Debian:13",
            &packages(),
            &crates(),
            &modules(),
            &Taking::Live,
        )
        .map_err(|error| atomos_error::said(&error))?;
    let elsewhere = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let whole = keeper(elsewhere.path(), &published, Reader::at(this_binary()))
        .feeds(
            "Debian:13",
            &packages(),
            &crates(),
            &modules(),
            &Taking::Live,
        )
        .map_err(|error| atomos_error::said(&error))?;
    if again.catalogue != whole.catalogue || whole.catalogue.entries.is_empty() {
        return Err(format!(
            "the catalogue after the filter's end: {:?}",
            again.catalogue
        )
        .into());
    }
    Ok(())
}

/// Verifies: M4.341 (a parse's failure contained). Technique: fault
/// injection (a reader that spins in the middle of CISA's catalogue, under
/// a limit of one second of processor time). Oracle: specification (the
/// kernel's end at the limit, `SIGKILL`, said by the feed).
fn a_reader_its_processor_time_ends_in_a_feed_costs_that_feed() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    let failed = taken_by(directory.path(), &published, SPINNING);
    let (failure, said) = of_the_catalogue(&failed)?;
    if !matches!(failure, Failure::Ended { .. }) || !said.ends_with(ENDED_BY_ITS_PROCESSOR_TIME) {
        return Err(format!("the limit's end said {said}").into());
    }
    Ok(())
}

/// Verifies: M4.341 (the parent's one reader of answers). Technique: fault
/// injection (a reader that answers CISA's catalogue by the feed's own
/// bytes). Oracle: specification (the answer's reader refuses it: a breach
/// of the reader's protocol, said by the feed; nothing of it taken).
fn an_answer_that_is_no_typed_value_ends_the_reader_and_costs_its_feed() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    let failed = taken_by(directory.path(), &published, GARBLED);
    let (failure, said) = of_the_catalogue(&failed)?;
    if !matches!(
        failure,
        Failure::Breach {
            breach: Breach::Answer(_),
            ..
        }
    ) || !said.starts_with("cisa-kev could not be read: the scan's reader of its feeds broke its protocol, and was ended: ")
    {
        return Err(format!("the garbled answer said {said}").into());
    }
    Ok(())
}

/// Verifies: M4.341 (the parent's one reader of answers). Technique: fault
/// injection (a reader that sends what is no piece of an answer). Oracle:
/// specification (a breach of the reader's protocol).
fn a_message_that_is_no_piece_of_an_answer_ends_the_reader() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    let failed = taken_by(directory.path(), &published, UNPIECED);
    let (failure, said) = of_the_catalogue(&failed)?;
    if !matches!(
        failure,
        Failure::Breach {
            breach: Breach::Piece(_),
            ..
        }
    ) {
        return Err(format!("the message said {said}").into());
    }
    Ok(())
}

/// Verifies: M4.341 (the parent's one reader of answers). Technique: fault
/// injection (a reader whose answer's end says a byte more than it sent).
/// Oracle: specification (a breach of the reader's protocol, saying both
/// lengths).
fn an_answer_whose_end_says_another_length_than_came_ends_the_reader() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    let failed = taken_by(directory.path(), &published, MISCOUNTING);
    let (failure, said) = of_the_catalogue(&failed)?;
    match failure {
        Failure::Breach {
            breach: Breach::Length { said: length, came },
            ..
        } if *length == came + 1 && *came > 0 => Ok(()),
        _ => Err(format!("the miscounted end said {said}").into()),
    }
}

/// Verifies: M4.341 (the parent's one reader of answers holds an answer
/// to its bound). Technique: boundary (a reader that answers CISA's
/// catalogue in pieces one past the most an answer may be). Oracle:
/// specification (a breach of the reader's protocol, by that bound).
fn an_answer_past_the_most_an_answer_may_be_ends_the_reader() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    let failed = taken_by(directory.path(), &published, OVERLONG);
    let (failure, said) = of_the_catalogue(&failed)?;
    match failure {
        Failure::Breach {
            breach: Breach::Long,
            ..
        } => Ok(()),
        _ => Err(format!("the answer past the most said {said}").into()),
    }
}

/// Verifies: M4.341 (a parse's failure contained; what the scan handed its
/// reader held to what was read). Technique: fault injection (a reader
/// that panics as it unpacks NVD's feed, one that panics as it reads the
/// feed's `.meta`, and one that answers the `.meta` held to a document it
/// was not handed). Oracle: specification (NVD's feed fails by the scan's
/// own way of failing, naming the feed: by its reader's end, or as unlike
/// what the scan handed).
fn a_reader_that_fails_at_nvd_s_feed_or_its_meta_costs_nvd_s_feed() -> Result<(), Failed> {
    let published = published();
    let wanted = BTreeSet::from([STAND_IN_CVE.to_owned()]);
    let years = atomos_testkit::published::YEARS.into_iter().collect();
    let assessed_by = |name: &str| -> Result<_, Failed> {
        let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
        let keeper = keeper(directory.path(), &published, Reader::at(linked(name)));
        Ok(keeper.assessments(&wanted, &years, &Taking::Live))
    };
    for name in [PANICKING_UNPACKED, PANICKING_META] {
        match assessed_by(name)? {
            Err(Error::Reader { feed, failure })
                if feed.starts_with("nvd-") && matches!(*failure, Failure::Ended { .. }) => {}
            other => return Err(format!("{name}: {other:?}").into()),
        }
    }
    match assessed_by(MISHELD)? {
        Err(Error::Unlike { feed, why })
            if feed.starts_with("nvd-")
                && why == "the feeds' reader read another .meta than it was handed" =>
        {
            Ok(())
        }
        other => Err(format!("{MISHELD}: {other:?}").into()),
    }
}

/// An archive of OSV's form whose records inflate, together, to more than
/// the bound of all of them (`osv::ALL`, two gibibytes): thirty-three
/// records of 64 MiB each, the most a record may be.
fn past_all() -> Vec<u8> {
    use atomos_archive::zip::{Header, Method, Writer};
    let mut writer = Writer::new(std::io::Cursor::new(Vec::new())).expect("a writer");
    let largest = atomos_scan::feeds::osv::LARGEST;
    let count = atomos_scan::feeds::osv::ALL / largest + 1;
    for at in 0..count {
        writer
            .put(
                &Header {
                    method: Method::Deflated,
                    ..Header::file(&format!("CVE-2026-{at}.json"))
                },
                &mut std::io::repeat(b' ').take(largest),
                largest,
            )
            .expect("written");
    }
    writer.finish().expect("finished").into_inner()
}

/// Verifies: M4.341 (OSV's bounds stay in the reader's code). Technique:
/// boundary (an archive past the bound of all its records). Oracle:
/// specification (refused by the reader, said by the feed, by the bound).
fn an_archive_past_its_bound_of_all_its_records_is_refused_by_the_reader() -> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    published.publish("/osv/Debian/all.zip", tagged(past_all(), "osv-2"));
    let failed = keeper(directory.path(), &published, Reader::at(this_binary())).feeds(
        "Debian:13",
        &packages(),
        &crates(),
        &modules(),
        &Taking::Live,
    );
    match &failed {
        Err(error @ Error::Unread { feed, .. })
            if feed == "osv-debian-13"
                && atomos_error::said(error)
                    .contains(&atomos_scan::feeds::osv::ALL.to_string()) => {}
        other => return Err(format!("the archive past its bound: {other:?}").into()),
    }
    Ok(())
}

/// Verifies: M4.341 (the scan never calls a feed's reader). Technique:
/// stand-in (a reader that answers every work but the digest of what a
/// packed feed unpacks to by a value no document says -- the tracker, OSV's
/// records of both ecosystems, CISA's catalogue, FIRST's scores, NVD's
/// assessments and the moment of its `.meta`, Google's releases -- held to
/// the document's digest; CISA's a document that is no catalogue), with its
/// control (the reader itself refuses that document). Oracle:
/// specification (the scan takes each stand-in, exactly: what it took is
/// the answer, never its own reading of a document).
fn the_scan_takes_what_its_reader_answers_and_reads_no_feed_itself() -> Result<(), Failed> {
    let published = published();
    published.publish(
        "/kev.json",
        tagged(b"this is no catalogue".to_vec(), "kev-2"),
    );
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let liar = keeper(directory.path(), &published, Reader::at(linked(LYING)));
    let lied = liar
        .feeds(
            "Debian:13",
            &packages(),
            &crates(),
            &modules(),
            &Taking::Live,
        )
        .map_err(|error| atomos_error::said(&error))?;
    let said = |what: &str, taken: &dyn std::fmt::Debug| -> Failed {
        format!("{what} taken: {taken:?}").into()
    };
    if lied.catalogue != lie() {
        return Err(said("the catalogue", &lied.catalogue));
    }
    if lied.tracker != lied_tracker() {
        return Err(said("the tracker", &lied.tracker));
    }
    if lied.records != lied_records("Debian:13").records {
        return Err(said("OSV's records of Debian", &lied.records));
    }
    if lied.crates != lied_records(atomos_security_documents::osv::CRATES_IO).records {
        return Err(said("OSV's records of the crates", &lied.crates));
    }
    if lied.scores != lied_scores() {
        return Err(said("FIRST's scores", &lied.scores));
    }
    let wanted = BTreeSet::from([STAND_IN_CVE.to_owned()]);
    let years = atomos_testkit::published::YEARS.into_iter().collect();
    let (assessed, assessing) = liar
        .assessments(&wanted, &years, &Taking::Live)
        .map_err(|error| atomos_error::said(&error))?;
    let stood_in = lied_assessments()
        .into_iter()
        .map(|scored| (scored.id, scored.assessments))
        .collect::<BTreeMap<_, _>>();
    if assessed != stood_in {
        return Err(said("NVD's assessments", &assessed));
    }
    // Dated by the moment NVD's `.meta` of its recent changes says -- as
    // the reader said it.
    if assessing.is_empty()
        || assessing
            .iter()
            .any(|took| took.dated != Some(stand_in_moment()))
    {
        return Err(said("NVD's feeds dated", &assessing));
    }
    let releases = liar
        .releases(&Taking::Live)
        .map_err(|error| atomos_error::said(&error))?;
    if releases.listed != lied_releases() {
        return Err(said("Google's releases", &releases.listed));
    }
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let read = keeper(directory.path(), &published, Reader::at(this_binary())).feeds(
        "Debian:13",
        &packages(),
        &crates(),
        &modules(),
        &Taking::Live,
    );
    if !matches!(&read, Err(Error::Unread { feed, .. }) if feed == "cisa-kev") {
        return Err(format!("the reader itself on no catalogue: {read:?}").into());
    }
    Ok(())
}

/// The tracker's export as `published` publishes it, tagged `tag`, sent
/// gzip-packed as `packed` where a request takes gzip.
fn tracker_sent(packed: Vec<u8>, tag: &str) -> atomos_testkit::published::Document {
    atomos_testkit::published::Document {
        gzip: Some(packed),
        ..tagged(fixture("tracker.json"), tag)
    }
}

/// Verifies: M4.361, M4.341. Technique: fault-injection, scenario. Oracle: specification.
///
/// A feed is kept under the scan's own digest of what its publisher sent;
/// what the reader says a packed feed unpacks to names nothing in the
/// store, is kept beside it as the reader's word and held to what is said
/// of the same bytes later and to NVD's `.meta`. A reader that says
/// Debian's tracker, sent gzip-packed, and NVD's feed unpack to the digest
/// and size of CISA's catalogue kept beside them, with its control (the
/// reader itself, once the tracker's publisher sends other bytes): the
/// catalogue's entry keeps its bytes and is read as it was kept; the
/// tracker is kept under the digest of what its publisher sent, and the lie
/// is refused by the tracker's name where the tracker is read and where the
/// same bytes are fetched again; NVD's feed is refused as unlike its
/// `.meta`. Its breaker is 9a37a3fff396's keeping of a JSON feed under
/// what the reader says it unpacks to, in `Keeper::answered`: the tracker
/// is kept over the catalogue, whose entry then holds the tracker's bytes.
fn a_reader_that_names_another_feed_s_document_replaces_nothing_and_is_refused()
-> Result<(), Failed> {
    let directory = tempfile::tempdir().map_err(|error| atomos_error::said(&error))?;
    let published = published();
    published.publish("/kev.json", tagged(USURPED.to_vec(), "kev-usurped"));
    let honest = keeper(directory.path(), &published, Reader::at(this_binary()));
    let said = |error: Error| -> Failed { atomos_error::said(&error).into() };
    let catalogue = honest
        .take(&atomos_scan::feeds::Feed::Kev, &Taking::Live)
        .map_err(said)?
        .kept;
    if catalogue.sha256 != common::sha256(USURPED) {
        return Err(format!("the catalogue kept as {catalogue:?}").into());
    }
    let store = atomos_cache::Store::open(directory.path()).map_err(|error| said_of(&error))?;
    let entry = store
        .get(&catalogue.sha256)
        .map_err(|error| said_of(&error))?;

    let usurper = keeper(directory.path(), &published, Reader::at(linked(USURPING)));
    let tracker = usurper
        .take(&atomos_scan::feeds::Feed::Tracker, &Taking::Live)
        .map_err(said)?
        .kept;
    if store
        .get(&catalogue.sha256)
        .map_err(|error| said_of(&error))?
        != entry
    {
        return Err("the catalogue's entry was replaced by the reader's word".into());
    }
    if (tracker.sha256.as_str(), tracker.size)
        != (
            common::sha256(&fixture("tracker.json.gz")).as_str(),
            fixture("tracker.json.gz").len() as u64,
        )
    {
        return Err(format!("the tracker kept as {tracker:?}").into());
    }

    // Read, the tracker is held to the reader's word, and a reader that
    // reads it is refused by the tracker's name.
    let lie = format!(
        "not the {} bytes of SHA-256 {}",
        USURPED.len(),
        common::sha256(USURPED)
    );
    match fed(&honest, &Taking::Live) {
        Err(error @ Error::Misread { .. })
            if error.to_string().starts_with(
                "debian-security-tracker: what its reader says of its document is not what the \
                 scan holds it to: the reader said it read the ",
            ) && error.to_string().contains(&lie)
                && error
                    .to_string()
                    .ends_with("a reader said the document unpacks to when it was fetched") => {}
        other => return Err(format!("the tracker read: {other:?}").into()),
    }
    // Its same bytes fetched again: what a reader says now is held to the
    // word of the reader before.
    published.publish(
        "/tracker/data/json",
        tracker_sent(fixture("tracker.json.gz"), "tracker-again"),
    );
    match honest.take(&atomos_scan::feeds::Feed::Tracker, &Taking::Live) {
        Err(Error::Misread { feed, why })
            if feed == "debian-security-tracker"
                && why.contains(&lie)
                && why.ends_with("a reader said when it was fetched before") => {}
        other => return Err(format!("the tracker fetched again: {other:?}").into()),
    }
    // NVD's feed: the word held to its `.meta`, as before.
    let years = BTreeSet::from([2026]);
    match usurper.assessments(&BTreeSet::new(), &years, &Taking::Live) {
        Err(Error::Unlike { feed, why })
            if feed == "nvd-2026" && why.starts_with("unpacked, it is not the ") => {}
        other => return Err(format!("NVD's feed: {other:?}").into()),
    }

    // Other bytes of the tracker: read by the reader itself, and the
    // catalogue as it was kept.
    // The fixture's export is gzip at level 9: at level 1, other bytes.
    let mut packing = atomos_archive_encoder::Encoder::new(
        atomos_archive_encoder::Encoding::Gzip(atomos_archive_methods::Gzip(1)),
        Vec::new(),
    )
    .map_err(|error| atomos_error::said(&error))?;
    packing
        .write_all(&fixture("tracker.json"))
        .map_err(|error| atomos_error::said(&error))?;
    let repacked = packing
        .finish()
        .map_err(|error| atomos_error::said(&error))?;
    if repacked == fixture("tracker.json.gz") {
        return Err("the tracker packed anew is the fixture's packing".into());
    }
    published.publish("/tracker/data/json", tracker_sent(repacked, "tracker-3"));
    let read = fed(&honest, &Taking::Live).map_err(said)?;
    if read.catalogue.version != "2027.01.02" || !read.taken[4].current {
        return Err(format!("the catalogue read: {:?}", read.taken[4]).into());
    }
    if read.tracker.packages.is_empty() {
        return Err("the tracker read empty".into());
    }
    Ok(())
}

/// What the store said, as a test's failure.
fn said_of(error: &atomos_cache::Error) -> Failed {
    atomos_error::said(&error).into()
}
