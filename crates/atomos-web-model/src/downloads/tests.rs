// SPDX-License-Identifier: Apache-2.0

//! The downloads' list, their verdicts and their file.

use std::path::PathBuf;

use super::{DownloadId, Downloads, Reason, Refused, State, Verdict};
use crate::address::{Address, Origin};
use crate::moment::Moment;
use crate::session::Kind;

fn at(seconds: i64) -> Moment {
    Moment::from_seconds(seconds).unwrap()
}

fn source(name: &str) -> Address {
    Address::new(
        &format!("https://example.org/{name}"),
        Some(Origin::new("https", "example.org", 443).unwrap()),
    )
    .unwrap()
}

fn started(downloads: &mut Downloads, name: &str, kind: Kind) -> DownloadId {
    downloads.start(
        source(name),
        PathBuf::from(format!("/home/a/Downloads/{name}")),
        at(1),
        kind,
    )
}

#[test]
fn a_download_runs_pauses_and_ends() {
    let mut downloads = Downloads::new();
    let id = started(&mut downloads, "a.pdf", Kind::Kept);
    let download = downloads.get(id).unwrap();
    assert_eq!(download.id(), id);
    assert_eq!(download.id().number(), 0);
    assert_eq!(download.source(), &source("a.pdf"));
    assert_eq!(download.target(), PathBuf::from("/home/a/Downloads/a.pdf"));
    assert_eq!(download.started(), at(1));
    assert_eq!(
        download.state(),
        &State::Running {
            received: 0,
            total: None
        }
    );
    assert_eq!(download.verdict(), Verdict::Unchecked);
    assert!(!download.ended());
    downloads
        .set_state(
            id,
            State::Paused {
                received: 5,
                total: Some(10),
            },
        )
        .unwrap();
    assert!(!downloads.get(id).unwrap().ended());
    downloads.set_state(id, State::Done { size: 10 }).unwrap();
    assert!(downloads.get(id).unwrap().ended());
    assert_eq!(
        downloads.set_state(id, State::Cancelled),
        Err(Refused::Ended(0))
    );
    assert_eq!(
        downloads.set_state(DownloadId(9), State::Cancelled),
        Err(Refused::Absent(9))
    );
    assert_eq!(Refused::Absent(9).to_string(), "there is no download 9");
    assert!(downloads.get(DownloadId(9)).is_none());
}

#[test]
fn a_verdict_is_given_once_and_a_dangerous_download_is_cancelled() {
    let mut downloads = Downloads::new();
    let safe = started(&mut downloads, "safe", Kind::Kept);
    let dangerous = started(&mut downloads, "dangerous", Kind::Kept);
    let late = started(&mut downloads, "late", Kind::Kept);
    downloads.judge(safe, Verdict::Safe).unwrap();
    assert_eq!(
        downloads.judge(safe, Verdict::Dangerous(Reason::Site)),
        Err(Refused::Judged(0))
    );
    assert_eq!(
        downloads.judge(dangerous, Verdict::Unchecked),
        Err(Refused::Judged(1))
    );
    assert_eq!(
        downloads.judge(dangerous, Verdict::Kept),
        Err(Refused::Judged(1))
    );
    downloads
        .judge(dangerous, Verdict::Dangerous(Reason::FileType))
        .unwrap();
    assert_eq!(downloads.get(dangerous).unwrap().state(), &State::Cancelled);
    assert_eq!(downloads.keep(dangerous), Err(Refused::Judged(1)));
    // A download that ended before its verdict keeps its end.
    downloads.set_state(late, State::Done { size: 1 }).unwrap();
    downloads
        .judge(late, Verdict::Dangerous(Reason::Site))
        .unwrap();
    assert_eq!(
        downloads.get(late).unwrap().state(),
        &State::Done { size: 1 }
    );
    assert_eq!(
        downloads.judge(DownloadId(9), Verdict::Safe),
        Err(Refused::Absent(9))
    );
}

#[test]
fn a_download_that_asks_is_kept_only_by_the_person() {
    let mut downloads = Downloads::new();
    let program = started(&mut downloads, "program", Kind::Kept);
    assert_eq!(downloads.keep(program), Err(Refused::Judged(0)));
    downloads.judge(program, Verdict::Asks).unwrap();
    downloads.keep(program).unwrap();
    assert_eq!(downloads.get(program).unwrap().verdict(), Verdict::Kept);
    assert_eq!(downloads.keep(program), Err(Refused::Judged(0)));
    assert_eq!(downloads.keep(DownloadId(9)), Err(Refused::Absent(9)));
}

#[test]
fn the_ended_are_cleared_and_one_is_removed_by_its_number() {
    let mut downloads = Downloads::new();
    let done = started(&mut downloads, "done", Kind::Kept);
    let running = started(&mut downloads, "running", Kind::Kept);
    let other = started(&mut downloads, "other", Kind::Kept);
    downloads.set_state(done, State::Done { size: 1 }).unwrap();
    downloads.clear_ended();
    assert_eq!(downloads.list().len(), 2);
    assert!(downloads.remove(running));
    assert!(!downloads.remove(running));
    assert_eq!(downloads.list()[0].id(), other);
    // A number is never given again.
    assert_eq!(started(&mut downloads, "new", Kind::Kept).number(), 3);
}

#[test]
fn a_verdict_is_written_as_its_word_and_read_from_it() {
    for verdict in [
        Verdict::Unchecked,
        Verdict::Safe,
        Verdict::Asks,
        Verdict::Kept,
        Verdict::Dangerous(Reason::Site),
        Verdict::Dangerous(Reason::FileType),
    ] {
        assert_eq!(Verdict::of_word(verdict.word()), Some(verdict));
    }
    assert_eq!(Verdict::of_word("maybe"), None);
}

mod stored {
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::PathBuf;

    use atomos_cbor::Value;

    use super::{Downloads, Kind, State, Verdict, at, source, started};
    use crate::stored::Error;
    use crate::stored::tests::set;

    fn downloads() -> Downloads {
        let mut downloads = Downloads::new();
        let done = started(&mut downloads, "done", Kind::Kept);
        downloads.set_state(done, State::Done { size: 7 }).unwrap();
        downloads.judge(done, Verdict::Safe).unwrap();
        let failed = started(&mut downloads, "failed", Kind::Kept);
        downloads
            .set_state(
                failed,
                State::Failed {
                    reason: "network".to_owned(),
                },
            )
            .unwrap();
        let cancelled = started(&mut downloads, "cancelled", Kind::Kept);
        downloads.set_state(cancelled, State::Cancelled).unwrap();
        started(&mut downloads, "running", Kind::Kept);
        let paused = started(&mut downloads, "paused", Kind::Kept);
        downloads
            .set_state(
                paused,
                State::Paused {
                    received: 1,
                    total: None,
                },
            )
            .unwrap();
        downloads
    }

    #[test]
    fn the_downloads_read_back_each_that_ran_interrupted() {
        let downloads = downloads();
        let read = Downloads::read(&downloads.written()).unwrap();
        let states: Vec<&State> = read
            .list()
            .iter()
            .map(super::super::Download::state)
            .collect();
        assert_eq!(
            states,
            [
                &State::Done { size: 7 },
                &State::Failed {
                    reason: "network".to_owned()
                },
                &State::Cancelled,
                &State::Interrupted,
                &State::Interrupted,
            ]
        );
        assert_eq!(read.list()[0].verdict(), Verdict::Safe);
        assert_eq!(Downloads::read(&read.written()).unwrap(), read);
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("downloads");
        assert_eq!(Downloads::open(&path).unwrap(), Downloads::new());
        read.write(&path).unwrap();
        let mut opened = Downloads::open(&path).unwrap();
        assert_eq!(opened, read);
        assert_eq!(started(&mut opened, "next", Kind::Kept).number(), 5);
    }

    #[test]
    fn a_target_that_is_no_utf_8_reads_back_as_its_bytes() {
        let mut downloads = Downloads::new();
        let target = PathBuf::from(std::ffi::OsStr::from_bytes(b"/tmp/\xff.bin"));
        downloads.start(source("x"), target.clone(), at(1), Kind::Kept);
        assert_eq!(
            Downloads::read(&downloads.written()).unwrap().list()[0].target(),
            target
        );
    }

    /// The breaker of a private window's downloads: listed while the
    /// browser runs, and never written.
    #[test]
    fn a_private_window_s_download_is_never_written() {
        let mut downloads = Downloads::new();
        started(&mut downloads, "secret-file", Kind::Private);
        assert_eq!(downloads.list().len(), 1);
        let written = downloads.written();
        assert!(
            !written
                .windows(b"secret".len())
                .any(|window| window == b"secret")
        );
        assert_eq!(Downloads::read(&written).unwrap().list(), []);
    }

    fn broken(change: impl Fn(&mut Value)) -> String {
        let format = crate::stored::Format {
            magic: b"atomos-web-downloads\n",
            most: 64 * 1024 * 1024,
        };
        let mut value = format.read(&downloads().written()).unwrap();
        change(&mut value);
        match Downloads::read(&format.written(&value)).unwrap_err() {
            Error::Malformed { place, .. } | Error::Address { place, .. } => place,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_file_that_breaks_what_the_downloads_keep_true_is_refused_with_its_place() {
        let text = |text: &str| Value::Text(text.to_owned());
        let number = crate::stored::number;
        let cases: [(&[&str], Value, &str); 7] = [
            (&["next"], number((1_u64 << 62) + 1), "downloads.next"),
            (&["list", "1", "id"], number(0), "downloads.list[1].id"),
            (&["list", "0", "id"], number(5), "downloads.list[0].id"),
            (
                &["list", "0", "state"],
                text("running"),
                "downloads.list[0].state",
            ),
            (
                &["list", "0", "verdict"],
                text("maybe"),
                "downloads.list[0].verdict",
            ),
            (
                &["list", "0", "size"],
                Value::Null,
                "downloads.list[0].size",
            ),
            (
                &["list", "1", "reason"],
                Value::Null,
                "downloads.list[1].reason",
            ),
        ];
        for (path, to, expected) in cases {
            assert_eq!(broken(|v| set(v, path, to.clone())), expected);
        }
    }
}
