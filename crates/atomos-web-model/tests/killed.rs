// SPDX-License-Identifier: Apache-2.0

//! A profile written round after round by a process killed (`SIGKILL`)
//! while it writes, then read back: every file whole, each as one round
//! wrote it, and the history holding every visit of every round the writer
//! finished, in order.
//!
//! The writer is this test again, as a child told by the environment to
//! write: each round it writes the session, records a visit, and writes the
//! bookmarks, the sites' settings, the downloads and the search engines,
//! then says the round through a named pipe the test made
//! (`atomos_testkit_programs::told::pipe`), a line a round. The test kills it once it has said a
//! given round, while it writes the next ones -- the session alone is a
//! few hundred kibibytes a round, so the kill often lands inside a write --
//! and reads the profile back. Where a kill lands is not asserted, as the
//! scheduler decides it: what is asserted holds wherever it lands.

use std::io::{BufRead as _, BufReader, Write as _};
use std::path::Path;
use std::process::Stdio;
use std::sync::mpsc;

use atomos_testkit::timeout::Timeout;
use atomos_web_model::address::{Address, Origin};
use atomos_web_model::bookmarks::Bookmarks;
use atomos_web_model::downloads::{Downloads, State};
use atomos_web_model::history::{History, Transition, Visit};
use atomos_web_model::moment::Moment;
use atomos_web_model::profile::Profile;
use atomos_web_model::search::{Engine, Engines};
use atomos_web_model::session::{Commit, Entry, Kind, PageState, Session};
use atomos_web_model::sites::{Decision, Permission, Sites};

/// The variable that makes this test the writer, naming the profile.
const CHILD: &str = "ATOMOS_WEB_MODEL_KILLED_CHILD";

/// The variable naming the named pipe the writer says its rounds through.
const ROUNDS: &str = "ATOMOS_WEB_MODEL_KILLED_ROUNDS";

/// This test's name, which the child is run by.
const NAME: &str = "a_profile_killed_while_it_is_written_reads_back_whole";

/// The rounds after which the writer is killed, one child each.
const KILLED_AFTER: [u32; 3] = [0, 3, 9];

fn moment(round: u32) -> Moment {
    Moment::from_microseconds(i64::from(round))
}

fn origin() -> Origin {
    Origin::new("https", "example.org", 443).unwrap()
}

fn address(path: &str) -> Address {
    Address::new(&format!("https://example.org/{path}"), Some(origin())).unwrap()
}

/// Round `round`'s session -- three tabs of a kept window, each a page
/// state of 128 KiB -- and the visit its first tab's commit made.
fn session(round: u32) -> (Session, Visit) {
    let mut session = Session::new();
    let window = session.open_window(Kind::Kept);
    let mut visits = Vec::new();
    for tab in 0..3_u8 {
        let id = session.open_tab(window, None, moment(round)).unwrap();
        let entry = Entry {
            address: address(&format!("round-{round}/tab-{tab}")),
            title: Some(format!("round {round}")),
            state: PageState::new(vec![tab; 128 * 1024]).unwrap(),
        };
        visits.extend(
            session
                .commit(id, Commit::New(entry), Transition::Link, moment(round))
                .unwrap(),
        );
    }
    (session, visits.swap_remove(0))
}

fn bookmarks(round: u32) -> Bookmarks {
    let mut bookmarks = Bookmarks::new();
    for number in 0..50 {
        bookmarks
            .add(
                address(&format!("bookmark-{number}")),
                &format!("round {round}"),
                moment(round),
            )
            .unwrap();
    }
    bookmarks
}

fn sites(round: u32) -> Sites {
    let mut sites = Sites::new();
    sites.decide(
        &origin(),
        Permission::Camera,
        Decision::Allowed,
        moment(round),
    );
    sites
}

fn downloads(round: u32) -> Downloads {
    let mut downloads = Downloads::new();
    let id = downloads.start(
        address("file"),
        format!("/downloads/round-{round}").into(),
        moment(round),
        Kind::Kept,
    );
    downloads
        .set_state(
            id,
            State::Done {
                size: u64::from(round),
            },
        )
        .unwrap();
    downloads
}

fn engines(round: u32) -> Engines {
    let mut engines = Engines::new();
    engines
        .add(Engine::new(&format!("round {round}"), "https://search.test/?q=%s", None).unwrap())
        .unwrap();
    engines
}

/// The writer: round after round, until it is killed, each said through
/// the named pipe at `rounds`.
fn write(profile: &Profile, rounds: &Path) -> ! {
    let mut history = History::open(&profile.history()).unwrap().history;
    let mut said = std::fs::OpenOptions::new()
        .write(true)
        .open(rounds)
        .unwrap();
    let mut round = 0;
    loop {
        let (session, visit) = session(round);
        session.write(&profile.session()).unwrap();
        history.record(&visit).unwrap();
        bookmarks(round).write(&profile.bookmarks()).unwrap();
        sites(round).write(&profile.sites()).unwrap();
        downloads(round).write(&profile.downloads()).unwrap();
        engines(round).write(&profile.search_engines()).unwrap();
        said.write_all(format!("round {round}\n").as_bytes())
            .unwrap();
        said.flush().unwrap();
        round += 1;
    }
}

/// The round a file says by the text `marker` read of it.
fn round_of(marker: &str) -> u32 {
    marker.rsplit(['-', ' ']).next().unwrap().parse().unwrap()
}

/// The profile at `profile`, read back after the writer was killed once it
/// had said round `finished`: each file as one round from `finished` on
/// wrote it, and the history every visit of rounds up to `finished`.
fn read_back(profile: &Profile, finished: u32) {
    let session = Session::open(&profile.session()).unwrap();
    let title = session.windows()[0].tabs()[0]
        .current()
        .unwrap()
        .title
        .clone()
        .unwrap();
    let round = round_of(&title);
    assert!(round >= finished);
    assert_eq!(
        session,
        Session::read(&self::session(round).0.written()).unwrap()
    );

    let opened = History::open(&profile.history()).unwrap();
    let visits = opened.history.index().visits();
    assert!(
        visits.len() > usize::try_from(finished).unwrap(),
        "{} visits",
        visits.len()
    );
    for (number, visited) in visits.iter().enumerate() {
        assert_eq!(
            visited.at,
            moment(u32::try_from(number).unwrap()),
            "visits in order, none lost"
        );
    }

    let bookmarks = Bookmarks::open(&profile.bookmarks()).unwrap();
    let round = round_of(bookmarks.bookmarks()[0].title());
    assert!(round >= finished);
    assert_eq!(bookmarks, self::bookmarks(round));

    let sites = Sites::open(&profile.sites()).unwrap();
    let decided = sites
        .permission(&origin(), Permission::Camera)
        .unwrap()
        .decided;
    let round = u32::try_from(decided.microseconds()).unwrap();
    assert!(round >= finished);
    assert_eq!(sites, self::sites(round));

    let downloads = Downloads::open(&profile.downloads()).unwrap();
    let round = round_of(&downloads.list()[0].target().to_string_lossy());
    assert!(round >= finished);
    assert_eq!(
        downloads,
        Downloads::read(&self::downloads(round).written()).unwrap()
    );

    let engines = Engines::open(&profile.search_engines()).unwrap();
    let round = round_of(engines.engines()[2].name());
    assert!(round >= finished);
    assert_eq!(engines, self::engines(round));
}

#[test]
fn a_profile_killed_while_it_is_written_reads_back_whole() {
    if let (Some(directory), Some(rounds)) = (std::env::var_os(CHILD), std::env::var_os(ROUNDS)) {
        write(&Profile::new(directory.as_ref()), rounds.as_ref());
    }
    for finished in KILLED_AFTER {
        let directory = tempfile::tempdir().unwrap();
        let told = tempfile::tempdir().unwrap();
        let rounds = told.path().join("rounds");
        atomos_testkit_programs::told::pipe(&rounds);
        let mut child = atomos_testkit::run::command(std::env::current_exe().unwrap())
            .args(["--exact", NAME, "--test-threads=1", "--quiet"])
            .env(CHILD, directory.path())
            .env(ROUNDS, &rounds)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let (sender, said) = mpsc::channel();
        // The pipe's open waits for the writer's; where the writer never
        // opens it, the thread stays in its open and ends with the test.
        let reader = std::thread::spawn(move || {
            let output = std::fs::File::open(&rounds).unwrap();
            for line in BufReader::new(output).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        // Each line is read by the round at its end, and rounds only grow,
        // so the wait ends.
        let said_last = loop {
            let line = said
                .recv_timeout(Timeout::Start.duration())
                .expect("the writer says each round it finishes");
            let round = line
                .rsplit_once("round ")
                .and_then(|(_, number)| number.parse::<u32>().ok());
            if let Some(round) = round.filter(|&round| round >= finished) {
                break round;
            }
        };
        child.kill().unwrap();
        child.wait().unwrap();
        drop(said);
        reader.join().unwrap();
        read_back(&Profile::new(directory.path()), said_last);
    }
}
