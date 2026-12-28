// SPDX-License-Identifier: Apache-2.0

//! The breaker of private windows: every page a private window's tab
//! visits, every title it gives and every way it comes about is driven
//! through the session into a history on the disk, as the browser drives
//! them, and the history's file holds no trace of any. A kept window's
//! page, driven the same way, is there: the file is read where it would
//! show.

mod common;

use std::fs;

use atomos_web_model::history::{History, Transition};
use atomos_web_model::moment::Moment;
use atomos_web_model::profile::Profile;
use atomos_web_model::session::{Commit, Kind, PageState, Session};

use common::{entry, holds};

#[test]
fn a_private_window_leaves_no_history_entry_on_the_disk() {
    let directory = tempfile::tempdir().unwrap();
    let profile = Profile::new(directory.path());
    let mut history = History::open(&profile.history()).unwrap().history;
    let mut session = Session::new();
    let now = Moment::from_seconds(1_800_000_000).unwrap();
    for kind in [Kind::Private, Kind::Kept] {
        let (host, title) = match kind {
            Kind::Private => ("private-marker.example", "private-title-marker"),
            Kind::Kept => ("kept-marker.example", "kept-title-marker"),
        };
        let window = session.open_window(kind);
        let tab = session.open_tab(window, None, now).unwrap();
        for transition in Transition::RECORDED {
            let visit = session
                .commit(tab, Commit::New(entry(host, title)), transition, now)
                .unwrap();
            if let Some(visit) = visit {
                history.record(&visit).unwrap();
            }
            // Back to the first entry, and forward again: entries the tab
            // has, committed anew.
            let newest = session.tab(tab).unwrap().entries().len() - 1;
            for index in [0, newest] {
                let visit = session
                    .commit(
                        tab,
                        Commit::Existing {
                            index,
                            state: PageState::default(),
                        },
                        transition,
                        now,
                    )
                    .unwrap();
                if let Some(visit) = visit {
                    history.record(&visit).unwrap();
                }
            }
            let retitled = session
                .update(tab, Some(format!("{title}-later")), PageState::default())
                .unwrap();
            if let Some(retitled) = retitled {
                history.retitle(&retitled).unwrap();
            }
        }
        session.close_window(window).unwrap();
    }
    drop(history);
    let bytes = fs::read(profile.history()).unwrap();
    assert!(!holds(&bytes, "private-marker"));
    assert!(!holds(&bytes, "private-title-marker"));
    assert!(holds(&bytes, "kept-marker"));
    assert!(holds(&bytes, "kept-title-marker-later"));
    let opened = History::open(&profile.history()).unwrap().history;
    // Each transition a new entry, then back and forward.
    assert_eq!(
        opened.index().visits().len(),
        3 * Transition::RECORDED.len()
    );
    assert!(
        opened
            .index()
            .page("https://private-marker.example/")
            .is_none()
    );
}
