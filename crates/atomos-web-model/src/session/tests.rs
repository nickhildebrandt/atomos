// SPDX-License-Identifier: Apache-2.0

//! The session's operations, its file, and its restore.

use super::{
    Closed, Closing, Commit, Entry, Error, Kind, LARGEST_PAGE_STATE, Life, MOST_CLOSED,
    MOST_ENTRIES, PageState, Reopened, Selected, Session, TabId, WindowId,
};
use crate::address::{Address, Origin};
use crate::history::Transition;
use crate::moment::Moment;

fn at(seconds: i64) -> Moment {
    Moment::from_seconds(seconds).unwrap()
}

fn entry(path: &str) -> Entry {
    let origin = Origin::new("https", "example.org", 443).unwrap();
    Entry {
        address: Address::new(&format!("https://example.org/{path}"), Some(origin)).unwrap(),
        title: Some(path.to_owned()),
        state: PageState::new(path.as_bytes().to_vec()).unwrap(),
    }
}

fn ids(session: &Session, window: WindowId) -> Vec<TabId> {
    session
        .window(window)
        .unwrap()
        .tabs()
        .iter()
        .map(super::Tab::id)
        .collect()
}

mod tabs {
    use super::{Error, Kind, Life, Selected, Session, at, ids};

    #[test]
    fn a_tab_opened_by_itself_goes_last_and_one_from_a_page_after_its_earlier_children() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let first = session.open_tab(window, None, at(0)).unwrap();
        let second = session.open_tab(window, None, at(0)).unwrap();
        let child = session.open_tab(window, Some(first), at(0)).unwrap();
        let sibling = session.open_tab(window, Some(first), at(0)).unwrap();
        assert_eq!(ids(&session, window), vec![first, child, sibling, second]);
        assert_eq!(session.tab(child).unwrap().opener(), Some(first));
        assert_eq!(session.window_of(child).unwrap().id(), window);
        assert_eq!(window.number(), 0);
        assert_eq!(first.number(), 1);
        assert_eq!(first.to_string(), "tab 1");
        assert_eq!(window.to_string(), "window 0");
    }

    #[test]
    fn the_selected_tab_stays_selected_as_tabs_open_before_it() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let first = session.open_tab(window, None, at(0)).unwrap();
        assert_eq!(
            session.window(window).unwrap().selected().unwrap().id(),
            first
        );
        let second = session.open_tab(window, None, at(0)).unwrap();
        session.select(second, at(1)).unwrap();
        session.open_tab(window, Some(first), at(2)).unwrap();
        assert_eq!(
            session.window(window).unwrap().selected().unwrap().id(),
            second
        );
    }

    #[test]
    fn an_unknown_window_tab_or_opener_is_refused() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let tab = session.open_tab(window, None, at(0)).unwrap();
        session.close_window(window).unwrap();
        let other = session.open_window(Kind::Kept);
        assert_eq!(
            session.open_tab(window, None, at(0)),
            Err(Error::NoWindow(window))
        );
        assert_eq!(
            session.open_tab(other, Some(tab), at(0)),
            Err(Error::NoTab(tab))
        );
        assert_eq!(session.select(tab, at(0)), Err(Error::NoTab(tab)));
        assert_eq!(session.set_life(tab, Life::Frozen), Err(Error::NoTab(tab)));
        assert_eq!(session.pin(tab, true), Err(Error::NoTab(tab)));
        assert_eq!(session.close_tab(tab), Err(Error::NoTab(tab)));
        assert_eq!(session.close_window(window), Err(Error::NoWindow(window)));
        assert_eq!(
            session.window_of(tab).unwrap_err().to_string(),
            "tab 1 is not open"
        );
        assert!(session.window(window).is_err());
    }

    #[test]
    fn selecting_a_tab_says_whether_it_needs_loading_or_thawing_and_marks_both_seen() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let first = session.open_tab(window, None, at(0)).unwrap();
        let second = session.open_tab(window, None, at(0)).unwrap();
        session.set_life(second, Life::Discarded).unwrap();
        assert_eq!(
            session.select(second, at(9)).unwrap(),
            Selected {
                load: true,
                thaw: false
            }
        );
        assert_eq!(session.tab(first).unwrap().seen(), at(9));
        assert_eq!(session.tab(second).unwrap().seen(), at(9));
        assert_eq!(
            session.select(first, at(10)).unwrap(),
            Selected {
                load: false,
                thaw: false
            }
        );
        session.set_life(second, Life::Frozen).unwrap();
        assert_eq!(
            session.select(second, at(11)).unwrap(),
            Selected {
                load: false,
                thaw: true
            }
        );
        assert_eq!(session.tab(second).unwrap().life(), Life::Loaded);
        assert!(Life::Unloaded.needs_load());
        assert!(!Life::Frozen.needs_load());
    }
}

mod entries {
    use super::{
        Commit, Error, Kind, LARGEST_PAGE_STATE, MOST_ENTRIES, PageState, Session, Transition, at,
        entry,
    };

    #[test]
    fn a_new_commit_drops_the_entries_after_the_current_one() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let tab = session.open_tab(window, None, at(0)).unwrap();
        assert!(session.tab(tab).unwrap().current().is_none());
        for path in ["a", "b", "c"] {
            session
                .commit(tab, Commit::New(entry(path)), Transition::Link, at(1))
                .unwrap();
        }
        let back = Commit::Existing {
            index: 0,
            state: PageState::new(b"scrolled".to_vec()).unwrap(),
        };
        let visit = session
            .commit(tab, back, Transition::BackForward, at(2))
            .unwrap()
            .unwrap();
        assert_eq!(visit.address().text(), "https://example.org/a");
        assert_eq!(
            session.tab(tab).unwrap().current().unwrap().state.bytes(),
            b"scrolled"
        );
        session
            .commit(tab, Commit::New(entry("d")), Transition::Link, at(3))
            .unwrap();
        let paths: Vec<&str> = session
            .tab(tab)
            .unwrap()
            .entries()
            .iter()
            .map(|entry| entry.address.text())
            .collect();
        assert_eq!(paths, ["https://example.org/a", "https://example.org/d"]);
        assert_eq!(session.tab(tab).unwrap().current_index(), 1);
    }

    #[test]
    fn a_tab_keeps_its_newest_entries_up_to_the_bound() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let tab = session.open_tab(window, None, at(0)).unwrap();
        for index in 0..=MOST_ENTRIES {
            session
                .commit(
                    tab,
                    Commit::New(entry(&index.to_string())),
                    Transition::Link,
                    at(1),
                )
                .unwrap();
        }
        let kept = session.tab(tab).unwrap();
        assert_eq!(kept.entries().len(), MOST_ENTRIES);
        assert_eq!(kept.entries()[0].address.text(), "https://example.org/1");
        assert_eq!(kept.current_index(), MOST_ENTRIES - 1);
    }

    #[test]
    fn a_restored_page_and_a_private_window_make_no_visit() {
        let mut session = Session::new();
        let kept = session.open_window(Kind::Kept);
        let tab = session.open_tab(kept, None, at(0)).unwrap();
        assert!(
            session
                .commit(tab, Commit::New(entry("a")), Transition::Restored, at(1))
                .unwrap()
                .is_none()
        );
        let private = session.open_window(Kind::Private);
        let hidden = session.open_tab(private, None, at(0)).unwrap();
        for transition in Transition::RECORDED {
            assert!(
                session
                    .commit(hidden, Commit::New(entry("p")), transition, at(1))
                    .unwrap()
                    .is_none()
            );
        }
        let update = session
            .update(hidden, Some("title".to_owned()), PageState::default())
            .unwrap();
        assert!(update.is_none());
    }

    #[test]
    fn an_update_titles_the_current_entry_and_retitles_the_history_of_a_kept_window() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let tab = session.open_tab(window, None, at(0)).unwrap();
        assert_eq!(
            session.update(tab, None, PageState::default()),
            Err(Error::NoEntry { tab, index: 0 })
        );
        session
            .commit(tab, Commit::New(entry("a")), Transition::Typed, at(1))
            .unwrap();
        assert!(
            session
                .update(tab, Some("New".to_owned()), PageState::default())
                .unwrap()
                .is_some()
        );
        assert!(
            session
                .update(tab, None, PageState::default())
                .unwrap()
                .is_none()
        );
        assert_eq!(session.tab(tab).unwrap().current().unwrap().title, None);
    }

    #[test]
    fn a_commit_to_an_entry_the_tab_lacks_and_a_page_state_too_large_are_refused() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let tab = session.open_tab(window, None, at(0)).unwrap();
        let missing = Commit::Existing {
            index: 3,
            state: PageState::default(),
        };
        assert_eq!(
            session.commit(tab, missing, Transition::Reload, at(0)),
            Err(Error::NoEntry { tab, index: 3 })
        );
        let error = PageState::new(vec![0; LARGEST_PAGE_STATE + 1]).unwrap_err();
        assert_eq!(
            error,
            Error::PageStateTooLarge {
                length: LARGEST_PAGE_STATE + 1
            }
        );
        assert_eq!(
            format!("{:?}", PageState::new(vec![1, 2]).unwrap()),
            "PageState(2 bytes)"
        );
    }
}

mod order {
    use super::{Error, Kind, Session, at, ids};

    #[test]
    fn pinned_tabs_stand_first_in_the_order_they_were_pinned() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let [a, b, c] = [0; 3].map(|_| session.open_tab(window, None, at(0)).unwrap());
        session.select(b, at(0)).unwrap();
        session.pin(c, true).unwrap();
        session.pin(a, true).unwrap();
        assert_eq!(ids(&session, window), vec![c, a, b]);
        assert_eq!(session.window(window).unwrap().selected().unwrap().id(), b);
        session.pin(a, true).unwrap();
        session.pin(c, false).unwrap();
        assert_eq!(ids(&session, window), vec![a, c, b]);
        assert!(session.tab(a).unwrap().pinned());
    }

    #[test]
    fn a_tab_moves_within_its_group_and_never_between_kinds() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let [a, b, c] = [0; 3].map(|_| session.open_tab(window, None, at(0)).unwrap());
        session.pin(a, true).unwrap();
        session.move_tab(c, window, 0).unwrap();
        assert_eq!(ids(&session, window), vec![a, c, b]);
        session.move_tab(a, window, 9).unwrap();
        assert_eq!(ids(&session, window), vec![a, c, b]);
        let private = session.open_window(Kind::Private);
        session.open_tab(private, None, at(0)).unwrap();
        assert_eq!(
            session.move_tab(b, private, 0),
            Err(Error::Kinds { tab: b })
        );
        assert_eq!(
            session.move_tab(b, super::WindowId(99), 0),
            Err(Error::NoWindow(super::WindowId(99)))
        );
    }

    #[test]
    fn a_tab_moved_to_another_window_keeps_each_selection_and_its_window_of_one_goes() {
        let mut session = Session::new();
        let first = session.open_window(Kind::Kept);
        let [a, b] = [0; 2].map(|_| session.open_tab(first, None, at(0)).unwrap());
        let second = session.open_window(Kind::Kept);
        let c = session.open_tab(second, None, at(0)).unwrap();
        session.select(b, at(0)).unwrap();
        session.move_tab(b, second, 0).unwrap();
        assert_eq!(ids(&session, second), vec![b, c]);
        assert_eq!(session.window(first).unwrap().selected().unwrap().id(), a);
        assert_eq!(session.window(second).unwrap().selected().unwrap().id(), c);
        session.move_tab(a, second, 5).unwrap();
        assert!(session.window(first).is_err());
        assert_eq!(session.closed().count(), 0);
        assert_eq!(ids(&session, second), vec![b, c, a]);
    }
}

mod closing {
    use super::{Closed, Closing, Kind, Life, MOST_CLOSED, Reopened, Session, at, ids};

    #[test]
    fn a_closed_tab_is_reopened_in_its_place_unloaded_and_selected() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let [a, b, c] = [0; 3].map(|_| session.open_tab(window, None, at(0)).unwrap());
        session.select(c, at(0)).unwrap();
        assert_eq!(session.close_tab(b).unwrap(), Closing::Tab);
        assert_eq!(session.window(window).unwrap().selected().unwrap().id(), c);
        assert_eq!(session.close_tab(c).unwrap(), Closing::Tab);
        assert_eq!(session.window(window).unwrap().selected().unwrap().id(), a);
        assert_eq!(
            session.reopen(),
            Some(Reopened {
                window,
                tabs: vec![c]
            })
        );
        assert_eq!(
            session.reopen(),
            Some(Reopened {
                window,
                tabs: vec![b]
            })
        );
        assert_eq!(ids(&session, window), vec![a, b, c]);
        assert_eq!(session.tab(b).unwrap().life(), Life::Unloaded);
        assert_eq!(session.window(window).unwrap().selected().unwrap().id(), b);
        assert_eq!(session.reopen(), None);
    }

    #[test]
    fn closing_the_last_tab_closes_its_window_which_reopens_whole() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let [a, b] = [0; 2].map(|_| session.open_tab(window, None, at(0)).unwrap());
        session.close_tab(a).unwrap();
        assert_eq!(session.close_tab(b).unwrap(), Closing::Window(window));
        assert_eq!(session.windows(), []);
        assert!(matches!(session.closed().next(), Some(Closed::Window(_))));
        assert_eq!(
            session.reopen(),
            Some(Reopened {
                window,
                tabs: vec![b]
            })
        );
        assert_eq!(session.to_load(), vec![b]);
        assert_eq!(
            session.reopen(),
            Some(Reopened {
                window,
                tabs: vec![a]
            })
        );
        assert_eq!(ids(&session, window), vec![a, b]);
    }

    #[test]
    fn a_tab_whose_window_is_gone_reopens_in_a_new_window_of_its_kind() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let other = session.open_window(Kind::Kept);
        let [a, b] = [0; 2].map(|_| session.open_tab(window, None, at(0)).unwrap());
        let c = session.open_tab(other, None, at(0)).unwrap();
        session.pin(a, true).unwrap();
        session.close_tab(a).unwrap();
        // Its window's last tab moved away: the window is gone.
        session.move_tab(b, other, 1).unwrap();
        assert!(session.window(window).is_err());
        let reopened = session.reopen().unwrap();
        assert_eq!(reopened.tabs, vec![a]);
        assert_ne!(reopened.window, window);
        assert_ne!(reopened.window, other);
        assert_eq!(session.window(reopened.window).unwrap().kind(), Kind::Kept);
        assert!(session.tab(a).unwrap().pinned());
        assert_eq!(ids(&session, other), vec![c, b]);
    }

    #[test]
    fn a_private_window_closed_is_gone_with_every_tab_closed_in_it() {
        let mut session = Session::new();
        // A kept window closed before stays to be reopened.
        let kept = session.open_window(Kind::Kept);
        session.open_tab(kept, None, at(0)).unwrap();
        session.close_window(kept).unwrap();
        let private = session.open_window(Kind::Private);
        let [a, _] = [0; 2].map(|_| session.open_tab(private, None, at(0)).unwrap());
        session.close_tab(a).unwrap();
        assert_eq!(session.closed().count(), 2);
        session.close_window(private).unwrap();
        assert_eq!(session.closed().count(), 1);
        assert!(matches!(
            session.closed().next(),
            Some(Closed::Window(window)) if window.kind() == Kind::Kept
        ));
        assert!(session.reopen().is_some());
        assert_eq!(session.reopen(), None);
    }

    #[test]
    fn a_private_window_its_last_tab_left_is_gone_with_every_tab_closed_in_it() {
        let mut session = Session::new();
        let first = session.open_window(Kind::Private);
        let [a, b] = [0; 2].map(|_| session.open_tab(first, None, at(0)).unwrap());
        session.close_tab(b).unwrap();
        let second = session.open_window(Kind::Private);
        session.open_tab(second, None, at(0)).unwrap();
        session.move_tab(a, second, 0).unwrap();
        assert!(session.window(first).is_err());
        assert_eq!(session.closed().count(), 0);
        session.close_window(second).unwrap();
        assert_eq!(session.reopen(), None);
        // A kept window its last tab left keeps the tabs closed in it.
        let kept = session.open_window(Kind::Kept);
        let [c, d] = [0; 2].map(|_| session.open_tab(kept, None, at(0)).unwrap());
        session.close_tab(d).unwrap();
        let other = session.open_window(Kind::Kept);
        session.move_tab(c, other, 0).unwrap();
        assert_eq!(session.closed().count(), 1);
    }

    #[test]
    fn what_was_closed_is_kept_up_to_the_bound_the_oldest_going_first() {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let keep = session.open_tab(window, None, at(0)).unwrap();
        let tabs: Vec<_> = (0..=MOST_CLOSED)
            .map(|_| session.open_tab(window, None, at(0)).unwrap())
            .collect();
        for tab in &tabs {
            session.close_tab(*tab).unwrap();
        }
        assert_eq!(session.closed().count(), MOST_CLOSED);
        assert_eq!(ids(&session, window), vec![keep]);
    }
}

mod restore {
    use proptest::prelude::{any, prop, proptest};

    use super::{Commit, Kind, Life, PageState, Session, TabId, Transition, at, entry, ids};
    use crate::stored::Error;

    fn session() -> Session {
        let mut session = Session::new();
        let window = session.open_window(Kind::Kept);
        let a = session.open_tab(window, None, at(0)).unwrap();
        let b = session.open_tab(window, Some(a), at(1)).unwrap();
        session
            .commit(a, Commit::New(entry("a")), Transition::Typed, at(2))
            .unwrap();
        session
            .commit(b, Commit::New(entry("b")), Transition::Link, at(3))
            .unwrap();
        session
            .update(b, None, PageState::new(vec![0, 255, 7]).unwrap())
            .unwrap();
        session.pin(a, true).unwrap();
        session.select(b, at(4)).unwrap();
        let closed = session.open_tab(window, None, at(5)).unwrap();
        session.close_tab(closed).unwrap();
        let gone = session.open_window(Kind::Kept);
        session.open_tab(gone, None, at(6)).unwrap();
        session.close_window(gone).unwrap();
        let private = session.open_window(Kind::Private);
        let hidden = session.open_tab(private, None, at(7)).unwrap();
        session
            .commit(
                hidden,
                Commit::New(entry("secret")),
                Transition::Typed,
                at(8),
            )
            .unwrap();
        let hidden_closed = session.open_tab(private, None, at(7)).unwrap();
        session.close_tab(hidden_closed).unwrap();
        session
    }

    #[test]
    fn a_session_written_reads_back_its_kept_windows_unloaded_with_their_page_states() {
        let session = session();
        let read = Session::read(&session.written()).unwrap();
        assert_eq!(read.windows().len(), 1);
        let window = &read.windows()[0];
        let original = &session.windows()[0];
        assert_eq!(ids(&read, window.id()), ids(&session, original.id()));
        for (tab, before) in window.tabs().iter().zip(original.tabs()) {
            assert_eq!(tab.entries(), before.entries());
            assert_eq!(tab.pinned(), before.pinned());
            assert_eq!(tab.opener(), before.opener());
            assert_eq!(tab.seen(), before.seen());
            assert_eq!(tab.life(), Life::Unloaded);
        }
        assert_eq!(read.closed().count(), 2);
        assert_eq!(read.to_load(), vec![window.selected().unwrap().id()]);
        // The session goes on numbering where it left off.
        let mut read = read;
        let next = read.open_window(Kind::Kept);
        assert!(next.number() > 4);
    }

    #[test]
    fn nothing_of_a_private_window_is_written() {
        let written = session().written();
        let needle = b"secret";
        assert!(!written.windows(needle.len()).any(|part| part == needle));
    }

    #[test]
    fn a_session_is_written_to_its_file_and_opened_again() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("session");
        assert_eq!(Session::open(&path).unwrap(), Session::new());
        let session = session();
        session.write(&path).unwrap();
        assert_eq!(Session::open(&path).unwrap().written(), session.written());
    }

    #[test]
    fn a_file_that_breaks_what_the_session_keeps_true_is_refused_with_its_place() {
        let written = session().written();
        let value = crate::stored::Format {
            magic: b"atomos-web-session\n",
            most: usize::MAX / 2,
        }
        .read(&written)
        .unwrap();
        let broken = |change: &dyn Fn(&mut atomos_cbor::Value)| {
            let mut value = value.clone();
            change(&mut value);
            let mut bytes = b"atomos-web-session\n".to_vec();
            bytes.extend(crate::stored::item(&value));
            Session::read(&bytes).unwrap_err()
        };
        let set = |value: &mut atomos_cbor::Value, path: &[&str], to: atomos_cbor::Value| {
            crate::stored::tests::set(value, path, to);
        };
        let place = |error: Error| match error {
            Error::Malformed { place, .. } => place,
            other => panic!("{other:?}"),
        };
        let number = |n: i128| atomos_cbor::Value::Integer(atomos_cbor::Integer::new(n).unwrap());
        assert_eq!(
            place(broken(&|v| set(v, &["next"], number(0)))),
            "session.windows[0].id"
        );
        assert_eq!(
            place(broken(&|v| set(v, &["next"], number((1 << 62) + 1)))),
            "session.next"
        );
        assert_eq!(
            place(broken(&|v| set(
                v,
                &["windows", "0", "selected"],
                number(9)
            ))),
            "session.windows[0].selected"
        );
        assert_eq!(
            place(broken(&|v| {
                // A pinned tab after one that is not.
                set(
                    v,
                    &["windows", "0", "tabs", "0", "pinned"],
                    atomos_cbor::Value::Bool(false),
                );
                set(
                    v,
                    &["windows", "0", "tabs", "1", "pinned"],
                    atomos_cbor::Value::Bool(true),
                );
            })),
            "session.windows[0].tabs"
        );
        assert_eq!(
            place(broken(&|v| set(
                v,
                &["windows", "0", "tabs", "0", "current"],
                number(5)
            ))),
            "session.windows[0].tabs[0].current"
        );
        assert_eq!(
            place(broken(&|v| set(
                v,
                &["windows", "0", "tabs", "1", "id"],
                number(0)
            ))),
            "session.windows[0].tabs[1].id"
        );
    }

    #[test]
    fn a_file_whose_closed_things_or_entries_break_their_bounds_is_refused_with_its_place() {
        let value = crate::stored::Format {
            magic: b"atomos-web-session\n",
            most: usize::MAX / 2,
        }
        .read(&session().written())
        .unwrap();
        let place = |path: &[&str], to: atomos_cbor::Value| {
            let mut value = value.clone();
            crate::stored::tests::set(&mut value, path, to);
            let mut bytes = b"atomos-web-session\n".to_vec();
            bytes.extend(crate::stored::item(&value));
            match Session::read(&bytes).unwrap_err() {
                Error::Malformed { place, .. } => place,
                other => panic!("{other:?}"),
            }
        };
        let null = || atomos_cbor::Value::Null;
        let nulls = |count: usize| atomos_cbor::Value::Array(vec![null(); count]);
        let tab = ["windows", "0", "tabs", "0"];
        let entries = [&tab[..], &["entries"]].concat();
        let entry = [&entries[..], &["0"]].concat();
        let state = [&entry[..], &["state"]].concat();
        let large = atomos_cbor::Value::Bytes(vec![0; crate::session::LARGEST_PAGE_STATE + 1]);
        // The closed things, newest first: the window, then the tab.
        let next = || {
            atomos_cbor::Value::Integer(
                atomos_cbor::Integer::new(i128::from(session().next)).unwrap(),
            )
        };
        let cases: [(&[&str], atomos_cbor::Value, &str); 9] = [
            (
                &["closed", "1", "window"],
                next(),
                "session.closed[1].window",
            ),
            (
                &["closed"],
                nulls(crate::session::MOST_CLOSED + 1),
                "session.closed",
            ),
            (&["closed", "0"], null(), "session.closed[0]"),
            (
                &["closed", "0", "window"],
                null(),
                "session.closed[0].window",
            ),
            (
                &["closed", "1", "window"],
                null(),
                "session.closed[1].window",
            ),
            (&["closed", "1", "tab"], null(), "session.closed[1].tab"),
            (
                &entries,
                nulls(crate::session::MOST_ENTRIES + 1),
                "session.windows[0].tabs[0].entries",
            ),
            (&entry, null(), "session.windows[0].tabs[0].entries[0]"),
            (&state, large, "session.windows[0].tabs[0].entries[0].state"),
        ];
        for (path, to, expected) in cases {
            assert_eq!(place(path, to), expected);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// The restore's round trip: every kept window's tabs come back in
        /// their order, pinned as they were, each with every entry and its
        /// page state and the entry it was at, unloaded; and the file a
        /// restored session writes is the file it was read from.
        #[test]
        fn a_restored_session_has_every_entry_and_page_state_it_was_written_with(
            windows in prop::collection::vec(
                prop::collection::vec(
                    (
                        prop::collection::vec((0_u8..8, prop::collection::vec(any::<u8>(), 0..64)), 1..6),
                        any::<bool>(),
                        0_usize..6,
                    ),
                    1..5,
                ),
                0..4,
            ),
            closing in 0_usize..3,
        ) {
            let mut session = Session::new();
            for tabs in &windows {
                let window = session.open_window(Kind::Kept);
                for (entries, pinned, back) in tabs {
                    let tab = session.open_tab(window, None, at(1)).unwrap();
                    for (path, state) in entries {
                        let mut made = entry(&format!("p{path}"));
                        made.state = PageState::new(state.clone()).unwrap();
                        session.commit(tab, Commit::New(made), Transition::Link, at(2)).unwrap();
                    }
                    // Back some entries: the current entry is not always the last.
                    let current = entries.len() - 1 - back % entries.len();
                    session
                        .commit(
                            tab,
                            Commit::Existing { index: current, state: PageState::default() },
                            Transition::BackForward,
                            at(3),
                        )
                        .unwrap();
                    session.pin(tab, *pinned).unwrap();
                }
            }
            let open: Vec<TabId> = session.tabs().map(|(tab, _)| tab.id()).take(closing).collect();
            for tab in open {
                session.close_tab(tab).unwrap();
            }
            let written = session.written();
            let read = Session::read(&written).unwrap();
            assert_eq!(read.windows().len(), session.windows().len());
            for (restored, kept) in read.windows().iter().zip(session.windows()) {
                assert_eq!(restored.tabs().len(), kept.tabs().len());
                for (back, was) in restored.tabs().iter().zip(kept.tabs()) {
                    assert_eq!(back.id(), was.id());
                    assert_eq!(back.pinned(), was.pinned());
                    assert_eq!(back.entries(), was.entries());
                    assert_eq!(back.current_index(), was.current_index());
                    assert_eq!(back.life(), Life::Unloaded);
                }
            }
            assert_eq!(read.closed().count(), session.closed().count());
            assert_eq!(read.written(), written);
        }
    }
}
