// SPDX-License-Identifier: Apache-2.0

//! A change fanotify(7) tells, applied to the names index.
//!
//! The feed reports each change by the handle of the directory a name is
//! in and the name ([`Identified::Entry`]), a rename by the old
//! and the new directory and name in one event, and both by the handle of
//! what changed ([`Identified::File`]); the index finds a
//! directory by its handle ([`Names::by_handle`]), learnt when the
//! directory was walked. A change is applied as what it is, whatever the
//! index held before: a name made that is there already is made its kind,
//! a name removed that is not there is nothing, so that a change told
//! twice, or told of what a walk already saw, leaves the index as it was.
//!
//! - **A directory the index does not know** -- one left out, or beneath a
//!   closed one, or not readable -- is nothing to the index: a change in it
//!   is passed over. A rename out of one is a name made, a rename into one
//!   a name removed.
//! - **A directory made** is walked ([`After::walks`]), expected to be the
//!   directory the change names by its handle: its own handle is learnt,
//!   and what was made in it before is found by the walk, not lost. **A
//!   directory moved** that the index does not know by the handle the
//!   change names -- not yet walked, or walked at a path another directory
//!   took since -- is walked where it went.
//! - **A cache's tag** made, renamed or removed walks its directory again,
//!   which closes it or opens it.
//! - **Every name a change touches is settled** ([`After::touched`],
//!   [`settled`]) once the events read with it are applied: the kernel
//!   merges the events of one name that wait together, ahead of those
//!   between them, and tells no order of what it merged
//!   (`FAN_CREATE | FAN_DELETE`), so what the file system has at the name
//!   then is what the index holds -- a directory there that is not the one
//!   the index knows by that name walked.
//! - **Events lost** (`FAN_Q_OVERFLOW`, the kernel's queue full) ask for a
//!   walk of the whole home ([`After::rescan`]), never an index silently
//!   stale.

use atomos_syscall::fs::fanotify::{Event, EventFlags, Identified, Identifier};

use crate::exclusion::{CACHE_TAG, excluded};
use crate::names::{Identity, Kind, Names, Node};

/// What the file system has at a name now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Present {
    /// A file, or anything that is no directory.
    File,
    /// A directory, and its handle where it could be had.
    Directory(Option<Identity>),
}

/// A directory to walk, and the handle it is to have where that is known.
pub type Walk = (Node, Option<Identity>);

/// What an event asks of its follower after it is applied.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct After {
    /// Directories to walk: made, moved where the index did not know them,
    /// or whose cache tag changed.
    pub walks: Vec<Walk>,
    /// The names the event touched, each in its directory, to be settled
    /// by the file system once the events read with it are applied.
    pub touched: Vec<(Node, Vec<u8>)>,
    /// Whether events were lost, and the whole home is to be walked again.
    pub rescan: bool,
}

/// `event` applied to `names`.
pub fn applied(names: &mut Names, event: &Event) -> After {
    let mut after = After::default();
    if event.mask.contains(EventFlags::Q_OVERFLOW) {
        after.rescan = true;
        return after;
    }
    let directory = event.mask.contains(EventFlags::ONDIR);
    let entry = |wanted: Identified| {
        event
            .identifiers
            .iter()
            .find(|identifier| identifier.identified == wanted)
            .and_then(|identifier| located(names, identifier))
    };
    let (old, new, one) = (
        entry(Identified::OldEntry),
        entry(Identified::NewEntry),
        entry(Identified::Entry),
    );
    // What changed, by its handle, where the event names it.
    let target = event
        .identifiers
        .iter()
        .find(|identifier| identifier.identified == Identified::File)
        .map(identity);
    after
        .touched
        .extend(old.iter().chain(&new).chain(&one).cloned());
    if event.mask.contains(EventFlags::RENAME) {
        renamed(names, old, new, directory, target, &mut after);
    } else if event.mask.contains(EventFlags::CREATE | EventFlags::DELETE) {
        // Made and removed, in an order not told: settled.
    } else if event.mask.contains(EventFlags::CREATE) {
        if let Some((parent, name)) = one {
            made(names, parent, &name, directory, target, &mut after);
        }
    } else if event.mask.contains(EventFlags::DELETE)
        && let Some((parent, name)) = one
    {
        removed(names, parent, &name, directory, &mut after);
    }
    after
}

/// `events` applied to `names` in their order, each as [`applied`]
/// applies it -- but the names that consecutive removals take from one
/// directory taken out of it together ([`Names::remove_all`]): a mass
/// deletion, whose events of one reading follow one another, costs one
/// pass of the directory's children, never one per name. Lost events end
/// it ([`After::rescan`]): what follows them is moot.
pub fn applied_all(names: &mut Names, events: &[Event]) -> After {
    let mut after = After::default();
    // The directory whose names are being removed, and those names.
    let mut run: Option<(Node, Vec<Vec<u8>>)> = None;
    for event in events {
        let mut found = removal(names, event);
        let from = found.as_ref().map(|(from, ..)| *from);
        if let Some((parent, gone)) = run.take_if(|(parent, _)| from != Some(*parent)) {
            names.remove_all(parent, &gone);
            // Found again once the run is taken out: a directory it
            // removed takes the names in it along.
            found = removal(names, event);
        }
        if let Some((from, name, directory)) = found {
            // A cache's tag removed from a closed directory walks it
            // again, as `applied` has it.
            if is_tag(&name, directory) && names.kind(from) == Some(Kind::Closed) {
                after.walks.push((from, None));
            }
            after.touched.push((from, name.clone()));
            run.get_or_insert_with(|| (from, Vec::new())).1.push(name);
            continue;
        }
        let one = applied(names, event);
        if one.rescan {
            after.rescan = true;
            return after;
        }
        after.walks.extend(one.walks);
        after.touched.extend(one.touched);
    }
    if let Some((parent, gone)) = run {
        names.remove_all(parent, &gone);
    }
    after
}

/// The directory and the name `event` removes, and whether the name was a
/// directory's, where it is a removal alone -- neither a rename nor merged
/// with the name's making -- of a directory the index knows.
fn removal(names: &Names, event: &Event) -> Option<(Node, Vec<u8>, bool)> {
    if !event.mask.contains(EventFlags::DELETE)
        || event
            .mask
            .intersects(EventFlags::CREATE | EventFlags::RENAME | EventFlags::Q_OVERFLOW)
    {
        return None;
    }
    let entry = event
        .identifiers
        .iter()
        .find(|identifier| identifier.identified == Identified::Entry)?;
    let (from, name) = located(names, entry)?;
    Some((from, name, event.mask.contains(EventFlags::ONDIR)))
}

/// The name `name` of the directory `parent` held as the file system has
/// it now, `present`: a name not there removed, a file or a directory made
/// that kind -- a directory walked where it is not the one the index knows
/// by that name.
pub fn settled(names: &mut Names, parent: Node, name: &[u8], present: Option<Present>) -> After {
    let mut after = After::default();
    let held = names
        .child(parent, name)
        .map(|node| (node, names.kind(node)));
    match (present, held) {
        (None, _) => removed(names, parent, name, false, &mut after),
        (Some(Present::File), Some((_, Some(Kind::File)))) => {}
        (Some(Present::File), _) => made(names, parent, name, false, None, &mut after),
        // A name left out is held without what lies beneath it: nothing
        // to walk.
        (Some(Present::Directory(_)), Some((node, Some(Kind::Closed))))
            if names.is_left_out(node) => {}
        (Some(Present::Directory(handle)), Some((node, Some(kind)))) if kind.is_directory() => {
            if handle.is_none() || names.handle_of(node) != handle.as_ref() {
                after.walks.push((node, handle));
            }
        }
        (Some(Present::Directory(handle)), _) => {
            made(names, parent, name, true, handle, &mut after);
        }
    }
    after
}

/// The directory an identifier names, where the index knows it, and the
/// name in it.
fn located(names: &Names, identifier: &Identifier) -> Option<(Node, Vec<u8>)> {
    let parent = names.by_handle(&identity(identifier))?;
    Some((parent, identifier.name.clone()?))
}

/// What an identifier names, as the index knows a directory by it.
fn identity(identifier: &Identifier) -> Identity {
    Identity {
        filesystem: identifier.filesystem,
        handle: identifier.handle.clone(),
    }
}

/// Whether the name is a cache's tag, a file.
fn is_tag(name: &[u8], directory: bool) -> bool {
    name == CACHE_TAG && !directory
}

/// The name `name` made in `parent`; a directory walked, expected to be
/// `target`.
fn made(
    names: &mut Names,
    parent: Node,
    name: &[u8],
    directory: bool,
    target: Option<Identity>,
    after: &mut After,
) {
    if is_tag(name, directory) && names.kind(parent) == Some(Kind::Directory) {
        after.walks.push((parent, None));
    }
    if names.kind(parent) != Some(Kind::Directory) {
        return;
    }
    // A name left out is held without what lies beneath it.
    let kind = match (directory, excluded(names, parent, name)) {
        (true, true) => Kind::Closed,
        (true, false) => Kind::Directory,
        (false, _) => Kind::File,
    };
    if let Some(node) = names.insert(parent, name, kind)
        && kind == Kind::Directory
    {
        after.walks.push((node, target));
    }
}

/// The name `name` removed from `parent`.
fn removed(names: &mut Names, parent: Node, name: &[u8], directory: bool, after: &mut After) {
    if is_tag(name, directory) && names.kind(parent) == Some(Kind::Closed) {
        after.walks.push((parent, None));
    }
    names.remove(parent, name);
}

/// A name moved from `old` to `new`, either where the index knows it; what
/// moved is `target`.
fn renamed(
    names: &mut Names,
    old: Option<(Node, Vec<u8>)>,
    new: Option<(Node, Vec<u8>)>,
    directory: bool,
    target: Option<Identity>,
    after: &mut After,
) {
    let held = old
        .as_ref()
        .is_some_and(|(parent, name)| names.child(*parent, name).is_some());
    let into = new.filter(|(parent, _)| names.kind(*parent) == Some(Kind::Directory));
    // A directory moved into a name left out loses what lies beneath it:
    // made anew there, closed.
    let left_out = into
        .as_ref()
        .is_some_and(|(parent, name)| directory && excluded(names, *parent, name));
    match (old, into) {
        // A name held is in a directory held open, so no tag of a closed
        // one.
        (Some((from, old_name)), Some((to, new_name))) if held && left_out => {
            removed(names, from, &old_name, directory, after);
            made(names, to, &new_name, directory, target, after);
        }
        (Some((from, old_name)), Some((to, new_name))) if held => {
            if is_tag(&new_name, directory) {
                after.walks.push((to, None));
            }
            // A directory moved out of a name left out is walked: it
            // was held without what lies beneath it.
            let was_left_out = directory && excluded(names, from, &old_name);
            match names.rename(from, &old_name, to, &new_name) {
                Some(node)
                    if directory && (was_left_out || names.handle_of(node) != target.as_ref()) =>
                {
                    after.walks.push((node, target));
                }
                Some(_) => {}
                None => after.walks.push((to, None)),
            }
        }
        (Some((from, old_name)), _) if held => removed(names, from, &old_name, directory, after),
        (old, Some((to, new_name))) => {
            if let Some((from, old_name)) = old
                && is_tag(&old_name, directory)
                && names.kind(from) == Some(Kind::Closed)
            {
                after.walks.push((from, None));
            }
            made(names, to, &new_name, directory, target, after);
        }
        (Some((from, old_name)), None) => removed(names, from, &old_name, directory, after),
        (None, None) => {}
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall::fs::FileHandle;
    use atomos_syscall::fs::fanotify::{Event, EventFlags, Identified, Identifier};

    use super::{After, Present, applied, applied_all, settled};
    use crate::names::{Identity, Kind, Names, Node, ROOT};

    fn handle(byte: u8) -> Identity {
        Identity {
            filesystem: [0, 0],
            handle: FileHandle::new(1, &[byte; 8]).expect("a handle"),
        }
    }

    fn identifier(identified: Identified, directory: u8, name: Option<&str>) -> Identifier {
        Identifier {
            identified,
            filesystem: [0, 0],
            handle: handle(directory).handle,
            name: name.map(|name| name.as_bytes().to_vec()),
        }
    }

    /// What changed, by its handle.
    fn target(byte: u8) -> Identifier {
        identifier(Identified::File, byte, None)
    }

    /// A name made or removed in the directory whose handle is
    /// `directory`, what changed being `changed`.
    fn entry(mask: EventFlags, directory: u8, name: &str, changed: u8) -> Event {
        Event {
            mask,
            process: None,
            identifiers: vec![
                identifier(Identified::Entry, directory, Some(name)),
                target(changed),
            ],
        }
    }

    fn rename(mask: EventFlags, from: (u8, &str), to: (u8, &str), changed: u8) -> Event {
        Event {
            mask: mask | EventFlags::RENAME,
            process: None,
            identifiers: vec![
                identifier(Identified::OldEntry, from.0, Some(from.1)),
                identifier(Identified::NewEntry, to.0, Some(to.1)),
                target(changed),
            ],
        }
    }

    /// A home of handle 1 with a directory `docs` of handle 2 and a closed
    /// `cache` of handle 3.
    fn home() -> (Names, Node, Node) {
        let mut names = Names::new();
        names.set_handle(ROOT, handle(1));
        let docs = names.insert(ROOT, b"docs", Kind::Directory).expect("held");
        names.set_handle(docs, handle(2));
        let cache = names.insert(ROOT, b"cache", Kind::Closed).expect("held");
        names.set_handle(cache, handle(3));
        (names, docs, cache)
    }

    fn held(names: &Names) -> Vec<String> {
        names
            .in_order()
            .map(|node| String::from_utf8_lossy(&names.path(node)).into_owned())
            .collect()
    }

    fn touched(touched: &[(Node, &str)]) -> Vec<(Node, Vec<u8>)> {
        touched
            .iter()
            .map(|(node, name)| (*node, name.as_bytes().to_vec()))
            .collect()
    }

    #[test]
    fn a_name_made_is_held_and_a_directory_made_is_walked_expected_to_be_what_was_made() {
        let (mut names, docs, _) = home();
        let file = applied(&mut names, &entry(EventFlags::CREATE, 2, "a.txt", 9));
        assert_eq!(file.walks, []);
        assert_eq!(file.touched, touched(&[(docs, "a.txt")]));
        let made = applied(
            &mut names,
            &entry(EventFlags::CREATE | EventFlags::ONDIR, 1, "new", 4),
        );
        let new = names.child(ROOT, b"new").expect("held");
        assert_eq!(made.walks, [(new, Some(handle(4)))]);
        assert_eq!(names.kind(new), Some(Kind::Directory));
        // A name left out is held closed, and not walked.
        let left_out = applied(
            &mut names,
            &entry(EventFlags::CREATE | EventFlags::ONDIR, 1, ".git", 5),
        );
        assert_eq!(left_out.walks, []);
        let git = names.child(ROOT, b".git").expect("held");
        assert_eq!(names.kind(git), Some(Kind::Closed));
        // Told twice, it changes nothing more.
        applied(&mut names, &entry(EventFlags::CREATE, 2, "a.txt", 9));
        assert_eq!(held(&names), [".git", "cache", "docs", "docs/a.txt", "new"]);
    }

    #[test]
    fn a_change_where_the_index_holds_nothing_is_passed_over() {
        let (mut names, ..) = home();
        for event in [
            entry(EventFlags::CREATE, 9, "unknown", 5),
            entry(EventFlags::CREATE, 3, "inside the cache", 5),
            entry(EventFlags::DELETE, 9, "unknown", 5),
            entry(EventFlags::MODIFY, 2, "written", 5),
            Event {
                mask: EventFlags::CREATE,
                process: None,
                identifiers: vec![identifier(Identified::Entry, 2, None)],
            },
            Event {
                mask: EventFlags::CREATE,
                process: None,
                identifiers: vec![identifier(Identified::Directory, 2, Some("x"))],
            },
            rename(EventFlags::empty(), (9, "a"), (8, "b"), 5),
        ] {
            assert_eq!(applied(&mut names, &event).walks, [], "{event:?}");
        }
        assert_eq!(held(&names), ["cache", "docs"]);
    }

    #[test]
    fn a_name_removed_is_gone_with_all_it_held() {
        let (mut names, docs, _) = home();
        names.insert(docs, b"a.txt", Kind::File).expect("held");
        let gone = applied(&mut names, &entry(EventFlags::DELETE, 2, "a.txt", 9));
        assert_eq!(gone.touched, touched(&[(docs, "a.txt")]));
        applied(&mut names, &entry(EventFlags::DELETE, 2, "a.txt", 9));
        applied(
            &mut names,
            &entry(EventFlags::DELETE | EventFlags::ONDIR, 1, "docs", 2),
        );
        assert_eq!(held(&names), ["cache"]);
    }

    #[test]
    fn a_cache_tag_made_or_taken_away_walks_its_directory_again() {
        let (mut names, docs, cache) = home();
        let walks = |after: After| after.walks;
        let tag = "CACHEDIR.TAG";
        assert_eq!(
            walks(applied(&mut names, &entry(EventFlags::CREATE, 2, tag, 9))),
            [(docs, None)]
        );
        assert_eq!(
            walks(applied(&mut names, &entry(EventFlags::DELETE, 3, tag, 9))),
            [(cache, None)]
        );
        // A directory of the name is no tag.
        assert_eq!(
            walks(applied(
                &mut names,
                &entry(EventFlags::DELETE | EventFlags::ONDIR, 3, tag, 9)
            )),
            []
        );
        // Renamed out of the closed directory, into it, and within a held
        // one.
        let none = EventFlags::empty();
        assert_eq!(
            walks(applied(
                &mut names,
                &rename(none, (3, tag), (2, "old tag"), 9)
            )),
            [(cache, None)]
        );
        assert_eq!(
            walks(applied(
                &mut names,
                &rename(none, (2, "old tag"), (2, tag), 9)
            )),
            [(docs, None)]
        );
        assert_eq!(
            walks(applied(&mut names, &rename(none, (3, tag), (9, "gone"), 9))),
            [(cache, None)]
        );
    }

    #[test]
    fn a_rename_moves_what_the_index_holds_and_makes_or_removes_at_its_edges() {
        let (mut names, docs, _) = home();
        let a = names.insert(docs, b"a", Kind::Directory).expect("held");
        names.set_handle(a, handle(5));
        names.insert(a, b"inner", Kind::File).expect("held");
        let dir = EventFlags::ONDIR;
        let moved = applied(&mut names, &rename(dir, (2, "a"), (1, "b"), 5));
        assert_eq!(moved.walks, [], "known by what moved");
        assert_eq!(moved.touched, touched(&[(docs, "a"), (ROOT, "b")]));
        assert_eq!(held(&names), ["b", "b/inner", "cache", "docs"]);
        // Known by another handle, or by none: walked where it went.
        let other = applied(&mut names, &rename(dir, (1, "b"), (2, "c"), 6));
        assert_eq!(other.walks, [(a, Some(handle(6)))]);
        // Out of the index's sight: removed.
        applied(&mut names, &rename(dir, (2, "c"), (9, "c"), 6));
        assert_eq!(held(&names), ["cache", "docs"]);
        // Into it from out of sight: made, and walked.
        let into = applied(&mut names, &rename(dir, (9, "c"), (2, "c"), 6));
        assert_eq!(
            into.walks,
            [(names.child(docs, b"c").expect("held"), Some(handle(6)))]
        );
        // Into a name left out: held closed, without what lay beneath it,
        // and not walked.
        let left_out = applied(&mut names, &rename(dir, (2, "c"), (2, "node_modules"), 6));
        assert_eq!(left_out.walks, []);
        assert_eq!(held(&names), ["cache", "docs", "docs/node_modules"]);
        let closed = names.child(docs, b"node_modules").expect("held");
        assert_eq!(names.kind(closed), Some(Kind::Closed));
        // Out of it, known by the same handle: walked where it went all
        // the same, for what lies beneath it.
        names.set_handle(closed, handle(6));
        let out = applied(&mut names, &rename(dir, (2, "node_modules"), (2, "c"), 6));
        assert_eq!(out.walks, [(closed, Some(handle(6)))]);
        assert_eq!(names.child(docs, b"c"), Some(closed));
        // A move the index cannot make walks where it went.
        let d = names.insert(docs, b"d", Kind::Directory).expect("held");
        names.set_handle(d, handle(4));
        assert_eq!(
            applied(&mut names, &rename(dir, (2, "d"), (4, "e"), 4)).walks,
            [(d, None)]
        );
        // A file moved is never walked.
        names.insert(docs, b"f", Kind::File).expect("held");
        assert_eq!(
            applied(
                &mut names,
                &rename(EventFlags::empty(), (2, "f"), (1, "g"), 7)
            )
            .walks,
            []
        );
    }

    #[test]
    fn a_name_made_and_removed_in_one_event_is_left_to_be_settled() {
        let (mut names, docs, _) = home();
        let merged = applied(
            &mut names,
            &entry(EventFlags::CREATE | EventFlags::DELETE, 2, "a.txt", 9),
        );
        assert_eq!(
            merged,
            After {
                touched: touched(&[(docs, "a.txt")]),
                ..After::default()
            }
        );
        assert_eq!(held(&names), ["cache", "docs"]);
    }

    #[test]
    fn a_name_settled_is_what_the_file_system_has_there() {
        let (mut names, docs, cache) = home();
        // Made: a file, a directory walked as the one it is.
        assert_eq!(
            settled(&mut names, docs, b"a.txt", Some(Present::File)),
            After::default()
        );
        let made = settled(
            &mut names,
            docs,
            b"d",
            Some(Present::Directory(Some(handle(5)))),
        );
        let d = names.child(docs, b"d").expect("held");
        assert_eq!(made.walks, [(d, Some(handle(5)))]);
        // Held as what it is: nothing; a directory known by its handle too.
        assert_eq!(
            settled(&mut names, docs, b"a.txt", Some(Present::File)),
            After::default()
        );
        names.set_handle(d, handle(5));
        assert_eq!(
            settled(
                &mut names,
                docs,
                b"d",
                Some(Present::Directory(Some(handle(5))))
            ),
            After::default()
        );
        // Another directory, or one whose handle could not be had: walked.
        assert_eq!(
            settled(
                &mut names,
                docs,
                b"d",
                Some(Present::Directory(Some(handle(6))))
            )
            .walks,
            [(d, Some(handle(6)))]
        );
        assert_eq!(
            settled(&mut names, docs, b"d", Some(Present::Directory(None))).walks,
            [(d, None)]
        );
        // Another kind: made that kind.
        assert_eq!(
            settled(&mut names, docs, b"d", Some(Present::File)),
            After::default()
        );
        assert_eq!(names.kind(d), Some(Kind::File));
        // A name left out, held closed: nothing to walk, whatever its
        // handle.
        let made = settled(&mut names, docs, b".git", Some(Present::Directory(None)));
        assert_eq!(made, After::default());
        let git = names.child(docs, b".git").expect("held");
        assert_eq!(names.kind(git), Some(Kind::Closed));
        assert_eq!(
            settled(
                &mut names,
                docs,
                b".git",
                Some(Present::Directory(Some(handle(7))))
            ),
            After::default()
        );
        assert!(names.remove(docs, b".git"));
        let again = settled(&mut names, docs, b"a.txt", Some(Present::Directory(None)));
        assert_eq!(
            again.walks,
            [(names.child(docs, b"a.txt").expect("held"), None)]
        );
        // Not there: removed; a closed directory's tag gone walks it.
        assert_eq!(settled(&mut names, docs, b"a.txt", None), After::default());
        assert_eq!(
            settled(&mut names, cache, b"CACHEDIR.TAG", None).walks,
            [(cache, None)]
        );
        assert_eq!(held(&names), ["cache", "docs", "docs/d"]);
    }

    #[test]
    fn events_lost_ask_for_the_whole_home_walked_again() {
        let (mut names, ..) = home();
        let lost = Event {
            mask: EventFlags::Q_OVERFLOW,
            process: None,
            identifiers: Vec::new(),
        };
        assert_eq!(
            applied(&mut names, &lost),
            After {
                rescan: true,
                ..After::default()
            }
        );
    }

    /// The events applied one after another, as `applied` applies each,
    /// ending at lost events.
    fn one_by_one(names: &mut Names, events: &[Event]) -> After {
        let mut after = After::default();
        for event in events {
            let one = applied(names, event);
            if one.rescan {
                after.rescan = true;
                return after;
            }
            after.walks.extend(one.walks);
            after.touched.extend(one.touched);
        }
        after
    }

    /// Requirement: the names consecutive removals take from one directory
    /// are taken out together, and the index is then as each event applied
    /// alone leaves it -- a run broken by another directory, by another
    /// kind of change, by a directory it removed whose names are told
    /// next, by a closed directory's tag, and by lost events (review of
    /// M22.48, finding 4). Technique: equivalence, scenario by scenario.
    /// Oracle: `applied` one event after another.
    #[test]
    fn removals_applied_together_leave_what_each_applied_alone_leaves() {
        let delete = EventFlags::DELETE;
        let lost = Event {
            mask: EventFlags::Q_OVERFLOW,
            process: None,
            identifiers: Vec::new(),
        };
        let scenarios: Vec<Vec<Event>> = vec![
            // A run in docs, broken by the home, then docs again.
            vec![
                entry(delete, 2, "a", 9),
                entry(delete, 2, "b", 9),
                entry(delete, 1, "top", 9),
                entry(delete, 2, "c", 9),
                entry(delete, 2, "a", 9),
            ],
            // A directory removed, then what was in it.
            vec![
                entry(delete | EventFlags::ONDIR, 2, "sub", 4),
                entry(delete, 4, "deep", 9),
                entry(delete, 2, "d", 9),
            ],
            // A run broken by a name made, and by a rename.
            vec![
                entry(delete, 2, "a", 9),
                entry(EventFlags::CREATE, 2, "new", 9),
                entry(delete, 2, "b", 9),
                rename(EventFlags::empty(), (2, "c"), (1, "c"), 9),
                entry(delete, 2, "d", 9),
            ],
            // A closed directory's tag among its other names.
            vec![
                entry(delete, 3, "x", 9),
                entry(delete, 3, "CACHEDIR.TAG", 9),
                entry(delete, 2, "a", 9),
            ],
            // Lost events end it, what came before applied.
            vec![
                entry(delete, 2, "a", 9),
                entry(delete, 2, "b", 9),
                lost,
                entry(delete, 2, "c", 9),
            ],
        ];
        let filled = || {
            let (mut names, docs, _) = home();
            for name in ["a", "b", "c", "d"] {
                names.insert(docs, name.as_bytes(), Kind::File);
            }
            names.insert(ROOT, b"top", Kind::File);
            let sub = names.insert(docs, b"sub", Kind::Directory).expect("held");
            names.set_handle(sub, handle(4));
            names.insert(sub, b"deep", Kind::File);
            names
        };
        for events in &scenarios {
            let (mut together, mut alone) = (filled(), filled());
            assert_eq!(
                applied_all(&mut together, events),
                one_by_one(&mut alone, events),
                "{events:?}"
            );
            assert_eq!(held(&together), held(&alone), "{events:?}");
        }
        // What each left, said once.
        let mut names = filled();
        let after = applied_all(&mut names, &scenarios[3]);
        assert_eq!(
            after.walks,
            [(names.child(ROOT, b"cache").expect("held"), None)]
        );
        let mut names = filled();
        assert!(applied_all(&mut names, &scenarios[4]).rescan);
        assert_eq!(
            held(&names),
            [
                "cache",
                "docs",
                "docs/c",
                "docs/d",
                "docs/sub",
                "docs/sub/deep",
                "top"
            ]
        );
    }
}
