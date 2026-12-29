// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-page-actions.c`, `src/editor-window-actions.c`;
//! ported to Rust as one group of the page's own, which the window inserts for its visible
//! page.
//!
//! The page's actions (GNOME Text Editor's
//! `src/editor-page-actions.c`, and the `page.*` actions upstream's window
//! installs for its visible page, `src/editor-window-actions.c`). Every
//! `page.*` action is in one group of the page's own, which the page
//! inserts into itself under [`GROUP`] and the window inserts the visible
//! page's into itself (`Window::visible_page_changed`): an action from
//! inside a page acts on that page, one from the window's header bar, menu
//! or keys on the page shown, and with no page shown there is none. The
//! window's own class action of the same prefix
//! (`page.move-to-new-window`) is found first, GTK matching a class
//! action's whole name before a group's prefix. The
//! search bar's moves are the page's class actions. Each action's keys are
//! in `src/keys.rs`, the one table (R7.3).

use glib::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use super::Page;
use crate::consent;
use crate::keys;

/// The prefix the page's actions are inserted under: `page.save`.
pub const GROUP: &str = "page";

/// The page's actions that read the document, which a busy document
/// refuses: they are enabled only while it is idle (`Page::update_actions`).
pub const READS: [&str; 4] = ["reopen-with-encoding", "discard-changes", "reload", "retry"];

/// The page's other actions that a busy document refuses: they write it, or
/// print it while it changes.
const WRITES: [&str; 3] = ["save", "save-as", "print"];

/// An action of the page's group: its name, and what it does to the page.
type Action = (&'static str, fn(&Page));

/// Every action of the page's group.
const ACTIONS: [Action; 17] = [
    ("save", |page| {
        spawn(page, |page| async move {
            page.save().await;
        });
    }),
    ("save-as", |page| {
        spawn(page, |page| async move {
            page.save_as().await;
        });
    }),
    ("print", |page| {
        spawn(page, |page| async move {
            page.print().await;
        });
    }),
    ("copy-all", Page::copy_all),
    ("begin-search", |page| page.begin_search(false)),
    ("begin-replace", |page| page.begin_search(true)),
    ("show-goto-line", Page::show_go_to_line),
    ("goto-line", Page::go_to_line),
    ("change-language", change_language),
    ("reopen-with-encoding", |page| {
        crate::encoding_dialog::choose(page, &page.document());
    }),
    ("discard-changes", |page| {
        spawn(page, |page| async move {
            page.discard_changes().await;
        });
    }),
    ("reload", |page| {
        spawn(page, |page| async move {
            page.reload().await;
        });
    }),
    ("retry", |page| {
        spawn(page, |page| async move {
            let document = page.document();
            // A read again sets aside what was typed since the read failed:
            // asked first where something was (R23.8).
            if let Some(consent) = consent::ask(&page, &document, consent::DISCARD).await {
                let _ = document.load(consent, None).await;
            }
        });
    }),
    ("dismiss-info", Page::dismiss_info),
    ("zoom-in", |page| page.view().zoom_in()),
    ("zoom-out", |page| page.view().zoom_out()),
    ("zoom-one", |page| page.view().zoom_one()),
];

/// The page's own actions: their group, and each by its name.
#[derive(Debug)]
pub(super) struct Actions {
    /// Every `page.*` action of the page.
    pub(super) group: gio::SimpleActionGroup,
    /// The same actions, each with its name, for enabling them.
    pub(super) named: Vec<(&'static str, gio::SimpleAction)>,
}

/// What the page's actions are enabled by (upstream's
/// `_editor_window_actions_update`).
#[derive(Debug, Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "six conditions independent of each other, each enabling actions of its own"
)]
pub(super) struct Conditions {
    /// No read or save of the document runs.
    pub(super) idle: bool,
    /// The document's file changed elsewhere, or its text is modified and
    /// is no draft: there are changes to discard.
    pub(super) discardable: bool,
    /// The view is zoomed: its font scale is not its default.
    pub(super) zoomed: bool,
    /// The document has a file, which it can be read again from.
    pub(super) has_file: bool,
    /// The last read failed (`Document::read_failed`): the bar with Retry
    /// shows.
    pub(super) failed: bool,
    /// The file changed elsewhere: the bar with Discard Changes and Reload
    /// shows.
    pub(super) changed: bool,
}

/// Whether the action named `name` is enabled under `conditions`: those
/// that read or write the document only while it is idle, Discard Changes
/// only while there are changes to discard, Reopen With Encoding only for
/// a document with a file, Retry and Reload only while their bar shows,
/// Reset Zoom only while zoomed.
pub(super) fn enabled(name: &str, conditions: Conditions) -> bool {
    match name {
        "discard-changes" => conditions.idle && conditions.discardable,
        "reopen-with-encoding" => conditions.idle && conditions.has_file,
        // Each reads the file again, setting the text aside: only from the
        // bar that offers it (the review's finding 4).
        "retry" => conditions.idle && conditions.failed,
        "reload" => conditions.idle && conditions.changed,
        "zoom-one" => conditions.zoomed,
        _ => conditions.idle || !(WRITES.contains(&name) || READS.contains(&name)),
    }
}

/// The actions of `page`, each holding it weakly: the group is the page's
/// own, and a window holds it only while it shows the page.
pub(super) fn made(page: &Page) -> Actions {
    let group = gio::SimpleActionGroup::new();
    let mut named = Vec::new();
    for (name, act) in ACTIONS {
        let action = gio::SimpleAction::new(name, None);
        action.connect_activate(glib::clone!(
            #[weak]
            page,
            move |_, _| act(&page)
        ));
        group.add_action(&action);
        named.push((name, action));
    }
    Actions { group, named }
}

/// Installs the page's class actions, the search bar's moves, and the keys
/// `src/keys.rs` gives the page's own scope, on the page's class.
pub(super) fn install(class: &mut <super::imp::Page as ObjectSubclass>::Class) {
    class.install_action("search.hide", None, |page, _, _| page.hide_search());
    class.install_action(
        "search.move-next",
        Some(glib::VariantTy::BOOLEAN),
        |page, _, hide| {
            page.move_search(true, hide.and_then(bool::from_variant).unwrap_or(false));
        },
    );
    class.install_action(
        "search.move-previous",
        Some(glib::VariantTy::BOOLEAN),
        |page, _, hide| {
            page.move_search(false, hide.and_then(bool::from_variant).unwrap_or(false));
        },
    );
    for shortcut in keys::shortcuts(keys::rows(keys::PAGE)) {
        class.add_shortcut(&shortcut);
    }
}

/// Asks the document's language; the choice counts among the session's
/// frequent ones.
fn change_language(page: &Page) {
    let recent = page
        .session()
        .map_or_else(Vec::new, |session| session.frequent_languages());
    let weak = page.downgrade();
    crate::language_dialog::choose(page, &page.document(), &recent, move |_| {
        if let Some(session) = weak.upgrade().and_then(|page| page.session()) {
            session.language_chosen();
        }
    });
}

/// Runs `work` on the page's main loop, the page held until it ends.
fn spawn<F, W>(page: &Page, work: W)
where
    W: FnOnce(Page) -> F,
    F: std::future::Future<Output = ()> + 'static,
{
    glib::spawn_future_local(work(page.clone()));
}
