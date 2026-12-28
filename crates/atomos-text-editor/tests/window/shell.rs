// SPDX-License-Identifier: GPL-3.0-or-later

//! The shell around the documents: the window's actions on its pages and
//! tabs, fullscreen, the properties in both layouts, files dropped and
//! chosen, the questions before modified documents close, the logout held
//! off while they are modified; the application's actions and what it is
//! handed; the printing scheme's directory and the font; the status bar; and the
//! program run as a person runs it, its first launch serving the later
//! ones.

use std::cell::RefCell;
use std::collections::HashMap;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::os::unix::process::ExitStatusExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;

use adw::prelude::*;
use atomos_activation::Request;
use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::motion::Transition;
use atomos_desktop_kit::program;
use atomos_desktop_kit::utility_pane::{Presentation, UtilityPane};
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::session::{Answer, Inhibition, Request as SessionRequest, Services};
use atomos_desktop_testkit::wait::completed;
use atomos_desktop_testkit::{accessibility, activation, picture};
use atomos_gettext::Message;
use atomos_testkit::run::{self, Run};
use atomos_testkit::timeout::Timeout;
use atomos_text_editor::document::Document;
use atomos_text_editor::keys;
use atomos_text_editor::messages::{self, DELETE_DRAFT_FROM_LIST, REMOVE_FROM_LIST, translated};
use atomos_text_editor::open_popover::OpenPopover;
use atomos_text_editor::page::Page;
use atomos_text_editor::recent::Recent;
use atomos_text_editor::recent_row::RecentRow;
use atomos_text_editor::save_changes;
use atomos_text_editor::settings::SCHEMA;
use atomos_text_editor::statusbar::Statusbar;
use atomos_text_editor::window::{ADMINISTRATOR_ICON, MODIFIED_ICON, Window};
use atomos_text_editor::{application, style};
use atomos_text_editor_model::session as model;

use super::announcement::{Announcements, HeldHello};
use super::{
    activate, closed_all, descendants, draft_at, draft_held, draft_string, drafts_of, drained,
    fresh_settings, half_read, opened, page, registered, said, scratch, seeded, session, text_of,
    until, until_within, window, windows,
};

/// The tests of this part.
pub(super) fn shell_tests() -> Vec<Test> {
    vec![
        Test::new("pages_close_one_by_one_and_then_the_window", close_in_turn),
        Test::new(
            "the_last_page_closed_crossfades_to_the_empty_page",
            empty_crossfaded,
        ),
        Test::new("the_other_pages_close_and_the_visible_stays", close_others),
        Test::new(
            "the_page_actions_of_a_window_without_pages_do_nothing",
            pageless_actions,
        ),
        Test::new(
            "the_page_actions_of_a_window_are_its_visible_page_s",
            visible_page_actions,
        ),
        Test::new(
            "discard_changes_and_reset_zoom_are_offered_as_upstream_offers_them",
            offered_as_upstream,
        ),
        Test::new(
            "a_key_or_an_action_gtk_cannot_read_makes_no_shortcut",
            unreadable_keys,
        ),
        Test::new("a_page_moves_into_a_new_window", moved),
        Test::new(
            "a_tab_that_holds_no_page_closes_without_asking",
            foreign_tab,
        ),
        Test::new(
            "a_page_kept_after_its_tab_closed_still_titles_itself",
            gone_window_lets_go,
        ),
        Test::new(
            "fullscreen_hides_the_bars_until_the_pointer_comes",
            fullscreen,
        ),
        Test::new("the_narrow_layout_shows_the_properties_in_a_sheet", narrow),
        Test::new(
            "the_open_popover_and_the_menu_open_by_their_actions",
            popovers,
        ),
        Test::new(
            "f10_opens_the_primary_menu_over_the_document_and_the_overview",
            main_menu_key,
        ),
        Test::new("dropped_files_open_in_the_window", dropped),
    ]
    .into_iter()
    .chain(closing_tests())
    .chain(drafts_tests())
    .chain([
        Test::new("a_destroyed_window_frees_its_pages_and_documents", freed),
        Test::new(
            "a_window_outside_any_session_does_what_needs_none",
            sessionless,
        ),
        Test::new("the_logout_is_held_off_while_a_page_is_modified", inhibited),
        Test::new("the_file_dialog_opens_the_chosen_file", file_dialog),
        Test::new(
            "a_file_reached_as_the_administrator_is_marked",
            administrator_marked,
        ),
        Test::new("the_application_opens_what_it_is_handed", handed),
        Test::new(
            "a_recent_document_is_forgotten_and_the_history_cleared",
            forgotten_and_cleared,
        ),
        Test::new(
            "refused_translations_leave_the_messages_english",
            untranslated_stays_english,
        ),
        Test::new(
            "the_status_bar_counts_lines_and_lets_a_gone_page_go",
            statusbar,
        ),
        Test::new("the_font_follows_the_desktop_s_and_else_the_fallback", font),
        Test::new("the_command_line_lists_its_options", help),
        Test::new("the_program_without_its_schema_says_so", without_schema),
        Test::new(
            "the_first_launch_serves_the_later_ones_and_keeps_the_session",
            served,
        ),
        Test::new("a_standalone_process_keeps_no_session", standalone),
        Test::new(
            "the_program_started_by_the_bus_shows_the_one_window_asked",
            started_by_the_bus,
        ),
        Test::new(
            "a_process_is_called_only_once_its_connection_has_started",
            called_once_started,
        ),
    ])
    .collect()
}

/// The tests of the program's place for drafts and of its drafts outliving
/// it.
fn drafts_tests() -> Vec<Test> {
    vec![
        Test::new(
            "the_program_without_a_place_for_drafts_says_so",
            without_state_directory,
        ),
        Test::new(
            "a_program_killed_restores_its_drafts_when_started_again",
            killed,
        ),
    ]
}

/// The tests of the questions before modified pages close, and of where a
/// draft saved on closing goes; and of what the tabs and their info bars
/// tell.
fn closing_tests() -> Vec<Test> {
    vec![
        Test::new("a_modified_page_asks_before_its_tab_closes", tab_asks),
        Test::new(
            "pages_edited_while_the_window_saves_before_closing_are_asked_about_again",
            edited_while_closing,
        ),
        Test::new(
            "a_tab_edited_once_its_save_wrote_stays_open",
            tab_edited_while_closing,
        ),
        Test::new(
            "a_close_requested_while_the_window_saves_asks_nothing",
            closed_again_while_saving,
        ),
        Test::new(
            "a_tab_marks_its_page_modified_until_it_is_saved",
            tab_marked_until_saved,
        ),
        Test::new(
            "a_window_destroyed_while_a_tab_asks_is_freed_with_its_page",
            destroyed_while_asking,
        ),
        Test::new(
            "the_answer_for_a_tab_gone_while_it_asked_closes_nothing_else",
            gone_while_asking,
        ),
        Test::new(
            "a_window_destroyed_while_it_asks_before_closing_is_freed_with_its_page",
            window_destroyed_while_asking,
        ),
        Test::new(
            "a_window_destroyed_as_its_question_is_answered_drops_nothing",
            window_destroyed_as_answered,
        ),
        Test::new(
            "a_window_with_modified_pages_asks_before_it_closes",
            window_asks,
        ),
        Test::new(
            "an_unchecked_page_keeps_its_changes_while_a_checked_save_fails",
            unchecked_kept_while_save_fails,
        ),
        Test::new("a_window_whose_save_fails_stays_open", save_fails),
        Test::new(
            "a_draft_saved_on_closing_takes_a_free_name_in_the_documents_folder",
            draft_saved_on_closing,
        ),
        Test::new(
            "a_draft_whose_name_is_too_long_for_a_file_is_not_saved_on_closing",
            draft_name_too_long,
        ),
        Test::new(
            "a_draft_s_name_is_reserved_before_its_save_and_let_go_unless_saved_to",
            reserved_names,
        ),
        Test::new(
            "another_program_s_file_in_a_reservation_s_place_stays",
            reservation_replaced,
        ),
        Test::new(
            "the_info_bar_s_close_buttons_are_named_beyond_their_tooltip",
            info_bar_named,
        ),
        Test::new(
            "a_tab_s_tooltip_shows_a_name_of_markup_characters_as_it_is",
            tooltips_escaped,
        ),
    ]
}

/// The widgets of type `T` under `root`.
fn all<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>) -> Vec<T> {
    descendants(root.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<T>().ok())
        .collect()
}

/// The first widget of type `T` under `root`.
fn first_named<T: IsA<gtk::Widget>>(root: &impl IsA<gtk::Widget>, what: &str) -> T {
    all::<T>(root)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("no {what}"))
}

/// Unchecks the check of the alert of `heading`'s row whose title is
/// `title`, then answers Save as a person does, holding nothing of the
/// alert meanwhile, and the alert lets its rows go as it answers, as an
/// alert freed on its closing does: what its checks said must be taken as
/// the person answers, not read from them after.
fn save_unchecking(heading: Message, title: &str) {
    let dialog = alert_headed(heading);
    let row = all::<adw::ActionRow>(&dialog)
        .into_iter()
        .find(|row| row.title() == title)
        .unwrap_or_else(|| panic!("{title} is not listed"));
    first_named::<gtk::CheckButton>(&row, "check of the row").set_active(false);
    let check = first_named::<gtk::CheckButton>(&row, "check of the row").downgrade();
    dialog.connect_response(None, |dialog, _| {
        dialog.set_extra_child(None::<&gtk::Widget>);
    });
    let save = translated(messages::SAVE.message());
    let button = all::<gtk::Button>(&dialog)
        .into_iter()
        .find(|button| button.label().as_deref() == Some(save.as_str()))
        .unwrap_or_else(|| panic!("no button {save}"));
    let closed = dialog.downgrade();
    drop((row, dialog));
    button.emit_clicked();
    drop(button);
    assert!(check.upgrade().is_none(), "the alert holds its rows");
    until("the alert closed", || {
        closed
            .upgrade()
            .is_none_or(|dialog| dialog.parent().is_none())
    });
}

/// The alert dialog of `heading` shown anywhere, once it is shown.
fn alert_headed(heading: Message) -> adw::AlertDialog {
    alert_saying(&translated(heading))
}

/// The alert dialog shown whose heading is `heading`, once one is.
fn alert_saying(heading: &str) -> adw::AlertDialog {
    let shown = || {
        gtk::Window::list_toplevels()
            .into_iter()
            .filter(WidgetExt::is_visible)
            .flat_map(|window| all::<adw::AlertDialog>(&window))
            .find(|dialog| dialog.heading().as_deref() == Some(heading))
    };
    until("an alert", || shown().is_some());
    shown().unwrap_or_else(|| panic!("no alert"))
}

/// Answers an alert dialog as a person does, by its button `label`, which
/// a person can press only where it takes input.
fn respond_with(dialog: &adw::AlertDialog, label: Label) {
    let label = translated(label.message());
    let button = all::<gtk::Button>(dialog)
        .into_iter()
        .find(|button| button.label().as_deref() == Some(label.as_str()))
        .unwrap_or_else(|| panic!("no button {label}"));
    assert!(button.is_sensitive(), "{label} cannot be pressed");
    button.emit_clicked();
    until("the alert closing", || dialog.parent().is_none());
}

/// Whether the session lists `key` among its recent documents.
fn key_listed(key: &str) -> bool {
    let recents = session().recents();
    (0..recents.n_items())
        .filter_map(|index| recents.item(index))
        .any(|item| item.property::<String>("key") == key)
}

/// The tab view's drop target of the window.
fn drop_target(window: &Window) -> gtk::DropTarget {
    let controllers = window.tab_view().observe_controllers();
    (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .find_map(|controller| controller.downcast::<gtk::DropTarget>().ok())
        .unwrap_or_else(|| panic!("the tab view takes no drop"))
}

/// Whether `target` takes `value` dropped on it, as GTK hands a drop over.
fn dropped_on(target: &gtk::DropTarget, value: glib::Value) -> bool {
    target.emit_by_name::<bool>("drop", &[&glib::BoxedValue(value), &0.0_f64, &0.0_f64])
}

/// The pointer's watches of `widget`.
fn motions(widget: &impl IsA<gtk::Widget>) -> Vec<gtk::EventControllerMotion> {
    let controllers = widget.observe_controllers();
    (0..controllers.n_items())
        .filter_map(|index| controllers.item(index))
        .filter_map(|controller| controller.downcast::<gtk::EventControllerMotion>().ok())
        .collect()
}

/// The pointer moved to `y` over the window's watch.
fn pointer_at(motion: &gtk::EventControllerMotion, y: f64) {
    motion.emit_by_name::<()>("motion", &[&100.0_f64, &y]);
    drained();
}

/// Pages 1 and 2 close one by one, the window staying; with none left,
/// the same action closes the window, which leaves the session.
fn close_in_turn() {
    let window = window();
    windows().new_draft(&window);
    drained();
    assert_eq!(window.pages().len(), 2);
    activate(&window, "win.close-page-or-window");
    until("one page closing", || window.pages().len() == 1);
    activate(&window, "win.close-page-or-window");
    until("the last page closing", || window.pages().is_empty());
    assert!(windows().list().contains(&window));
    activate(&window, "win.close-page-or-window");
    until("the window closing", || !windows().list().contains(&window));
    assert!(!window.is_visible());
}

/// The window's content is the kit's crossfade between its pages and the
/// empty page: closing the last page shows the empty page, and a new
/// draft the pages again.
fn empty_crossfaded() {
    let window = window();
    let stack = all::<adw::ViewStack>(&window)
        .into_iter()
        .find(|stack| {
            stack.child_by_name("pages").is_some() && stack.child_by_name("empty").is_some()
        })
        .unwrap_or_else(|| panic!("the window has no stack of its pages"));
    assert_eq!(
        Transition::of(stack.upcast_ref()),
        Some(Transition::Content)
    );
    assert_eq!(stack.visible_child_name().as_deref(), Some("pages"));
    activate(&window, "win.close-current-page");
    until("the last page closing", || window.pages().is_empty());
    assert_eq!(stack.visible_child_name().as_deref(), Some("empty"));
    windows().new_draft(&window);
    drained();
    assert_eq!(stack.visible_child_name().as_deref(), Some("pages"));
    window.destroy();
}

/// A window whose last page closed acts on no page: its tab actions,
/// asked all the same, close, move and make nothing, and the window stays;
/// a page's own actions are not there at all, and the window's controls
/// for them are not offered.
fn pageless_actions() {
    let window = window();
    activate(&window, "win.close-current-page");
    until("the page closing", || window.pages().is_empty());
    let open = windows().list();
    for action in [
        "win.close-current-page",
        "win.close-other-pages",
        "page.move-to-new-window",
    ] {
        activate(&window, action);
        assert!(window.pages().is_empty(), "{action} made a page");
        assert_eq!(windows().list(), open, "{action} made or closed a window");
    }
    for action in [
        "page.save",
        "page.print",
        "page.zoom-in",
        "page.change-language",
    ] {
        assert!(
            WidgetExt::activate_action(&window, action, None).is_err(),
            "{action} is there without a page"
        );
    }
    for action in ["page.zoom-in", "page.zoom-one", "page.change-language"] {
        assert!(
            !window_button(&window, action).is_sensitive(),
            "{action} is offered without a page"
        );
    }
    let (holder, saving) = window_probe(&window, "page.save");
    assert!(
        !saving.is_sensitive(),
        "page.save is offered without a page"
    );
    holder.unparent();
    window.destroy();
}

/// The button of `window`, outside its pages, that activates `action`.
fn window_button(window: &Window, action: &str) -> gtk::Widget {
    descendants(window.upcast_ref())
        .into_iter()
        .find(|widget| {
            widget.ancestor(Page::static_type()).is_none()
                && widget
                    .clone()
                    .downcast::<gtk::Actionable>()
                    .is_ok_and(|actionable| actionable.action_name().as_deref() == Some(action))
        })
        .unwrap_or_else(|| panic!("the window has no button for {action}"))
}

/// A button of the test's own that activates `action` from `window`
/// itself, outside its pages, as its menu's items do: in a popover the
/// window holds, never shown, which the caller unparents.
fn window_probe(window: &Window, action: &str) -> (gtk::Popover, gtk::Button) {
    let button = gtk::Button::new();
    button.set_action_name(Some(action));
    let holder = gtk::Popover::new();
    holder.set_child(Some(&button));
    holder.set_parent(window);
    drained();
    (holder, button)
}

/// The window's `page.*` actions are its visible page's own: asked of the
/// window they act on the page shown, whichever it is, and a busy page's
/// save is not offered to the window's controls until the page is idle
/// again.
fn visible_page_actions() {
    let window = window();
    let first = page(&window);
    windows().new_draft(&window);
    drained();
    let second = page(&window);
    assert_ne!(first, second);
    let scales = || {
        (
            first.view().property::<i32>("font-scale"),
            second.view().property::<i32>("font-scale"),
        )
    };
    assert_eq!(scales(), (0, 0));
    activate(&window, "page.zoom-in");
    assert_eq!(scales(), (0, 1), "the page shown was not zoomed");
    window.raise(&first);
    drained();
    activate(&window, "page.zoom-in");
    assert_eq!(scales(), (1, 1), "the page shown was not zoomed");
    let (holder, saving) = window_probe(&window, "page.save");
    assert!(saving.is_sensitive());
    let document = first.document();
    let writer = half_read(&document);
    assert!(!saving.is_sensitive(), "a busy page's save is offered");
    drop(writer);
    until("the read ended", || !document.busy());
    assert!(saving.is_sensitive());
    holder.unparent();
    document.set_modified(false);
    window.destroy();
}

/// Discard Changes and Reset Zoom are offered as upstream offers them
/// (`_editor_window_actions_update`): Discard Changes for a file's changes
/// and for a file changed elsewhere, never for a draft's, which has nothing
/// to go back to, nor while the document is read; Reset Zoom only while
/// the view is zoomed.
fn offered_as_upstream() {
    let scratch = scratch();
    let window = window();
    let draft = page(&window);
    let (discard_holder, discarding) = window_probe(&window, "page.discard-changes");
    let (zoom_holder, unzooming) = window_probe(&window, "page.zoom-one");
    draft.document().insert_at_cursor("scrap paper");
    drained();
    assert!(draft.document().is_modified() && draft.document().is_draft());
    assert!(
        !discarding.is_sensitive(),
        "a draft's changes are offered for discarding"
    );
    assert!(
        !unzooming.is_sensitive(),
        "an unzoomed view offers its reset"
    );
    activate(&window, "page.zoom-in");
    assert!(
        unzooming.is_sensitive(),
        "a zoomed view's reset is not offered"
    );
    activate(&window, "page.zoom-one");
    assert_eq!(draft.view().property::<i32>("font-scale"), 0);
    assert!(!unzooming.is_sensitive(), "a reset view offers its reset");
    let (kept, _) = opened(&window, scratch.path(), "kept.txt", b"on disk\n");
    let document = kept.document();
    assert!(
        !discarding.is_sensitive(),
        "a file without changes offers to discard"
    );
    document.insert_at_cursor("more ");
    drained();
    assert!(
        discarding.is_sensitive(),
        "a file's changes are not offered for discarding"
    );
    let writer = half_read(&document);
    assert!(
        !discarding.is_sensitive(),
        "a file's changes are offered for discarding while it is read"
    );
    drop(writer);
    until("the read ended", || !document.busy());
    document.set_modified(false);
    assert!(!discarding.is_sensitive(), "a saved file offers to discard");
    document.set_externally_modified(true);
    assert!(
        discarding.is_sensitive(),
        "a file changed elsewhere is not offered for discarding"
    );
    document.set_externally_modified(false);
    discard_holder.unparent();
    zoom_holder.unparent();
    draft.document().set_modified(false);
    window.destroy();
}

/// The shortcuts of a key table leave out a key GTK does not read and an
/// action whose name it does not; each other key triggers its action with
/// the action's target.
fn unreadable_keys() {
    const TABLE: [(&str, &[&str]); 2] = [
        ("search.move-next(false)", &["<Control>g", "not a key"]),
        ("search.move-next(", &["<Control>h"]),
    ];
    registered();
    let made = keys::shortcuts(TABLE);
    assert_eq!(made.len(), 1, "an unreadable key or action made a shortcut");
    let shortcut = &made[0];
    let trigger = shortcut
        .trigger()
        .and_downcast::<gtk::KeyvalTrigger>()
        .unwrap_or_else(|| panic!("the shortcut has no key"));
    assert_eq!(
        (trigger.keyval(), trigger.modifiers()),
        (gtk::gdk::Key::g, gtk::gdk::ModifierType::CONTROL_MASK)
    );
    assert_eq!(
        shortcut
            .action()
            .and_downcast::<gtk::NamedAction>()
            .map(|action| action.action_name().to_string()),
        Some("search.move-next".to_owned())
    );
    assert_eq!(shortcut.arguments(), Some(false.to_variant()));
}

/// Closing the other pages leaves the visible one alone; a changed one
/// asks first.
fn close_others() {
    let window = window();
    let kept = page(&window);
    windows().new_draft(&window);
    drained();
    let changed = page(&window);
    changed.document().insert_at_cursor("changed words");
    windows().new_draft(&window);
    drained();
    assert_eq!(window.pages().len(), 3);
    window.raise(&kept);
    drained();
    activate(&window, "win.close-other-pages");
    // The changed page asks, as it would closed alone.
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::DISCARD);
    until("the other pages closing", || window.pages().len() == 1);
    assert!(!changed.document().is_modified());
    assert_eq!(window.pages(), vec![kept.clone()]);
    assert_eq!(window.visible_page(), Some(kept));
    window.destroy();
}

/// A page moves into a new window, which joins the session.
fn moved() {
    let window = window();
    let first = page(&window);
    windows().new_draft(&window);
    drained();
    let second = page(&window);
    assert_eq!(window.pages(), vec![first.clone(), second.clone()]);
    activate(&window, "page.move-to-new-window");
    let holding = || {
        windows()
            .list()
            .into_iter()
            .find(|known| *known != window && known.pages().contains(&second))
    };
    until("the page in a new window of the session", || {
        holding().is_some()
    });
    let other = holding().unwrap_or_else(|| panic!("the page's window is not the session's"));
    assert_eq!(other.pages(), vec![second.clone()]);
    assert_eq!(other.visible_page(), Some(second));
    assert_eq!(window.pages(), vec![first]);
    closed_all();
}

/// A tab of a widget that is no page shows no page and closes at once.
fn foreign_tab() {
    let window = window();
    let tab = window
        .tab_view()
        .append(&gtk::Label::new(Some("not a page")));
    window.tab_view().set_selected_page(&tab);
    drained();
    assert_eq!(window.tab_view().n_pages(), 2);
    assert!(
        window.visible_page().is_none(),
        "a foreign tab shows a page"
    );
    assert_eq!(
        window.title().map(|title| title.to_string()),
        Some(translated(messages::TEXT_EDITOR))
    );
    window.tab_view().close_page(&tab);
    until("the foreign tab closing", || {
        window.tab_view().n_pages() == 1
    });
    assert!(window.visible_page().is_some());
    window.destroy();
}

/// A page held after its tab closed and went still takes its title from
/// its text.
fn gone_window_lets_go() {
    let scratch = scratch();
    let window = window();
    let held = Page::new(&Document::new(scratch.path()), &fresh_settings());
    window.add_page(&held, true);
    drained();
    let tab = window.tab_view().page(&held).downgrade();
    if let Some(shown) = tab.upgrade() {
        window.tab_view().close_page(&shown);
    }
    until("the tab closing", || window.pages().len() == 1);
    until("the tab gone", || tab.upgrade().is_none());
    held.document().insert_at_cursor("Afterwards");
    drained();
    assert_eq!(held.title(), "Afterwards");
    held.document().set_modified(false);
    window.destroy();
}

/// The top bars of the window: those over the header bar.
fn top_bars(window: &Window) -> Vec<adw::ToolbarView> {
    all::<adw::ToolbarView>(window)
        .into_iter()
        .filter(|bar| !all::<adw::HeaderBar>(bar).is_empty())
        // The tab overview's own bar is the overview's, shown only with it,
        // and a utility pane's sheet has a header of its own.
        .filter(|bar| bar.ancestor(adw::ToastOverlay::static_type()).is_some())
        .filter(|bar| bar.ancestor(UtilityPane::static_type()).is_none())
        .collect()
}

/// In fullscreen the bars hide and the button that leaves it shows; the
/// pointer at the top reveals the bars, and a second after it left them
/// they hide again. Outside fullscreen the pointer changes nothing.
fn fullscreen() {
    let window = window();
    let before = motions(&window);
    let restore = all::<gtk::Button>(&window)
        .into_iter()
        .find(|button| button.action_name().as_deref() == Some("win.unfullscreen"))
        .unwrap_or_else(|| panic!("no button leaves fullscreen"));
    assert!(!restore.is_visible());
    activate(&window, "win.fullscreen");
    until("fullscreen", || window.is_fullscreen());
    assert!(restore.is_visible());
    let bars = top_bars(&window);
    assert!(!bars.is_empty(), "no bars over the header bar");
    let revealed = || bars.iter().all(adw::ToolbarView::reveals_top_bars);
    let hidden = || bars.iter().all(|bar| !bar.reveals_top_bars());
    assert!(hidden(), "the bars stay in fullscreen");
    let motion = motions(&window)
        .into_iter()
        .find(|motion| !before.contains(motion))
        .unwrap_or_else(|| panic!("fullscreen watches no pointer"));
    assert_eq!(motion.propagation_phase(), gtk::PropagationPhase::Capture);
    pointer_at(&motion, 2.0);
    assert!(revealed(), "the pointer at the top reveals no bars");
    pointer_at(&motion, 20.0);
    assert!(revealed(), "the bars hide under the pointer");
    pointer_at(&motion, 500.0);
    pointer_at(&motion, 500.0);
    assert!(revealed(), "the bars hide at once");
    until("the bars hiding", hidden);
    activate(&window, "win.toggle-fullscreen");
    until("leaving fullscreen", || !window.is_fullscreen());
    assert!(!restore.is_visible());
    assert!(revealed());
    assert_eq!(motion.propagation_phase(), gtk::PropagationPhase::None);
    pointer_at(&motion, 500.0);
    assert!(revealed(), "the pointer hid the bars outside fullscreen");
    activate(&window, "win.toggle-fullscreen");
    until("fullscreen again", || window.is_fullscreen());
    activate(&window, "win.unfullscreen");
    until("leaving fullscreen again", || !window.is_fullscreen());
    window.destroy();
}

/// At the narrow width the properties are the kit's utility pane as a
/// bottom sheet, and closing the sheet hides them (R23.7; technique:
/// state transition; oracle: the pane's presentation and `open`).
fn narrow() {
    let window = window();
    let properties = window.properties_utility_pane();
    window.set_default_size(600, 600);
    until("the narrow layout", || {
        properties.presentation() == Presentation::Sheet
    });
    activate(&window, "win.toggle-properties");
    assert!(properties.open());
    let sheet = properties.bottom_sheet();
    assert!(sheet.is_open());
    sheet.set_open(false);
    drained();
    assert!(!properties.open());
    window.destroy();
}

/// The menu button whose popover is of type `T`.
fn popover_of<T: IsA<gtk::Popover>>(window: &Window) -> T {
    all::<gtk::MenuButton>(window)
        .into_iter()
        .find_map(|button| button.popover().and_downcast::<T>())
        .unwrap_or_else(|| panic!("no menu button with that popover"))
}

/// The open popover opens by `win.focus-search`, the primary menu by
/// `win.show-primary-menu`.
fn popovers() {
    let window = window();
    let open = popover_of::<OpenPopover>(&window);
    activate(&window, "win.focus-search");
    until("the open popover", || open.is_visible());
    open.popdown();
    drained();
    let menus = || {
        all::<gtk::MenuButton>(&window)
            .into_iter()
            .filter_map(|button| button.popover().and_downcast::<gtk::PopoverMenu>())
            .collect::<Vec<_>>()
    };
    assert!(menus().iter().all(|menu| !menu.is_visible()));
    activate(&window, "win.show-primary-menu");
    until("the primary menu", || {
        menus().iter().any(WidgetExt::is_visible)
    });
    for menu in menus() {
        menu.popdown();
    }
    drained();
    // From the tabs' overview, which covers the header: the overview
    // closes and the window's menu opens.
    let overview = all::<adw::TabOverview>(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the window has no tab overview"));
    // The overview's action, as the tab button activates it from inside.
    activate(&page(&window), "overview.open");
    until("the overview", || overview.is_open());
    activate(&window, "win.show-primary-menu");
    until("the primary menu over the closed overview", || {
        !overview.is_open() && menus().iter().any(WidgetExt::is_visible)
    });
    for menu in menus() {
        menu.popdown();
    }
    drained();
    window.destroy();
}

/// F10, the kit's Main Menu row, pressed on the window: the window's own
/// shortcut opens the primary menu over the document, and over the tabs'
/// overview, which closes -- where `GtkWindow`'s own F10, were it first,
/// takes the key and shows nothing. Pressed through the window's shortcut
/// controllers in the order GTK hands a key to them.
fn main_menu_key() {
    let window = window();
    let menus = || {
        all::<gtk::MenuButton>(&window)
            .into_iter()
            .filter_map(|button| button.popover().and_downcast::<gtk::PopoverMenu>())
            .collect::<Vec<_>>()
    };
    assert!(menus().iter().all(|menu| !menu.is_visible()));
    assert!(f10_pressed(&window), "the window binds F10");
    until("the primary menu", || {
        menus().iter().any(WidgetExt::is_visible)
    });
    for menu in menus() {
        menu.popdown();
    }
    drained();
    let overview = all::<adw::TabOverview>(&window)
        .into_iter()
        .next()
        .unwrap_or_else(|| panic!("the window has no tab overview"));
    activate(&page(&window), "overview.open");
    until("the overview", || overview.is_open());
    assert!(
        f10_pressed(&window),
        "the window binds F10 over the overview"
    );
    until("the primary menu over the closed overview", || {
        !overview.is_open() && menus().iter().any(WidgetExt::is_visible)
    });
    for menu in menus() {
        menu.popdown();
    }
    drained();
    window.destroy();
}

/// Presses F10 on `window`'s shortcut controllers as GTK hands a key to
/// them: those of the capture phase first, as the key goes down to the
/// focus, then the others -- the classes' bindings, `GtkWindow`'s own F10
/// first among them -- each controller's shortcuts in their order, the
/// first that takes the key ending it; whether one took it.
fn f10_pressed(window: &Window) -> bool {
    let mut controllers: Vec<gtk::ShortcutController> = window
        .observe_controllers()
        .iter::<glib::Object>()
        .flatten()
        .filter_map(|controller| controller.downcast::<gtk::ShortcutController>().ok())
        .collect();
    controllers
        .sort_by_key(|controller| controller.propagation_phase() != gtk::PropagationPhase::Capture);
    controllers
        .into_iter()
        .flat_map(|controller| {
            controller
                .iter::<glib::Object>()
                .flatten()
                .filter_map(|shortcut| shortcut.downcast::<gtk::Shortcut>().ok())
                .collect::<Vec<_>>()
        })
        .filter(|shortcut| {
            shortcut
                .trigger()
                .and_downcast::<gtk::KeyvalTrigger>()
                .is_some_and(|trigger| {
                    trigger.keyval() == gtk::gdk::Key::F10
                        && trigger.modifiers() == gtk::gdk::ModifierType::empty()
                })
        })
        .any(|shortcut| {
            shortcut.action().is_some_and(|action| {
                action.activate(
                    gtk::ShortcutActionFlags::EXCLUSIVE,
                    window,
                    shortcut.arguments().as_ref(),
                )
            })
        })
}

/// A list of files dropped on the tabs opens them; anything else dropped
/// is refused.
fn dropped() {
    let scratch = scratch();
    let path = scratch.path().join("dropped.txt");
    std::fs::write(&path, "dropped\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let file = gio::File::for_path(&path);
    let window = window();
    let target = drop_target(&window);
    let files = gtk::gdk::FileList::from_array(std::slice::from_ref(&file));
    assert!(dropped_on(&target, files.to_value()));
    until("the dropped file opening", || {
        window.visible_page().is_some_and(|page| {
            let document = page.document();
            document.file().is_some_and(|shown| shown.equal(&file))
                && !document.busy()
                && document.char_count() > 0
        })
    });
    assert_eq!(text_of(&page(&window).document()), "dropped");
    assert!(!dropped_on(&target, "text".to_value()));
    window.destroy();
}

/// A tab carries the modified mark as its icon while its page has unsaved
/// changes, and loses it once the page is saved; its indicator, the
/// administrator's mark, stays empty for a file of the person's own.
fn tab_marked_until_saved() {
    let scratch = scratch();
    let window = window();
    let (marked, _) = opened(&window, scratch.path(), "marked.txt", b"marked\n");
    let tab = window.tab_view().page(&marked);
    let named = |tab: &adw::TabPage| icon_named(tab.icon());
    assert_eq!(named(&tab), None, "an unchanged page is marked");
    marked.document().insert_at_cursor("more ");
    drained();
    assert_eq!(
        named(&tab),
        Some(MODIFIED_ICON.to_owned()),
        "a changed page is not marked"
    );
    assert!(
        tab.indicator_icon().is_none(),
        "a file of the person's own is marked as the administrator's"
    );
    activate(&marked, "page.save");
    until("the page saved", || !marked.is_modified());
    assert_eq!(named(&tab), None, "a saved page keeps its mark");
    window.destroy();
}

/// The name `icon` is asked of the theme by first, where it is a themed
/// icon; GIO adds the names it falls back to after it.
fn icon_named(icon: Option<gio::Icon>) -> Option<String> {
    icon.and_downcast::<gio::ThemedIcon>()
        .and_then(|icon| icon.names().first().map(ToString::to_string))
}

/// A modified page's tab asks first: a cancel keeps it, a save writes it
/// and closes it, a save with its check unchecked closes it unsaved, a
/// discard closes it with its changes lost.
fn tab_asks() {
    let scratch = scratch();
    let window = window();
    let (asked, _) = opened(&window, scratch.path(), "asked.txt", b"asked\n");
    asked.document().insert_at_cursor("more ");
    activate(&window, "win.close-current-page");
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::CANCEL);
    until("the question gone", || window.visible_dialog().is_none());
    assert_eq!(window.pages(), vec![asked.clone()]);
    assert!(asked.is_modified());
    activate(&window, "win.close-current-page");
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    until("the saved page closing", || window.pages().is_empty());
    assert_eq!(
        std::fs::read_to_string(scratch.path().join("asked.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "more asked\n"
    );
    // Unchecked and answered Save: closed unsaved, as a discard.
    let (unchecked, _) = opened(&window, scratch.path(), "unchecked.txt", b"unchecked\n");
    unchecked.document().insert_at_cursor("more ");
    activate(&window, "win.close-current-page");
    save_unchecking(messages::SAVE_CHANGES, "unchecked.txt");
    until("the unchecked page closing", || window.pages().is_empty());
    assert_eq!(
        std::fs::read_to_string(scratch.path().join("unchecked.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "unchecked\n",
        "the unchecked page was saved"
    );
    assert!(!unchecked.document().is_modified());
    windows().new_draft(&window);
    drained();
    let draft = page(&window);
    draft.document().insert_at_cursor("dropped words");
    activate(&window, "win.close-current-page");
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::DISCARD);
    until("the discarded page closing", || window.pages().is_empty());
    assert!(!draft.document().is_modified());
    window.destroy();
}

/// A window destroyed while a modified page's tab asks before it closes
/// is freed, and so is the page: the question holds neither while it waits
/// for the person.
fn destroyed_while_asking() {
    let window = window();
    let asking = page(&window);
    let document = asking.document();
    document.insert_at_cursor("unsaved");
    activate(&window, "win.close-current-page");
    alert_headed(messages::SAVE_CHANGES);
    let page_gone = asking.downgrade();
    let window_gone = window.downgrade();
    drop(asking);
    window.destroy();
    drop(window);
    until("the window freed", || window_gone.upgrade().is_none());
    until("the page freed", || page_gone.upgrade().is_none());
    document.set_modified(false);
}

/// A window destroyed while it asks before it closes, its page modified,
/// is freed, and so is the page: the question holds neither while it
/// waits for the person.
fn window_destroyed_while_asking() {
    let window = window();
    let asking = page(&window);
    let document = asking.document();
    document.insert_at_cursor("unsaved");
    window.close();
    alert_headed(messages::SAVE_CHANGES);
    assert!(window.is_visible(), "the window closed without an answer");
    let page_gone = asking.downgrade();
    let window_gone = window.downgrade();
    drop(asking);
    window.destroy();
    drop(window);
    until("the window freed", || window_gone.upgrade().is_none());
    until("the page freed", || page_gone.upgrade().is_none());
    document.set_modified(false);
}

/// A window destroyed as the person answers its question before it closes
/// -- the answer given, not yet taken up -- drops nothing: its page went
/// with it, and the document keeps its changes for its draft; nothing is
/// closed twice.
fn window_destroyed_as_answered() {
    let window = window();
    let asking = page(&window);
    let document = asking.document();
    document.insert_at_cursor("unsaved");
    window.close();
    let dialog = alert_headed(messages::SAVE_CHANGES);
    let page_gone = asking.downgrade();
    drop(asking);
    let discard = translated(messages::DISCARD.message());
    all::<gtk::Button>(&dialog)
        .into_iter()
        .find(|button| button.label().as_deref() == Some(discard.as_str()))
        .unwrap_or_else(|| panic!("no button {discard}"))
        .emit_clicked();
    window.destroy();
    drop(window);
    until("the page freed", || page_gone.upgrade().is_none());
    drained();
    assert!(
        document.is_modified(),
        "the changes of a page gone with its window were dropped"
    );
    assert!(
        !windows().list().iter().any(WidgetExt::is_visible),
        "a window stayed"
    );
    document.set_modified(false);
}

/// A tab that went while it asked before closing -- its page held, or
/// gone too -- is left to itself when the answer comes: a discard drops
/// the held page's changes, and no other tab of the window is closed.
fn gone_while_asking() {
    let window = window();
    let other = page(&window);
    for hold in [true, false] {
        windows().new_draft(&window);
        drained();
        let asking = page(&window);
        asking.document().insert_at_cursor("unsaved");
        activate(&window, "win.close-current-page");
        let dialog = alert_headed(messages::SAVE_CHANGES);
        window
            .tab_view()
            .close_page_finish(&window.tab_view().page(&asking), true);
        drained();
        assert_eq!(window.pages(), vec![other.clone()]);
        let document = asking.document();
        let gone = asking.downgrade();
        let held = hold.then_some(asking);
        until("the tab gone", || {
            held.is_some() || gone.upgrade().is_none()
        });
        respond_with(&dialog, messages::DISCARD);
        assert_eq!(window.pages(), vec![other.clone()], "another tab closed");
        assert_eq!(
            document.is_modified(),
            !hold,
            "the changes of a page held were kept, or of one gone dropped"
        );
        document.set_modified(false);
        drop(held);
    }
    window.destroy();
}

/// A window with modified pages asks first: a cancel keeps it; a save
/// writes the documents left checked, discards the others, and closes it;
/// a discard closes it with the changes lost.
fn window_asks() {
    let scratch = scratch();
    let window = window();
    let (kept, _) = opened(&window, scratch.path(), "kept.txt", b"kept\n");
    kept.document().insert_at_cursor("x");
    windows().new_draft(&window);
    drained();
    let draft = page(&window);
    draft.document().insert_at_cursor("unchecked words");
    window.close();
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::CANCEL);
    until("the question gone", || window.visible_dialog().is_none());
    assert!(windows().list().contains(&window));
    assert_eq!(window.pages().len(), 2);
    window.close();
    save_unchecking(
        messages::SAVE_CHANGES,
        &save_changes::title(&draft.document()),
    );
    until("the window closing", || !windows().list().contains(&window));
    assert_eq!(
        std::fs::read_to_string(scratch.path().join("kept.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "xkept\n"
    );
    assert!(!kept.is_modified());
    assert!(
        draft.document().file().is_none(),
        "the unchecked draft was saved into the Documents folder"
    );
    assert!(
        !draft.document().is_modified(),
        "the unchecked draft is kept"
    );
    let window = super::window();
    let dropped = page(&window).document();
    dropped.insert_at_cursor("dropped words");
    window.close();
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::DISCARD);
    until("the discarded window closing", || {
        !windows().list().contains(&window)
    });
    assert!(!dropped.is_modified());
}

/// Runs `edit` once `saved`'s save ends -- its text written, the closing
/// not yet past it -- and gives whether `watched` took edits then.
fn edited_as_saved(
    saved: &Document,
    watched: &Page,
    edit: impl Fn() + 'static,
) -> (Rc<std::cell::Cell<Option<bool>>>, glib::SignalHandlerId) {
    let editable: Rc<std::cell::Cell<Option<bool>>> = Rc::default();
    let seen = editable.clone();
    let watched = watched.downgrade();
    let handler = saved.connect_busy_notify(move |document| {
        if !document.busy() && seen.get().is_none() {
            seen.set(Some(
                watched.upgrade().is_some_and(|page| page.is_sensitive()),
            ));
            edit();
        }
    });
    (editable, handler)
}

/// A close requested again while the window saves the pages left checked
/// -- its close button, its key -- asks no second question: the saves go
/// on with the pages taking no edit until the last ends, and the window
/// closes once.
fn closed_again_while_saving() {
    let scratch = scratch();
    let window = window();
    let (first, _) = opened(&window, scratch.path(), "first.txt", b"first\n");
    let (second, _) = opened(&window, scratch.path(), "second.txt", b"second\n");
    first.document().insert_at_cursor("saved ");
    second.document().insert_at_cursor("saved ");
    let again = first.document().connect_busy_notify({
        let window = window.downgrade();
        move |document| {
            if let Some(window) = window.upgrade().filter(|_| document.busy()) {
                window.close();
            }
        }
    });
    // As the last save ends: whether a second question was shown, and
    // whether the pages took edits.
    let seen: Rc<std::cell::Cell<Option<(bool, bool)>>> = Rc::default();
    let last = second.document().connect_busy_notify({
        let window = window.downgrade();
        let seen = seen.clone();
        let second = second.downgrade();
        move |document| {
            if let (Some(window), Some(second)) = (window.upgrade(), second.upgrade())
                && !document.busy()
                && seen.get().is_none()
            {
                seen.set(Some((
                    window.visible_dialog().is_some(),
                    second.is_sensitive(),
                )));
            }
        }
    });
    window.close();
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    until("the last save", || seen.get().is_some());
    first.document().disconnect(again);
    second.document().disconnect(last);
    assert_eq!(
        seen.get(),
        Some((false, false)),
        "(a second question, edits taken) as the last save ended"
    );
    until("the window closing", || !windows().list().contains(&window));
    for name in ["first.txt", "second.txt"] {
        let path = scratch.path().join(name);
        assert!(
            std::fs::read_to_string(&path).is_ok_and(|text| text.starts_with("saved ")),
            "{name} was not saved"
        );
    }
}

/// While the window saves the pages left checked before it closes, its
/// pages take no edit; an edit that comes all the same -- to a page
/// unchecked, or one with nothing to save -- keeps the window open, the
/// unchecked page's text with it, and the question is asked again.
fn edited_while_closing() {
    let scratch = scratch();
    let window = window();
    let (dropped, _) = opened(&window, scratch.path(), "dropped.txt", b"dropped\n");
    let (checked, _) = opened(&window, scratch.path(), "checked.txt", b"checked\n");
    let (clean, _) = opened(&window, scratch.path(), "clean.txt", b"clean\n");
    dropped.document().insert_at_cursor("asked ");
    checked.document().insert_at_cursor("saved ");
    let (editable, handler) = edited_as_saved(&checked.document(), &clean, {
        let dropped = dropped.document();
        let clean = clean.document();
        move || {
            dropped.insert_at_cursor("typed ");
            clean.insert_at_cursor("typed ");
        }
    });
    window.close();
    save_unchecking(messages::SAVE_CHANGES, "dropped.txt");
    let again = alert_headed(messages::SAVE_CHANGES);
    checked.document().disconnect(handler);
    assert_eq!(
        editable.get(),
        Some(false),
        "the pages took edits while they were saved"
    );
    assert!(clean.is_sensitive(), "the pages stay without edits");
    respond_with(&again, messages::CANCEL);
    assert!(
        windows().list().contains(&window),
        "the window closed over edits made while it saved"
    );
    assert_eq!(
        std::fs::read_to_string(scratch.path().join("checked.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "saved checked\n"
    );
    assert!(
        text_of(&dropped.document()).contains("typed "),
        "the unchecked page lost text typed after the answer"
    );
    assert!(dropped.is_modified());
    assert!(clean.is_modified());
    for page in [&dropped, &clean] {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// A tab whose page is saved before it closes takes no edit meanwhile; an
/// edit that comes all the same once the text is written keeps the tab
/// open, the text with it.
fn tab_edited_while_closing() {
    let scratch = scratch();
    let window = window();
    let (page, _) = opened(&window, scratch.path(), "edited.txt", b"edited\n");
    let document = page.document();
    document.insert_at_cursor("saved ");
    let (editable, handler) = edited_as_saved(&document, &page, {
        let document = document.clone();
        move || document.insert_at_cursor("typed ")
    });
    activate(&window, "win.close-current-page");
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    until("the save", || editable.get().is_some());
    drained();
    document.disconnect(handler);
    assert_eq!(
        editable.get(),
        Some(false),
        "the page took edits while it was saved"
    );
    assert!(page.is_sensitive());
    assert!(
        window.pages().contains(&page),
        "the tab closed over an edit made as it was saved"
    );
    assert!(
        text_of(&document).contains("typed "),
        "the text typed as the page was saved is gone"
    );
    assert!(document.is_modified());
    document.set_modified(false);
    window.destroy();
}

/// With Save, the unchecked pages are dropped only once every checked one
/// is saved: a checked page whose save fails keeps the window open, and an
/// unchecked page before it keeps its changes and its draft.
fn unchecked_kept_while_save_fails() {
    let scratch = scratch();
    let shut = scratch.path().join("shut");
    std::fs::create_dir(&shut).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let (unchecked, _) = opened(&window, scratch.path(), "unchecked.txt", b"unchecked\n");
    let (refused, _) = opened(&window, &shut, "refused.txt", b"refused\n");
    let pages = window.pages();
    assert!(
        pages.iter().position(|page| page == &unchecked)
            < pages.iter().position(|page| page == &refused),
        "the unchecked page is not before the checked one"
    );
    let document = unchecked.document();
    document.insert_at_cursor("more ");
    let draft = draft_at(document.drafts().directory(), &document.draft_id());
    let writing = document.clone();
    glib::spawn_future_local(async move {
        writing
            .write_draft()
            .await
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    });
    until("the draft written", || draft.exists());
    refused.document().insert_at_cursor("more ");
    let mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    mode(&shut.join("refused.txt"), 0o444);
    mode(&shut, 0o555);
    window.close();
    save_unchecking(messages::SAVE_CHANGES, "unchecked.txt");
    respond_with(&alert_headed(messages::SAVE_FAILED), messages::CLOSE);
    mode(&shut, 0o755);
    mode(&shut.join("refused.txt"), 0o644);
    drained();
    assert!(
        windows().list().contains(&window),
        "the window closed though a save failed"
    );
    assert!(
        document.is_modified(),
        "the unchecked page's changes were dropped"
    );
    assert!(draft.exists(), "the unchecked page's draft was deleted");
    document.set_modified(false);
    refused.document().set_modified(false);
    window.destroy();
}

/// A window destroyed frees its pages and their documents: what it put on
/// them goes with it.
fn freed() {
    let scratch = scratch();
    let window = window();
    let shown = Page::new(&Document::new(scratch.path()), &fresh_settings());
    window.add_page(&shown, true);
    window.raise(&shown);
    drained();
    shown.document().insert_at_cursor("held");
    drained();
    shown.document().set_modified(false);
    let page_gone = shown.downgrade();
    let document_gone = shown.document().downgrade();
    let window_gone = window.downgrade();
    drop(shown);
    window.destroy();
    drop(window);
    until("the window freed", || window_gone.upgrade().is_none());
    until("the page freed", || page_gone.upgrade().is_none());
    until("the document freed", || document_gone.upgrade().is_none());
}

/// A save that fails when the window closes keeps the window and the
/// document's changes.
fn save_fails() {
    let scratch = scratch();
    let locked = scratch.path().join("locked");
    std::fs::create_dir(&locked).unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    let (held, _) = opened(&window, &locked, "held.txt", b"held\n");
    held.document().insert_at_cursor("changed ");
    let mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    mode(&locked.join("held.txt"), 0o400);
    mode(&locked, 0o500);
    window.close();
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    respond_with(&alert_headed(messages::SAVE_FAILED), messages::CLOSE);
    mode(&locked, 0o700);
    mode(&locked.join("held.txt"), 0o600);
    assert!(windows().list().contains(&window), "the window closed");
    assert!(held.is_modified(), "the changes were lost");
    assert_eq!(
        std::fs::read_to_string(locked.join("held.txt"))
            .unwrap_or_else(|error| panic!("{}", said(&error))),
        "held\n"
    );
    held.document().set_modified(false);
    window.destroy();
}

/// A draft saved from the question before closing goes to the Documents
/// folder -- the home folder here, where none is configured -- under its
/// first words and without a further question, as upstream saves it; a file
/// of that name is left alone and the next free name taken. Where no name
/// can be had, or the folder cannot be asked, the save is said to have
/// failed and the page stays with its changes.
fn draft_saved_on_closing() {
    let folder = save_changes::documents_folder();
    let window = window();
    let draft = page(&window);
    draft.document().insert_at_cursor("Closing words");
    drained();
    let name = draft.document().suggested_name();
    let (stem, suffix) = name
        .rsplit_once('.')
        .map_or((name.as_str(), String::new()), |(stem, suffix)| {
            (stem, format!(".{suffix}"))
        });
    let numbered = |number: u32| folder.join(format!("{stem} ({number}){suffix}"));
    let read = |path: &Path| {
        std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let write = |path: &Path| {
        std::fs::write(path, "older\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    let remove = |path: &Path| {
        std::fs::remove_file(path).unwrap_or_else(|error| panic!("{}", said(&error)));
    };

    // Every name taken: said, and the page stays.
    write(&folder.join(&name));
    for number in 2..=100 {
        write(&numbered(number));
    }
    activate(&window, "win.close-current-page");
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    respond_with(&alert_headed(messages::SAVE_FAILED), messages::CLOSE);
    assert_eq!(window.pages(), vec![draft.clone()]);
    assert!(draft.is_modified(), "the changes were lost");

    // A folder that cannot be asked: said, and the page stays.
    for number in 2..=100 {
        remove(&numbered(number));
    }
    let mode = |mode: u32| {
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    let before = std::fs::metadata(&folder)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .permissions()
        .mode();
    mode(0o600);
    activate(&window, "win.close-current-page");
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    respond_with(&alert_headed(messages::SAVE_FAILED), messages::CLOSE);
    mode(before);
    assert_eq!(window.pages(), vec![draft.clone()]);
    assert!(draft.is_modified(), "the changes were lost");

    // The next free name: the older file is left as it was.
    activate(&window, "win.close-current-page");
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    until("the saved draft closing", || window.pages().is_empty());
    assert_eq!(read(&folder.join(&name)), "older\n");
    assert_eq!(read(&numbered(2)), "Closing words\n");
    remove(&folder.join(&name));
    remove(&numbered(2));
    window.destroy();
}

/// A draft whose first words make a name longer than a file's name may be
/// is not saved on closing: the Documents folder cannot be asked about the
/// name, which is said, and the page stays with its changes.
fn draft_name_too_long() {
    let window = window();
    let draft = page(&window);
    // A hundred characters of three bytes each: past the 255 bytes of a
    // file's name.
    draft.document().insert_at_cursor(&"\u{8a9e}".repeat(100));
    drained();
    assert!(draft.document().suggested_name().len() > 255);
    activate(&window, "win.close-current-page");
    respond_with(&alert_headed(messages::SAVE_CHANGES), messages::SAVE);
    respond_with(&alert_headed(messages::SAVE_FAILED), messages::CLOSE);
    assert_eq!(window.pages(), vec![draft.clone()]);
    assert!(draft.is_modified(), "the changes were lost");
    draft.document().set_modified(false);
    window.destroy();
}

/// A window made outside any session and application holds pages but makes
/// no draft, window, preferences or reopening, takes no drop, and closes.
fn sessionless() {
    let scratch = scratch();
    let settings = fresh_settings();
    let window = glib::Object::new::<Window>();
    window.set_default_size(800, 600);
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(window.session().is_none());
    let alone = Page::new(&Document::new(scratch.path()), &settings);
    window.add_page(&alone, true);
    drained();
    activate(&window, "session.new-draft");
    activate(&window, "win.undo-close-page");
    window.show_preferences();
    assert_eq!(window.pages(), vec![alone.clone()]);
    assert!(window.visible_dialog().is_none());
    let second = Page::new(&Document::new(scratch.path()), &settings);
    window.add_page(&second, true);
    window.raise(&second);
    drained();
    activate(&window, "page.move-to-new-window");
    assert_eq!(window.pages(), vec![alone.clone(), second.clone()]);
    assert!(
        window
            .tab_view()
            .emit_by_name::<Option<adw::TabView>>("create-window", &[])
            .is_none()
    );
    let path = scratch.path().join("refused.txt");
    std::fs::write(&path, "refused\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let files = gtk::gdk::FileList::from_array(&[gio::File::for_path(&path)]);
    assert!(!dropped_on(&drop_target(&window), files.to_value()));
    second.document().insert_at_cursor("held");
    drained();
    assert!(second.is_modified());
    second.document().set_modified(false);
    activate(&window, "win.close-current-page");
    until("the page closing", || window.pages().len() == 1);
    window.close();
    until("the window closing", || !window.is_visible());
}

/// An answer's bound in the milliseconds D-Bus counts in.
fn answer_milliseconds() -> i32 {
    i32::try_from(Timeout::Answer.duration().as_millis()).unwrap_or(i32::MAX)
}

/// While a page of a window is modified, the window asks the session
/// manager to hold the logout off, once; it lets go when no page is
/// modified, and when it goes away holding it. A hold answered with no
/// cookie holds nothing: nothing is let go, and the next change asks again.
fn inhibited() {
    let services = session_manager();
    let scratch = scratch();
    // GTK looks for the session manager as the application starts: an
    // application of its own, started while the fake serves.
    let application = adw::Application::builder()
        .application_id("de.ts13.atomos.TextEditor.Inhibiting")
        .flags(gio::ApplicationFlags::NON_UNIQUE)
        .build();
    application
        .register(gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let session = super::session_under(&fresh_settings(), scratch.path());
    session.set_application(&application);
    let own = application::Windows::new(&session, &crate::fixture("file-actions"));
    own.new_window();
    drained();
    let window = own
        .list()
        .pop()
        .unwrap_or_else(|| panic!("no window was made"));
    // The fake is the process's, and its cookies count from its start.
    let before = services.cookie();
    let held = |cookie: u32| SessionRequest::Inhibit {
        inhibition: Inhibition {
            application: "de.ts13.atomos.TextEditor.Inhibiting".to_owned(),
            why: translated(messages::UNSAVED_DOCUMENTS),
            flags: gtk::ApplicationInhibitFlags::LOGOUT.bits(),
        },
        cookie,
    };
    let first = page(&window).document();
    first.insert_at_cursor("one");
    until("the logout held off", || services.requests().len() == 1);
    assert_eq!(services.requests(), vec![held(before + 1)]);
    own.new_draft(&window);
    drained();
    let second = page(&window).document();
    second.insert_at_cursor("two");
    drained();
    first.set_modified(false);
    drained();
    assert_eq!(
        services.requests(),
        vec![held(before + 1)],
        "held once, and on"
    );
    second.set_modified(false);
    until("the logout let go", || services.requests().len() == 2);
    assert_eq!(
        services.requests()[1],
        SessionRequest::Uninhibit(before + 1)
    );
    first.insert_at_cursor(" more");
    until("the logout held off again", || {
        services.requests().len() == 3
    });
    assert_eq!(services.requests()[2], held(before + 2));
    first.set_modified(false);
    until("the logout let go again", || services.requests().len() == 4);
    assert_eq!(
        services.requests()[3],
        SessionRequest::Uninhibit(before + 2)
    );
    services.answer(Answer::Unheld);
    first.insert_at_cursor(" refused");
    until("the hold refused", || services.requests().len() == 5);
    assert_eq!(services.requests()[4], held(0));
    first.set_modified(false);
    first.insert_at_cursor(" asked again");
    until("the hold asked again", || services.requests().len() == 6);
    assert_eq!(
        services.requests()[5],
        held(0),
        "a hold of no cookie was let go, or not asked again"
    );
    services.answer(Answer::Held);
    first.set_modified(false);
    first.insert_at_cursor(" held");
    until("the logout held off at last", || {
        services.requests().len() == 7
    });
    assert_eq!(services.requests()[6], held(before + 3));
    window.destroy();
    drop(window);
    until("the hold let go with the window", || {
        services.requests().len() == 8
    });
    assert_eq!(
        services.requests()[7],
        SessionRequest::Uninhibit(before + 3)
    );
    assert!(
        !services
            .held()
            .iter()
            .any(|held| held.application == "de.ts13.atomos.TextEditor.Inhibiting"),
        "{:?}",
        services.held()
    );
    first.set_modified(false);
}

/// The session manager's fake of the process, serving, with what it was
/// asked before forgotten.
fn session_manager() -> Services {
    let services = Services::get().unwrap_or_else(|error| panic!("{}", said(&error)));
    services.forget();
    services
}

/// The file chooser over `window`, once it is shown.
pub(super) fn chooser(window: &impl IsA<gtk::Window>) -> gtk::Window {
    let shown = || {
        gtk::Window::list_toplevels()
            .into_iter()
            .filter_map(|toplevel| toplevel.downcast::<gtk::Window>().ok())
            .find(|toplevel| {
                toplevel.is_visible()
                    && toplevel.transient_for().as_ref() == Some(window.upcast_ref::<gtk::Window>())
                    && toplevel.type_().name() == "GtkFileChooserDialog"
            })
    };
    until("the file chooser", || shown().is_some());
    shown().unwrap_or_else(|| panic!("no file chooser"))
}

/// Chooses `path` in the file chooser, and opens it.
#[expect(
    deprecated,
    reason = "GTK's own file chooser, which the file dialog shows where no portal is, is chosen in only through its deprecated interface"
)]
fn choose_file(chooser: &gtk::Window, path: &Path) {
    let chooser = chooser
        .clone()
        .downcast::<gtk::FileChooserDialog>()
        .unwrap_or_else(|_| panic!("not GTK's file chooser"));
    let file = gio::File::for_path(path);
    chooser
        .set_file(&file)
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the file selected", || {
        let files = chooser.files();
        files.n_items() == 1
            && files
                .item(0)
                .and_downcast::<gio::File>()
                .is_some_and(|chosen| chosen.equal(&file))
    });
    chooser.response(gtk::ResponseType::Accept);
    until("the chooser closing", || !chooser.is_visible());
}

/// The file dialog starts beside the visible document; closed, it opens
/// nothing; a file chosen opens in the window. A window outside any session
/// opens nothing.
fn file_dialog() {
    let scratch = scratch();
    let chosen = scratch.path().join("chosen.txt");
    std::fs::write(&chosen, "chosen\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let window = window();
    opened(&window, scratch.path(), "beside.txt", b"beside\n");
    activate(&window, "win.open");
    let shown = chooser(&window);
    shown.close();
    until("the chooser closing", || !shown.is_visible());
    assert_eq!(window.pages().len(), 1);
    activate(&window, "win.open");
    choose_file(&chooser(&window), &chosen);
    let file = gio::File::for_path(&chosen);
    until("the chosen file opening", || {
        window.pages().iter().any(|page| {
            page.document()
                .file()
                .is_some_and(|shown| shown.equal(&file))
                && !page.document().busy()
        })
    });
    window.destroy();
    let alone = glib::Object::new::<Window>();
    picture::presented(&alone).unwrap_or_else(|error| panic!("{}", said(&error)));
    activate(&alone, "win.open");
    choose_file(&chooser(&alone), &chosen);
    drained();
    assert_eq!(alone.pages(), Vec::<Page>::new());
    alone.destroy();
}

/// A file reached as the administrator is marked with a warning in the
/// header bar and as its tab's indicator, and its title's tooltip and its
/// tab's name it by its address unescaped, having no path.
fn administrator_marked() {
    let address = "admin:///nowhere/marked%20%26%20held.txt";
    let window = window();
    windows().open(&window, &gio::File::for_uri(address), None);
    until("the administrator's file tried", || {
        window
            .visible_page()
            .is_some_and(|page| page.document().is_administrator() && !page.document().busy())
    });
    assert!(
        all::<gtk::Image>(&window)
            .iter()
            .any(|image| image.is_visible()
                && image.icon_name().as_deref() == Some(ADMINISTRATOR_ICON)),
        "the administrator's file is not marked"
    );
    let tab = window.tab_view().page(&page(&window));
    assert_eq!(
        icon_named(tab.indicator_icon()),
        Some(ADMINISTRATOR_ICON.to_owned()),
        "the administrator's tab is not marked"
    );
    assert!(
        tab.icon().is_none(),
        "the administrator's unchanged file is marked modified"
    );
    let tip = "admin:///nowhere/marked & held.txt";
    assert_eq!(label_tooltips(&window, tip), 2, "no title says {tip}");
    assert_eq!(tooltip_shown(&window, &page(&window)), tip);
    page(&window).document().set_modified(false);
    window.destroy();
    session().forget(address);
    drained();
}

/// An activation shows the window there is; files handed over open in the
/// current window, or a new one where the hint asks; `app.new-window` opens
/// one.
fn handed() {
    let application = registered();
    let window = window();
    // Counted from here: a window an earlier test destroyed may still be
    // held, hidden, by the session.
    let before = windows().list().len();
    application.activate();
    assert_eq!(
        windows().list().len(),
        before,
        "an activation made a window"
    );
    assert!(window.is_visible());
    let scratch = scratch();
    let file = |name: &str| {
        let path = scratch.path().join(name);
        std::fs::write(&path, format!("{name}\n"))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        gio::File::for_path(path)
    };
    let shows = |shown: &Window, file: &gio::File| {
        shown.pages().iter().any(|page| {
            page.document()
                .file()
                .is_some_and(|opened| opened.equal(file))
        })
    };
    let here = file("here.txt");
    application.open(std::slice::from_ref(&here), "");
    until("the file opening in the window", || shows(&window, &here));
    assert_eq!(windows().list().len(), before);
    let there = file("there.txt");
    application.open(std::slice::from_ref(&there), "new-window");
    until("the file opening in a new window", || {
        windows().list().len() == before + 1
            && windows()
                .list()
                .iter()
                .any(|shown| *shown != window && shows(shown, &there))
    });
    application.activate_action("new-window", None);
    until("a third window", || windows().list().len() == before + 2);
    closed_all();
}

/// `app.remove-recent` forgets a document of the history, and deletes an
/// entry that holds a draft only as the person agrees, asked first with
/// what is lost, a cancel keeping the draft (D-20261224-1434-7);
/// `app.clear-history` asks, and a cancel keeps the history, a clear
/// empties it. A file's row says its button removes it from the list, a
/// draft's that it deletes the draft, in its tooltip and as its name.
fn forgotten_and_cleared() {
    let application = registered();
    let scratch = scratch();
    let window = window();
    let (_, file) = opened(&window, scratch.path(), "remembered.txt", b"remembered\n");
    activate(&window, "win.close-current-page");
    until("the page closing", || window.pages().is_empty());
    let uri = file.uri().to_string();
    until("the closed file listed", || key_listed(&uri));
    let row = RecentRow::default();
    assert_eq!(removal_said(&row), REMOVE_FROM_LIST);
    row.set_item(Some(&Recent::new(&file, None)));
    assert_eq!(removal_said(&row), REMOVE_FROM_LIST);
    application.activate_action("remove-recent", Some(&uri.to_variant()));
    until("the file forgotten", || !key_listed(&uri));
    let drafting = super::window();
    let document = page(&drafting).document();
    document.insert_at_cursor("notes");
    let writing = document.clone();
    completed("the draft", async move { writing.write_draft().await })
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let id = document.draft_id();
    let drafts = drafts_of(&super::session_directory());
    // Taken away without its question: the draft stays, listed once the
    // window is gone.
    drafting.destroy();
    drop((drafting, document));
    until("the draft listed", || key_listed(&id));
    row.set_item(Some(&Recent::draft(&id, "notes")));
    assert_eq!(removal_said(&row), DELETE_DRAFT_FROM_LIST);
    let asked = messages::filled(messages::DELETE_DRAFT_ASKED, &["notes"]);
    application.activate_action("remove-recent", Some(&id.to_variant()));
    let dialog = alert_saying(&asked);
    assert_eq!(dialog.body(), translated(messages::DRAFT_TEXT_LOST));
    respond_with(&dialog, messages::CANCEL);
    drained();
    assert!(
        key_listed(&id) && draft_held(&drafts, &id),
        "a cancel deleted the draft"
    );
    application.activate_action("remove-recent", Some(&id.to_variant()));
    respond_with(&alert_saying(&asked), messages::DELETE_DRAFT);
    until("the draft deleted", || {
        !key_listed(&id) && !draft_held(&drafts, &id)
    });
    let (_, other) = opened(&window, scratch.path(), "history.txt", b"history\n");
    activate(&window, "win.close-current-page");
    let other = other.uri().to_string();
    until("the other file listed", || key_listed(&other));
    assert!(
        application
            .lookup_action("clear-history")
            .is_some_and(|action| action.is_enabled())
    );
    application.activate_action("clear-history", None);
    respond_with(&alert_headed(messages::CLEAR_HISTORY), messages::CANCEL);
    assert!(key_listed(&other), "a cancel cleared the history");
    application.activate_action("clear-history", None);
    respond_with(&alert_headed(messages::CLEAR_HISTORY), messages::CLEAR_ALL);
    until("the history cleared", || !key_listed(&other));
    window.destroy();
}

/// What the remove button of `row` says, its tooltip, once it is named:
/// [`REMOVE_FROM_LIST`] or [`DELETE_DRAFT_FROM_LIST`].
fn removal_said(row: &RecentRow) -> Label {
    let button = descendants(row.upcast_ref())
        .into_iter()
        .find_map(|widget| widget.downcast::<gtk::Button>().ok())
        .unwrap_or_else(|| panic!("the row has no button"));
    assert!(
        gtk::test_accessible_has_property(&button, gtk::AccessibleProperty::Label),
        "the remove button has no name"
    );
    let tooltip = button.tooltip_text().unwrap_or_default();
    [REMOVE_FROM_LIST, DELETE_DRAFT_FROM_LIST]
        .into_iter()
        .find(|label| translated(label.message()) == tooltip)
        .unwrap_or_else(|| panic!("the remove button says {tooltip:?}"))
}

/// A directory the C library cannot take leaves the messages as written.
fn untranslated_stays_english() {
    application::PROGRAM.translate_from(Path::new("in\0valid"));
    assert_eq!(translated(messages::TEXT_EDITOR), "Text Editor");
    application::PROGRAM.translate_from(Path::new(program::LOCALE_DIRECTORY));
}

/// The texts of the labels under `widget`.
fn texts(widget: &impl IsA<gtk::Widget>) -> Vec<String> {
    all::<gtk::Label>(widget)
        .iter()
        .map(|label| label.label().to_string())
        .collect()
}

/// A selection over lines counts the lines past its first; a status bar
/// whose page has gone shows what it showed.
fn statusbar() {
    let window = window();
    let bar = first_named::<Statusbar>(&window, "status bar");
    let document = page(&window).document();
    document.set_text("one\ntwo\nthree");
    let start = document.start_iter();
    let mut end = start;
    end.forward_lines(2);
    end.forward_char();
    document.select_range(&start, &end);
    drained();
    assert!(
        texts(&bar).iter().any(|text| text == "2"),
        "{:?}",
        texts(&bar)
    );
    document.set_modified(false);
    window.destroy();
    let scratch = scratch();
    let alone = glib::Object::new::<Statusbar>();
    let document = Document::new(scratch.path());
    let shown = Page::new(&document, &fresh_settings());
    alone.bind_page(Some(&shown));
    let before = texts(&alone);
    let gone = shown.downgrade();
    drop(shown);
    until("the page gone", || gone.upgrade().is_none());
    document.insert_at_cursor("moved");
    drained();
    assert_eq!(texts(&alone), before);
    document.set_modified(false);
}

/// The desktop's monospace font is the system font, and none is the
/// fallback's.
fn font() {
    registered();
    let interface = gio::Settings::new("org.gnome.desktop.interface");
    interface
        .set_string("monospace-font-name", "Hack 13")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the desktop's font", || style::system_font() == "Hack 13");
    interface
        .set_string("monospace-font-name", "")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the fallback font", || {
        style::system_font() == style::FALLBACK_FONT
    });
    interface.reset("monospace-font-name");
    drained();
}

/// The program's binary.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-text-editor");

/// `--help` lists the options in the user's language and ends; with
/// `--standalone`, `--version` still prints the version.
fn help() {
    let output = Run::new(PROGRAM)
        .args(["--help"])
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let shown = String::from_utf8_lossy(&output.stdout);
    for expected in [
        "--ignore-session".to_owned(),
        "--new-window".to_owned(),
        "--standalone".to_owned(),
        translated(messages::OPTION_IGNORE_SESSION),
        translated(messages::OPTION_STANDALONE),
        translated(messages::OPTION_FILES),
    ] {
        assert!(shown.contains(&expected), "{expected} missing: {shown}");
    }
    let output = Run::new(PROGRAM)
        .args(["--standalone", "--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stdout).starts_with("atomos-text-editor "),
        "{output:?}"
    );
}

/// The program without its schema says so and fails, before any window.
fn without_schema() {
    let empty = scratch();
    let output = Run::new(PROGRAM)
        .env("GSETTINGS_SCHEMA_DIR", empty.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert_eq!(output.stdout, b"");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(SCHEMA.word()),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Verifies: R22.13; D-20261224-1434-7; the coordinator's ruling of
/// 2026-12-28, one rule for an app with no state directory. Technique:
/// fault injection -- a person with no state directory: a home and an
/// `XDG_STATE_HOME` that are no absolute paths, and a page whose store has
/// no place. Oracle: specification -- `--version` and `--help` answer as
/// ever, needing none; the page says over its text that its unsaved
/// changes are not kept, and why, in the store's words.
fn without_state_directory() {
    for (asked, said_first) in [
        ("--version", "atomos-text-editor "),
        ("--help", "--standalone"),
    ] {
        let output = Run::new(PROGRAM)
            .args(["--standalone", asked])
            .env("HOME", "relative")
            .env("XDG_STATE_HOME", "relative")
            .output()
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert_eq!(output.status.code(), Some(0), "{asked}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stdout).contains(said_first),
            "{asked}: {output:?}"
        );
    }
    let window = window();
    let document = Document::new(atomos_drafts::Store::nowhere().directory());
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    document.insert_at_cursor("unkept");
    let writing = document.clone();
    let failed = completed("the draft", async move { writing.write_draft().await })
        .map(|()| "written")
        .expect_err("a draft of no place was written");
    let why = said(&atomos_drafts::Error::Unplaced);
    assert!(failed.message().contains(&why), "{}", said(&failed));
    let unkept = messages::filled(messages::DRAFT_UNKEPT, &[&document.title(), &said(&failed)]);
    until("the banner that says why", || {
        super::revealed_banners(&page).contains(&unkept)
    });
    document.set_modified(false);
    window.destroy();
}

/// The test's own connection to the bus.
fn bus() -> gio::DBusConnection {
    gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// Calls the bus daemon's `method`.
fn daemon(method: &str, parameters: &glib::Variant) -> Option<glib::Variant> {
    bus()
        .call_sync(
            Some("org.freedesktop.DBus"),
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            method,
            Some(parameters),
            None,
            gio::DBusCallFlags::NONE,
            answer_milliseconds(),
            gio::Cancellable::NONE,
        )
        .ok()
}

/// Whether the bus's connection `name` is the process `pid`'s.
fn of_process(name: &str, pid: u32) -> bool {
    daemon("GetConnectionUnixProcessID", &(name,).to_variant())
        .and_then(|answer| answer.get::<(u32,)>())
        .is_some_and(|(owner,)| owner == pid)
}

/// The unique name of the process `child`, once it has announced itself --
/// the first announcer `is_it` says is it -- and shows its first window. It
/// is never called before: a call that comes while its connection is still
/// starting is one GLib drops, with a critical message (`announcement`).
/// This is the one way the tests here find a process by its unique name.
fn announced_window(
    child: &Launched,
    announcements: &Announcements,
    is_it: impl Fn(&str) -> bool,
) -> String {
    let name = RefCell::new(None);
    until_within("the process's announcement", Timeout::Start, || {
        child.running();
        name.replace(announcements.of(&is_it));
        name.borrow().is_some()
    });
    let name = name
        .into_inner()
        .unwrap_or_else(|| panic!("the process did not announce itself"));
    until_within("the process's window", Timeout::Start, || {
        child.running();
        shows_a_window(&name)
    });
    name
}

/// Calls `org.gtk.Actions` `method` of the program at `name` on `path`.
fn actions(name: &str, path: &str, method: &str, parameters: &glib::Variant) -> bool {
    bus()
        .call_sync(
            Some(name),
            path,
            "org.gtk.Actions",
            method,
            Some(parameters),
            None,
            gio::DBusCallFlags::NONE,
            answer_milliseconds(),
            gio::Cancellable::NONE,
        )
        .is_ok()
}

/// Activates the program's application action `action` over the bus.
fn activate_remotely(name: &str, action: &str) {
    let parameters = glib::Variant::tuple_from_iter([
        action.to_variant(),
        Vec::<glib::Variant>::new().to_variant(),
        HashMap::<String, glib::Variant>::new().to_variant(),
    ]);
    assert!(
        actions(name, "/de/ts13/atomos/TextEditor", "Activate", &parameters),
        "{action} could not be activated"
    );
}

/// Whether the program at `name` shows its first window: the window's
/// actions are on the bus.
fn shows_a_window(name: &str) -> bool {
    actions(
        name,
        "/de/ts13/atomos/TextEditor/window/1",
        "List",
        &().to_variant(),
    )
}

/// A launch of the program from `directory`, its data and its state --
/// its drafts -- under `home`, its standard error into `error`.
fn launch(directory: &Path, home: &Path, error: &Path, arguments: &[&str]) -> Command {
    let mut command = atomos_testkit::run::command(PROGRAM);
    command
        .args(arguments)
        .current_dir(directory)
        .env("XDG_DATA_HOME", home)
        .env("XDG_STATE_HOME", home)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(error).unwrap_or_else(|error| panic!("{}", said(&error))));
    command
}

/// A process of the program the test started: stopped, should the test
/// fail before it ends.
struct Launched {
    /// The process.
    child: RefCell<Child>,
    /// Where its standard error is written.
    errors: PathBuf,
}

impl Launched {
    /// Starts `command`, whose standard error goes to `errors`.
    fn start(command: &mut Command, errors: &Path) -> Self {
        Self {
            child: RefCell::new(
                command
                    .spawn()
                    .unwrap_or_else(|error| panic!("{}", said(&error))),
            ),
            errors: errors.to_owned(),
        }
    }

    /// The process's identifier.
    fn id(&self) -> u32 {
        self.child.borrow().id()
    }

    /// How it ended, once it has.
    fn exit(&self) -> Option<std::process::ExitStatus> {
        self.child
            .borrow_mut()
            .try_wait()
            .unwrap_or_else(|error| panic!("{}", said(&error)))
    }

    /// Holds that it still runs.
    fn running(&self) {
        assert!(
            self.exit().is_none(),
            "the program ended: {}",
            read(&self.errors)
        );
    }

    /// Waits for it to end, within an answer's bound, and returns its exit
    /// code.
    fn ended(&self, what: &str) -> Option<i32> {
        let finished = run::ended(&self.child.borrow(), Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", said(&error)));
        assert!(finished, "{what} did not end: {}", read(&self.errors));
        self.exit().and_then(|status| status.code())
    }
}

impl Drop for Launched {
    fn drop(&mut self) {
        let child = self.child.get_mut();
        if child.try_wait().ok().flatten().is_none() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// The text of a file, or nothing where it cannot be read.
fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// No GLib or GTK warning or critical message in the errors of the
/// process `name`, which a failure names.
fn quiet(name: &str, errors: &str) {
    assert!(
        !errors.contains("-CRITICAL **") && !errors.contains("-WARNING **"),
        "the {name} process: {errors}"
    );
}

/// A launcher -- Files, the dock -- asks the program on the bus, by the one
/// launcher, as D-Bus activation has it (decision 0239): it answers
/// `Activate` with a token at its path (what the handler presents is
/// `restoring::activation_presents`'s to hold); it opens `uri`, which
/// its session file `state` then names; and it runs the desktop entry's
/// action, a third window.
fn launcher_asked(state: &Path, uri: &str) {
    activation::ask(SCHEMA.word(), Request::Activate, Some(activation::TOKEN))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    activation::ask(
        SCHEMA.word(),
        Request::Open(&[uri.to_owned()]),
        Some(activation::TOKEN),
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the session naming the file a launcher handed", || {
        read(state).contains(uri)
    });
    activation::ask(
        SCHEMA.word(),
        Request::Action {
            name: "new-window",
            parameter: None,
        },
        None,
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    until("the desktop entry's new window", || {
        actions(
            SCHEMA.word(),
            "/de/ts13/atomos/TextEditor/window/3",
            "List",
            &().to_variant(),
        )
    });
}

/// The first launch opens its file and owns the program's name; a later
/// launch hands it a file for a new window, another standard input given
/// twice, which it says; a launcher's `Open` on the bus hands it a file,
/// and its `ActivateAction` the desktop entry's new window; the window
/// with the modified document holds the logout off; `app.quit` keeps the
/// session and the draft, and the program ends.
fn served() {
    let services = session_manager();
    let scratch = scratch();
    let home = scratch.path().join("data");
    std::fs::create_dir(&home).unwrap_or_else(|error| panic!("{}", said(&error)));
    for name in ["first.txt", "second.txt", "launched.txt"] {
        std::fs::write(scratch.path().join(name), format!("{name}\n"))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    let uri = |name: &str| {
        gio::File::for_path(scratch.path().join(name))
            .uri()
            .to_string()
    };
    let errors = |name: &str| scratch.path().join(format!("{name}.errors"));
    let primary = Launched::start(
        &mut launch(scratch.path(), &home, &errors("primary"), &["first.txt"]),
        &errors("primary"),
    );
    until_within("the first launch owning the name", Timeout::Start, || {
        primary.running();
        daemon("NameHasOwner", &(SCHEMA.word(),).to_variant())
            .and_then(|answer| answer.get::<(bool,)>())
            .is_some_and(|(owned,)| owned)
    });
    let second = Launched::start(
        &mut launch(
            scratch.path(),
            &home,
            &errors("second"),
            &["--new-window", "+2", "second.txt"],
        ),
        &errors("second"),
    );
    assert_eq!(second.ended("the second launch"), Some(0));
    let third = Launched::start(
        launch(scratch.path(), &home, &errors("third"), &["-", "-"]).stdin(Stdio::piped()),
        &errors("third"),
    );
    let input = third.child.borrow_mut().stdin.take();
    if let Some(mut input) = input {
        std::io::Write::write_all(&mut input, b"piped text\n")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    assert_eq!(third.ended("the third launch"), Some(0));
    let said_twice = read(&errors("third"));
    assert!(
        said_twice.contains(&translated(messages::STANDARD_INPUT_TWICE)),
        "{said_twice}"
    );
    let state = home.join(SCHEMA.word()).join(model::FILE_NAME);
    until("the session naming both files", || {
        let kept = read(&state);
        kept.contains(&uri("first.txt")) && kept.contains(&uri("second.txt"))
    });
    launcher_asked(&state, &uri("launched.txt"));
    until("the logout held off for the piped text", || {
        services.inhibited().iter().any(|inhibition| {
            inhibition.flags == 1 && inhibition.why == translated(messages::UNSAVED_DOCUMENTS)
        })
    });
    activate_remotely(SCHEMA.word(), "quit");
    assert_eq!(primary.ended("the first launch"), Some(0));
    let kept = read(&state);
    assert!(kept.contains(&uri("first.txt")), "{kept}");
    assert!(kept.contains(&uri("second.txt")), "{kept}");
    let store = home.join("atomos/text-editor/drafts");
    let drafts = atomos_drafts::Store::in_directory(store.clone())
        .listed()
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .iter()
        .filter_map(|listed| draft_string(&store, listed.draft.word()))
        .collect::<Vec<_>>();
    assert!(
        drafts.iter().any(|draft| draft.starts_with("piped text")),
        "{drafts:?}"
    );
    for name in ["primary", "second", "third"] {
        quiet(name, &read(&errors(name)));
    }
}

/// Verifies: R22.13; D-20261224-1434-7. Technique: state transition -- a
/// program killed by SIGKILL once its page's draft is written and its
/// session names it, then started again. Oracle: specification -- the
/// draft reads whole after the kill, and the program started again
/// restores its page: the session it writes as it quits names the draft,
/// which still holds the text.
fn killed() {
    let scratch = scratch();
    let home = scratch.path().join("data");
    std::fs::create_dir(&home).unwrap_or_else(|error| panic!("{}", said(&error)));
    let store = home.join("atomos/text-editor/drafts");
    let state = home.join(SCHEMA.word()).join(model::FILE_NAME);
    let name = drafted_and_killed(scratch.path(), &home);
    assert!(
        draft_string(&store, &name).is_some_and(|text| text.starts_with("killed text")),
        "the draft did not read whole after the kill"
    );
    // The session the program started again writes is a file of its own:
    // a replacement is never written in place.
    let killed_session = std::fs::metadata(&state)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .ino();
    let session_watched = watched(&state);
    let owned = Rc::new(std::cell::Cell::new(false));
    let _subscription = bus().subscribe_to_signal(
        Some("org.freedesktop.DBus"),
        Some("org.freedesktop.DBus"),
        Some("NameOwnerChanged"),
        None,
        Some(SCHEMA.word()),
        gio::DBusSignalFlags::NONE,
        {
            let owned = owned.clone();
            move |_| owned.set(true)
        },
    );
    let errors = scratch.path().join("again.errors");
    let again = Launched::start(&mut launch(scratch.path(), &home, &errors, &[]), &errors);
    until_within(
        "the program started again owning its name",
        Timeout::Start,
        || {
            again.running();
            owned.get()
        },
    );
    until_within("the restored session written", Timeout::Start, || {
        again.running();
        std::fs::metadata(&state).is_ok_and(|found| found.ino() != killed_session)
            && session_page_s_draft(&state).as_deref() == Some(name.as_str())
    });
    drop(session_watched);
    activate_remotely(SCHEMA.word(), "quit");
    assert_eq!(again.ended("the program started again"), Some(0));
    let kept =
        model::read(read(&state).as_bytes()).unwrap_or_else(|error| panic!("{}", said(&error)));
    assert!(kept.shutdown, "the session was not written as ended");
    assert!(
        kept.windows
            .iter()
            .flat_map(|window| &window.pages)
            .any(|page| page.draft.as_str() == name),
        "the killed program's page was not restored"
    );
    assert!(
        draft_string(&store, &name).is_some_and(|text| text.starts_with("killed text")),
        "the restored draft lost its text"
    );
    quiet("started again", &read(&errors));
}

/// The program launched from `directory`, its data and state under `home`,
/// a page of piped text, killed by SIGKILL once that page's draft is
/// written and its session names it; the draft's name.
fn drafted_and_killed(directory: &Path, home: &Path) -> String {
    let store = home.join("atomos/text-editor/drafts");
    let state = home.join(SCHEMA.word()).join(model::FILE_NAME);
    let errors = directory.join("killed.errors");
    let first = Launched::start(
        launch(directory, home, &errors, &["-"]).stdin(Stdio::piped()),
        &errors,
    );
    let input = first.child.borrow_mut().stdin.take();
    if let Some(mut input) = input {
        std::io::Write::write_all(&mut input, b"killed text\n")
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    }
    // The test is woken by the files it waits for: the session's, then the
    // draft's index.
    let session_watched = watched(&state);
    until_within("the session naming the piped page", Timeout::Start, || {
        first.running();
        session_page_s_draft(&state).is_some()
    });
    let name = session_page_s_draft(&state).unwrap_or_else(|| panic!("no page in the session"));
    let index_watched = watched(&store.join(&name).join("index"));
    until_within("the piped text drafted", Timeout::Start, || {
        first.running();
        draft_string(&store, &name).is_some_and(|text| text.starts_with("killed text"))
    });
    drop((session_watched, index_watched));
    first
        .child
        .borrow_mut()
        .kill()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let status = first
        .child
        .borrow_mut()
        .wait()
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(status.signal(), Some(9), "{status:?}");
    name
}

/// A watch on the file at `path`, there or not yet, whose changes wake the
/// main context a test waits on.
fn watched(path: &Path) -> gio::FileMonitor {
    gio::File::for_path(path)
        .monitor_file(gio::FileMonitorFlags::NONE, gio::Cancellable::NONE)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
}

/// The draft of the first page the session file at `state` names.
fn session_page_s_draft(state: &Path) -> Option<String> {
    model::read(read(state).as_bytes()).ok().and_then(|kept| {
        kept.windows
            .iter()
            .flat_map(|window| &window.pages)
            .map(|page| page.draft.as_str().to_owned())
            .next()
    })
}

/// Verifies: R22.63. Technique: partition. Oracle: observation, the
/// windows GTK exports on the bus and the session file.
///
/// The program started by the bus as its unit starts it, a `GApplication`
/// service (decision 0239), for each request a launcher makes: asked to
/// `Open` a file, it shows exactly one window, the file's, whose one page
/// its session then keeps -- no page of a draft the program would have
/// made had it activated itself first, as a program started without the
/// service's option does; asked to `Activate`, exactly one window; either
/// ends once asked to quit, saying nothing. Asked nothing, it shows no
/// window and ends by itself once unused, saying nothing -- where a program
/// started without the service's option activates itself and runs on.
fn started_by_the_bus() {
    let scratch = scratch();
    let file = scratch.path().join("opened.txt");
    std::fs::write(&file, "opened\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let uri = gio::File::for_path(&file).uri().to_string();
    for (request, home) in [
        (Request::Open(std::slice::from_ref(&uri)), "opened"),
        (Request::Activate, "activated"),
    ] {
        let home = scratch.path().join(home);
        std::fs::create_dir(&home).unwrap_or_else(|error| panic!("{}", said(&error)));
        let served =
            activation::started_by_the_bus(Path::new(PROGRAM), SCHEMA.word(), request, |command| {
                command
                    .env("XDG_DATA_HOME", &home)
                    .env("XDG_STATE_HOME", &home);
            });
        assert_eq!(served.windows, ["1"], "{request:?}: {}", served.errors);
        assert_eq!(served.exit, Some(0), "{request:?}: {}", served.errors);
        quiet("started by the bus", &served.errors);
        if let Request::Open(_) = request {
            let kept = read(&home.join(SCHEMA.word()).join(model::FILE_NAME));
            let state = model::read(kept.as_bytes())
                .unwrap_or_else(|error| panic!("{}: {kept}", said(&error)));
            let pages: Vec<Vec<Option<&str>>> = state
                .windows
                .iter()
                .map(|window| {
                    window
                        .pages
                        .iter()
                        .map(|page| page.uri.as_ref().map(model::Uri::as_str))
                        .collect()
                })
                .collect();
            assert_eq!(pages, [[Some(uri.as_str())]], "{kept}");
        }
    }
    let home = scratch.path().join("unasked");
    std::fs::create_dir(&home).unwrap_or_else(|error| panic!("{}", said(&error)));
    let unasked =
        activation::started_by_the_bus_unasked(Path::new(PROGRAM), SCHEMA.word(), |command| {
            command
                .env("XDG_DATA_HOME", &home)
                .env("XDG_STATE_HOME", &home);
        });
    assert_eq!(unasked.exit, Some(0), "asked nothing: {}", unasked.errors);
    quiet("started by the bus, asked nothing", &unasked.errors);
}

/// A standalone process starts beside any other, owns no name, and, quit,
/// closes its windows and ends without keeping a session.
fn standalone() {
    let scratch = scratch();
    let home: PathBuf = scratch.path().join("data");
    std::fs::create_dir(&home).unwrap_or_else(|error| panic!("{}", said(&error)));
    let errors = scratch.path().join("standalone.errors");
    let announcements = Announcements::heard_on(&bus());
    let child = Launched::start(
        &mut launch(scratch.path(), &home, &errors, &["--standalone"]),
        &errors,
    );
    let name = announced_window(&child, &announcements, |name| of_process(name, child.id()));
    assert!(
        !daemon("NameHasOwner", &(SCHEMA.word(),).to_variant())
            .and_then(|answer| answer.get::<(bool,)>())
            .is_some_and(|(owned,)| owned),
        "a standalone process owns the program's name"
    );
    activate_remotely(&name, "quit");
    assert_eq!(child.ended("the standalone process"), Some(0));
    assert!(
        !home.join(SCHEMA.word()).join(model::FILE_NAME).exists(),
        "a standalone process kept the session"
    );
    quiet("standalone", &read(&errors));
}

/// A standalone process is called only once its connection to the bus has
/// started, held at the one point of the start where a call does harm:
/// this guards `announced_window`. The start is held open where a call does harm: the
/// bus has answered the process's `Hello` and lists it, and the answer is
/// held back from it ([`HeldHello`]). There the process has not announced
/// itself, and the first look for it, made in that window, calls nothing;
/// released, the process announces itself, shows its window and quits when
/// asked. No call reached it before its `Hello`'s answer was released, and
/// it said nothing -- which holds for the rest of its start, too, where a
/// call would bring GLib's critical (measurement 0183). Through the relay
/// the bus counts the process's connection as the test's own, so the
/// announcer is told by the name the relay saw, not by its process.
fn called_once_started() {
    let scratch = scratch();
    let home: PathBuf = scratch.path().join("data");
    std::fs::create_dir(&home).unwrap_or_else(|error| panic!("{}", said(&error)));
    let errors = scratch.path().join("held.errors");
    let announcements = Announcements::heard_on(&bus());
    let relay = RefCell::new(HeldHello::listening());
    let address = relay.borrow().address();
    let child = Launched::start(
        launch(scratch.path(), &home, &errors, &["--standalone"])
            .env("DBUS_SESSION_BUS_ADDRESS", address),
        &errors,
    );
    until_within("the process's Hello answered", Timeout::Start, || {
        child.running();
        let accepted = relay.borrow_mut().accepted();
        accepted && relay.borrow().held_name().is_some()
    });
    let relay = relay.into_inner();
    let name = relay
        .held_name()
        .unwrap_or_else(|| panic!("the bus gave no name"));
    assert!(
        daemon("NameHasOwner", &(name.as_str(),).to_variant())
            .and_then(|answer| answer.get::<(bool,)>())
            .is_some_and(|(listed,)| listed),
        "the bus does not list {name}"
    );
    assert_eq!(announcements.of(|sender| sender == name), None);
    // Released as the main loop first turns: after the first look.
    let releasing = Rc::new(relay);
    glib::idle_add_local_once({
        let releasing = releasing.clone();
        move || releasing.release()
    });
    let called = announced_window(&child, &announcements, |sender| sender == name);
    assert_eq!(called, name);
    activate_remotely(&name, "quit");
    assert_eq!(child.ended("the standalone process"), Some(0));
    assert_eq!(releasing.calls_ahead(), 0, "{}", read(&errors));
    quiet("standalone, held at its start", &read(&errors));
}

/// A draft's name in the Documents folder is reserved by an empty file
/// before the draft is saved there, so that the save replaces nothing but
/// it: the name a reservation holds is passed over by the next, as is one
/// a file took meanwhile. A reservation let go unused -- dropped, or
/// released -- or released after a save that failed, goes again, without
/// blocking the main loop; one written to some other way, or the draft was
/// saved to, stays, with its text.
fn reserved_names() {
    let scratch = scratch();
    let folder = save_changes::documents_folder();
    let draft = Document::new(&scratch.path().join("drafts"));
    draft.insert_at_cursor("Reserved words");
    let name = draft.suggested_name();
    let (stem, suffix) = name
        .rsplit_once('.')
        .map_or((name.as_str(), String::new()), |(stem, suffix)| {
            (stem, format!(".{suffix}"))
        });
    let numbered = |number: u32| folder.join(format!("{stem} ({number}){suffix}"));
    let reserve = |draft: &Document| {
        let draft = draft.clone();
        completed("the reservation", async move {
            save_changes::target(&draft).await
        })
        .unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let path_of = |file: &gio::File| file.path().unwrap_or_else(|| panic!("no path"));
    let read = |path: &Path| std::fs::read(path).unwrap_or_else(|error| panic!("{}", said(&error)));

    // The name reserved before the save, and passed over by the next.
    let first = reserve(&draft);
    assert_eq!(path_of(&first), folder.join(&name));
    assert_eq!(read(&folder.join(&name)), b"");
    let second = reserve(&draft);
    assert_eq!(path_of(&second), numbered(2));
    std::fs::write(numbered(3), "taken meanwhile\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let third = reserve(&draft);
    assert_eq!(path_of(&third), numbered(4));
    assert_eq!(read(&numbered(3)), b"taken meanwhile\n");
    std::fs::remove_file(numbered(3)).unwrap_or_else(|error| panic!("{}", said(&error)));

    // Let go unused: the empty file goes, in the background where dropped,
    // awaited where released; one written to some other way stays with
    // what was written.
    let release = |reservation: save_changes::Reservation| {
        completed("the release", async move { reservation.release().await });
    };
    drop(second);
    until("the unused reservation gone", || !numbered(2).exists());
    let unused = reserve(&draft);
    assert_eq!(path_of(&unused), numbered(2));
    release(unused);
    assert!(!numbered(2).exists(), "a released reservation stayed");
    let written = reserve(&draft);
    assert_eq!(path_of(&written), numbered(2));
    std::fs::write(numbered(2), "written otherwise\n")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    release(written);
    assert_eq!(read(&numbered(2)), b"written otherwise\n");
    std::fs::remove_file(numbered(2)).unwrap_or_else(|error| panic!("{}", said(&error)));

    // A save that fails: the reservation goes with it.
    let mode = |path: &Path, mode: u32| {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
            .unwrap_or_else(|error| panic!("{}", said(&error)));
    };
    let before = std::fs::metadata(&folder)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .permissions()
        .mode();
    mode(&numbered(4), 0o400);
    mode(&folder, 0o500);
    let failing = draft.clone();
    let reserved: gio::File = (*third).clone();
    let failed = completed("the failing save", async move {
        failing.save(Some(&reserved)).await.err()
    });
    mode(&folder, before);
    assert!(
        failed.is_some(),
        "the save into a closed folder was written"
    );
    assert!(numbered(4).exists());
    release(third);
    assert!(
        !numbered(4).exists(),
        "the reservation of a failed save stayed"
    );
    assert!(draft.file().is_none());

    // Saved to: it stays, with the text.
    let saving = draft.clone();
    let reservation: gio::File = (*first).clone();
    completed(
        "the save",
        async move { saving.save(Some(&reservation)).await },
    )
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    release(first);
    assert_eq!(read(&folder.join(&name)), b"Reserved words\n");
    assert!(
        draft
            .file()
            .is_some_and(|file| path_of(&file) == folder.join(&name))
    );
    std::fs::remove_file(folder.join(&name)).unwrap_or_else(|error| panic!("{}", said(&error)));
}

/// A reservation released after another program put an empty file of its
/// own in the reserved file's place -- of another time, so of another
/// entity tag -- leaves that file: only the file made for the draft goes.
fn reservation_replaced() {
    let scratch = scratch();
    let draft = Document::new(&scratch.path().join("drafts"));
    draft.insert_at_cursor("Replaced words");
    let reserving = draft.clone();
    let reserved = completed("the reservation", async move {
        save_changes::target(&reserving).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let path = reserved.path().unwrap_or_else(|| panic!("no path"));
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    std::fs::File::create(&path)
        .and_then(|other| other.set_modified(std::time::SystemTime::UNIX_EPOCH))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    completed("the release", async move { reserved.release().await });
    assert!(
        path.exists(),
        "another program's empty file in the reservation's place was deleted"
    );
    std::fs::remove_file(&path).unwrap_or_else(|error| panic!("{}", said(&error)));
    draft.set_modified(false);
}

/// A page of a document restored from a draft of `text`, of `file` where
/// given: added to `window`, read, and shown with its info bar revealed.
fn restored_page(window: &Window, drafts: &Path, text: &str, file: Option<&gio::File>) -> Page {
    let id = glib::uuid_string_random().to_string();
    seeded(drafts, &id, text.as_bytes());
    let document = Document::restored(drafts, &id, file);
    let page = Page::new(&document, &session().settings());
    window.add_page(&page, false);
    window.raise(&page);
    let reading = document.clone();
    completed("the restored draft read", async move {
        reading.load(None).await.map(|_| ())
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    let revealer = all::<gtk::Revealer>(&page)
        .into_iter()
        .find(|revealer| {
            revealer
                .child()
                .and_downcast::<adw::ViewStack>()
                .is_some_and(|stack| stack.child_by_name("failed").is_some())
        })
        .unwrap_or_else(|| panic!("the page has no info bar"));
    until("the info bar revealed", || revealer.is_child_revealed());
    page
}

/// Verifies: R22.13; clarity round 2, item 2 (one word for kept work, and
/// its time). Technique: scenario -- a restored draft, and a file's
/// restored changes. Oracle: specification -- each bar is headed "Draft
/// Restored" and names when its draft was last changed, the draft's index's
/// modification time in the person's zone as the locale writes it (`%c`);
/// each names every control it shows: the button that closes each is
/// named, not merely given a tooltip, which names nothing.
fn info_bar_named() {
    let scratch = scratch();
    let drafts = scratch.path().join("drafts");
    let window = window();
    let draft = restored_page(&window, &drafts, "kept words\n", None);
    let at = last_changed(&drafts, &draft);
    let said_at = messages::filled(messages::RESTORED_DRAFT_CHANGED, &[&at]);
    assert!(texts(&draft).contains(&said_at), "{:?}", texts(&draft));
    // The time masked: the golden holds in every zone the gate runs in.
    let tree = accessibility::tree(&draft).replace(&at, "<last change>");
    accessibility::compare(&tree, &super::golden("restored-draft", "tree.txt"))
        .unwrap_or_else(|error| panic!("restored-draft: {}", said(&error)));
    assert_eq!(accessibility::unnamed(&draft), Vec::<String>::new());
    let path = scratch.path().join("kept.txt");
    std::fs::write(&path, "on disk\n").unwrap_or_else(|error| panic!("{}", said(&error)));
    let changes = restored_page(
        &window,
        &drafts,
        "draft text\n",
        Some(&gio::File::for_path(&path)),
    );
    let said_from = messages::filled(
        messages::RESTORED_CHANGES_FROM,
        &[&last_changed(&drafts, &changes)],
    );
    assert!(
        texts(&changes).contains(&said_from),
        "{:?}",
        texts(&changes)
    );
    assert_eq!(accessibility::unnamed(&changes), Vec::<String>::new());
    for page in [draft, changes] {
        page.document().set_modified(false);
    }
    window.destroy();
}

/// When the draft of `page`'s document in `drafts` was last changed, in
/// the person's zone as the locale writes a date and a time: its index's
/// modification time, read from the file system.
fn last_changed(drafts: &Path, page: &Page) -> String {
    let index = drafts
        .join(page.document().draft_id())
        .join(atomos_drafts::INDEX);
    let seconds = std::fs::metadata(&index)
        .and_then(|found| found.modified())
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .as_secs();
    glib::DateTime::from_unix_local(i64::try_from(seconds).unwrap_or(i64::MAX))
        .and_then(|at| at.format("%c"))
        .unwrap_or_else(|error| panic!("{}", said(&error)))
        .to_string()
}

/// The text a tab's tooltip shows for `page`, its markup read as GTK
/// reads it.
fn tooltip_shown(window: &Window, page: &Page) -> String {
    let markup = window.tab_view().page(page).tooltip().unwrap_or_default();
    let (_, text, _) = gtk::pango::parse_markup(&markup, '\0')
        .unwrap_or_else(|error| panic!("{markup}: {}", said(&error)));
    text.to_string()
}

/// How many labels of `window` have `tip` as their tooltip.
fn label_tooltips(window: &Window, tip: &str) -> usize {
    all::<gtk::Label>(window)
        .iter()
        .filter(|label| label.tooltip_text().as_deref() == Some(tip))
        .count()
}

/// A tab's tooltip is Pango markup: a file whose name holds `&` and `<`
/// is shown by its path as it is, and the title and subtitle by the same
/// path as plain text; a draft's tab shows its title -- its words, which
/// hold no markup -- and its title has no tooltip; saved to a name of such
/// characters, the draft's tab shows where it now lies, as it is.
fn tooltips_escaped() {
    let scratch = scratch();
    let window = window();
    let name = "Fish & <Chips>.txt";
    let (file_page, _) = opened(&window, scratch.path(), name, b"fried\n");
    let path = scratch.path().join(name).to_string_lossy().into_owned();
    assert_eq!(tooltip_shown(&window, &file_page), path);
    assert_eq!(label_tooltips(&window, &path), 2);
    windows().new_draft(&window);
    drained();
    let draft = page(&window);
    draft.document().insert_at_cursor("Salt & <Vinegar>");
    drained();
    assert_eq!(draft.title(), "Salt Vinegar");
    assert_eq!(tooltip_shown(&window, &draft), "Salt Vinegar");
    assert_eq!(
        label_tooltips(&window, &path),
        0,
        "the file's tooltip stayed"
    );
    assert!(
        all::<gtk::Label>(&window)
            .iter()
            .all(|label| label.tooltip_text().is_none_or(|tip| !tip.contains("Salt"))),
        "a draft's title has a tooltip"
    );
    let saved = scratch.path().join("Salt & <Vinegar>.txt");
    let target = gio::File::for_path(&saved);
    let saving = draft.document();
    completed("the draft saved", async move {
        saving.save(Some(&target)).await
    })
    .unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    assert_eq!(
        tooltip_shown(&window, &draft),
        saved.to_string_lossy().into_owned()
    );
    window.destroy();
}
