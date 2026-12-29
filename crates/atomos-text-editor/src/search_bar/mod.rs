// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-search-bar.c`; ported to Rust, moves made once the
//! buffer is scanned, the selection escaped and the search's tag and handlers its own.
//!
//! The search bar: search and replace in a page's view (GNOME Text
//! Editor's `EditorSearchBar`, `src/editor-search-bar.c`).
//!
//! The page holds the bar in a revealer, [`SearchBar::attach`]es its view
//! once, calls [`SearchBar::begin`] whenever the person asks to search or
//! replace -- also while the bar is shown, which then takes the focus back
//! and switches the mode (upstream returned early, #51, #52) -- and, when
//! the bar emits `stopped`, hides it and calls [`SearchBar::stop`].
//!
//! The search lives while the bar is shown: a `GtkSourceSearchContext` on
//! the view's buffer, which highlights every match and counts them in the
//! background. The match the selection is gets a stronger tag of its own.
//! Where upstream differs:
//!
//! - a move to a match is made once the buffer is scanned, through
//!   GtkSourceView's search of the scanned region, which is quick; a move
//!   asked for earlier waits for the count. Upstream used the asynchronous
//!   search and ended a backward one with the forward one's finish (#60);
//!   the Rust binding of the asynchronous finish also reads the match's
//!   bounds where there was none.
//! - the cursor's moves update the current match once per idle moment, and
//!   clear the stronger tag only where it lies (upstream cleared the whole
//!   buffer on every move, #58);
//! - a selection taken as the search text is escaped for the mode, so that
//!   it finds itself (upstream took it raw, then unescaped it, #54), and a
//!   replacement is read alike by Replace and Replace All: unescaped as
//!   plain text, given as it is to a regular expression (#53);
//! - the tag and the buffer's handlers belong to the search, made when it
//!   begins and removed when it ends, whatever window the page is in (#61);
//! - a click on the bar that no control takes is the bar's, so that a
//!   button made insensitive for a moment does not pass a double click to
//!   the window's title bar (#59).
//!
//! Kept from upstream (docs/desktop/ports/text-editor.md): plain text reads
//! `\n`, `\t` and `\\` as escapes (D55); Enter on a match closes the bar,
//! elsewhere it moves to the next match and closes it (D57); a regular
//! expression that does not compile shows no message of its own (D56),
//! though the entry says "0 of 0" and is marked invalid (R11.3).

mod entry;
mod imp;

use atomos_gettext::Message;
use atomos_journal::message::text_editor::TEXT_EDITOR_REPLACEMENT_REFUSED;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

pub use entry::SearchEntry;

/// What the search bar does besides searching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, glib::Enum)]
#[enum_type(name = "AtomosTextEditorSearchMode")]
pub enum Mode {
    /// Searching only.
    #[default]
    Search,
    /// Searching and replacing.
    Replace,
}

/// Which way a move goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    /// To the next match.
    Forward,
    /// To the previous match.
    Backward,
}

/// The messages of the bar's code; those of its interface definitions are
/// in `data/ui/search_bar.ui` and `data/ui/search_entry.ui`.
pub(crate) fn messages() -> Vec<Message> {
    vec![entry::POSITION_OF_COUNT]
}

/// What a message of the bar's code says to its translator.
pub(crate) fn note(message: Message) -> Option<&'static str> {
    (message == entry::POSITION_OF_COUNT).then_some(
        "translators: the first %u is replaced with the current position, the second with the number of search results",
    )
}

glib::wrapper! {
    /// The search bar.
    pub struct SearchBar(ObjectSubclass<imp::SearchBar>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Default for SearchBar {
    fn default() -> Self {
        glib::Object::new()
    }
}

/// Binds the bar's class keys.
fn bind_keys(class: &mut <imp::SearchBar as ObjectSubclass>::Class) {
    for shortcut in crate::keys::shortcuts(crate::keys::SEARCH_BAR) {
        class.add_shortcut(&shortcut);
    }
}

impl SearchBar {
    /// A new search bar, searching nothing yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Joins the template's children to the search: the entries, the mode
    /// button, the options, the entry's keys, and the bar's clicks.
    fn wire(&self) {
        let imp = self.imp();
        imp.settings.set_wrap_around(true);
        imp.search_entry.text_box().connect_changed(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move |_| {
                bar.imp().scroll_to_first_match.set(true);
                bar.apply_search_text();
            }
        ));
        imp.search_entry.text_box().connect_local(
            "activate",
            false,
            glib::clone!(
                #[weak(rename_to = bar)]
                self,
                #[upgrade_or]
                None,
                move |_| {
                    bar.activate_search();
                    None
                }
            ),
        );
        imp.settings.connect_regex_enabled_notify(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move |_| bar.apply_search_text()
        ));
        imp.replace_entry.connect_changed(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move |_| bar.update()
        ));
        imp.replace_mode_button.connect_toggled(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move |button| {
                bar.set_mode(if button.is_active() {
                    Mode::Replace
                } else {
                    Mode::Search
                });
            }
        ));
        let options = gio::SimpleActionGroup::new();
        for (action, property) in [
            ("regex", "regex-enabled"),
            ("case-sensitive", "case-sensitive"),
            ("match-whole-word", "at-word-boundaries"),
        ] {
            options.add_action(&gio::PropertyAction::new(action, &imp.settings, property));
        }
        self.insert_action_group("search-options", Some(&options));
        let keys = gtk::ShortcutController::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        for shortcut in crate::keys::shortcuts(crate::keys::SEARCH_ENTRY) {
            keys.add_shortcut(shortcut);
        }
        imp.search_entry.add_controller(keys);
        self.set_mode(Mode::Search);
        self.update();
    }

    /// Searches in `view`'s buffer from now on: kept for the next
    /// [`Self::begin`], which starts the search.
    pub fn attach(&self, view: &impl IsA<sourceview5::View>) {
        let view = view.as_ref();
        let same = self
            .imp()
            .view
            .upgrade()
            .is_some_and(|attached| attached == *view);
        if !same {
            self.stop();
            self.imp().view.set(Some(view));
        }
    }

    /// Begins a search, or returns to the one shown: sets `mode`, takes a
    /// selection within one line as the text searched for, and gives the
    /// search entry the focus with its text selected.
    pub fn begin(&self, mode: Mode) {
        self.set_mode(mode);
        let Some(buffer) = self.buffer() else {
            return;
        };
        let started = self.imp().context.borrow().is_some();
        if !started {
            self.start(&buffer);
        }
        if let Some((start, end)) = buffer.selection_bounds()
            && start.line() == end.line()
            && (!started || self.match_position(&start, &end) == 0)
        {
            let selected = buffer.text(&start, &end, false);
            let escaped = if self.imp().settings.is_regex_enabled() {
                glib::Regex::escape_string(selected.as_str())
            } else {
                sourceview5::utils_escape_search_text(&selected)
            };
            self.imp().search_entry.set_text(&escaped);
        }
        self.imp().search_entry.grab_focus();
        self.imp().search_entry.select_all();
    }

    /// Moves to the next match after the selection; closes the bar after
    /// where `hide`.
    pub fn move_next(&self, hide: bool) {
        self.make_move(Direction::Forward, hide);
    }

    /// Moves to the previous match before the selection; closes the bar
    /// after where `hide`.
    pub fn move_previous(&self, hide: bool) {
        self.make_move(Direction::Backward, hide);
    }

    /// Replaces the selected match and moves to the next.
    pub fn replace_one(&self) {
        // No search, no match to replace: `can-replace` is false then.
        let Some(context) = self.context().filter(|_| self.can_replace()) else {
            return;
        };
        let buffer = context.buffer();
        let Some((mut start, mut end)) = buffer.selection_bounds() else {
            return;
        };
        let replacement = self.replacement();
        if let Err(error) = context.replace(&mut start, &mut end, &replacement) {
            atomos_journal::say(
                atomos_journal::Priority::Warning,
                &TEXT_EDITOR_REPLACEMENT_REFUSED,
                format_args!(
                    "a match could not be replaced: {}",
                    atomos_error::said(&error)
                ),
            );
            return;
        }
        buffer.select_range(&end, &end);
        self.move_next(false);
    }

    /// Replaces every match.
    pub fn replace_all(&self) {
        // No search, no match to replace: `can-replace-all` is false then.
        let Some(context) = self.context().filter(|_| self.can_replace_all()) else {
            return;
        };
        if let Err(error) = context.replace_all(&self.replacement()) {
            atomos_journal::say(
                atomos_journal::Priority::Warning,
                &TEXT_EDITOR_REPLACEMENT_REFUSED,
                format_args!(
                    "the matches could not be replaced: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    }

    /// Ends the search: its highlighting, its tag and its handlers go; the
    /// view scrolls back to the cursor where it was scrolled to a first
    /// match the cursor did not follow. Ending no search does nothing.
    pub fn stop(&self) {
        let imp = self.imp();
        imp.pending_move.set(None);
        let Some(context) = imp.context.take() else {
            return;
        };
        if imp.jump_back_on_hide.replace(false) {
            self.scroll_to_insert();
        }
        imp.scroll_to_first_match.set(false);
        context.set_highlight(false);
        let buffer = context.buffer();
        for handler in imp.buffer_handlers.take() {
            buffer.disconnect(handler);
        }
        self.move_current(&buffer, None);
        self.drop_current_tag(&buffer.tag_table());
        for (start, end) in [imp.current_range.take(), imp.saved_selection.take()]
            .into_iter()
            .flatten()
        {
            buffer.delete_mark(&start);
            buffer.delete_mark(&end);
        }
        imp.search_entry.set_occurrence_count(0);
        imp.search_entry.set_occurrence_position(-1);
        imp.search_entry.set_invalid(false);
        self.update();
    }

    /// The view's buffer, where the view is attached and still there.
    fn buffer(&self) -> Option<sourceview5::Buffer> {
        self.imp()
            .view
            .upgrade()
            .and_then(|view| view.buffer().downcast::<sourceview5::Buffer>().ok())
    }

    /// The search, while there is one.
    fn context(&self) -> Option<sourceview5::SearchContext> {
        self.imp().context.borrow().clone()
    }

    /// Starts the search in `buffer`: its context, its current-match tag and
    /// marks, the cursor to return to, and its handlers.
    fn start(&self, buffer: &sourceview5::Buffer) {
        let imp = self.imp();
        let context = sourceview5::SearchContext::new(buffer, Some(&imp.settings));
        context.connect_occurrences_count_notify(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move |context| bar.counted(context)
        ));
        context.connect_regex_error_notify(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move |context| bar.counted(context)
        ));
        let insert = buffer.iter_at_mark(&buffer.get_insert());
        let bound = buffer.iter_at_mark(&buffer.selection_bound());
        imp.offset_when_shown.set(insert.offset());
        imp.saved_selection.replace(Some((
            buffer.create_mark(None, &insert, true),
            buffer.create_mark(None, &bound, true),
        )));
        let start = buffer.start_iter();
        imp.current_range.replace(Some((
            buffer.create_mark(None, &start, true),
            buffer.create_mark(None, &start, false),
        )));
        self.style_current_tag(buffer);
        let cursor = buffer.connect_cursor_moved(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move |_| bar.schedule_update()
        ));
        let scheme = buffer.connect_style_scheme_notify(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move |buffer| bar.style_current_tag(buffer)
        ));
        imp.buffer_handlers.replace(vec![cursor, scheme]);
        imp.context.replace(Some(context));
        imp.scroll_to_first_match.set(true);
        self.apply_search_text();
        self.update();
    }

    /// Makes the current-match tag anew from the style scheme's
    /// `search-match`, opaque, above every other tag, in place of the one
    /// the buffer held (a tag takes a scheme's style once, as upstream).
    fn style_current_tag(&self, buffer: &sourceview5::Buffer) {
        let imp = self.imp();
        self.move_current(buffer, None);
        let table = buffer.tag_table();
        self.drop_current_tag(&table);
        let tag = gtk::TextTag::new(None);
        if let Some(style) = buffer
            .style_scheme()
            .and_then(|scheme| scheme.style("search-match"))
        {
            style.apply(&tag);
            if let Some(mut background) = tag.background_rgba() {
                background.set_alpha(1.0);
                tag.set_background_rgba(Some(&background));
            }
        }
        table.add(&tag);
        tag.set_priority(table.size() - 1);
        imp.current_tag.replace(Some(tag));
        self.schedule_update();
    }

    /// Hands the entry's text to the search: unescaped as plain text (D55),
    /// as it is for a regular expression; no text, no search.
    fn apply_search_text(&self) {
        let imp = self.imp();
        let typed = imp.search_entry.text();
        let text = if typed.is_empty() {
            None
        } else if imp.settings.is_regex_enabled() {
            Some(typed.to_string())
        } else {
            Some(sourceview5::utils_unescape_search_text(&typed).to_string())
        };
        imp.settings.set_search_text(text.as_deref());
    }

    /// The replacement as the search takes it: unescaped as plain text, as
    /// the search text is; for a regular expression as it is, where GLib
    /// reads its escapes and references once.
    fn replacement(&self) -> String {
        let imp = self.imp();
        let typed = imp.replace_entry.text();
        if imp.settings.is_regex_enabled() {
            typed.to_string()
        } else {
            sourceview5::utils_unescape_search_text(&typed).to_string()
        }
    }

    /// Which match `start` to `end` is, from one; 0 where it is none, -1
    /// where the buffer is not scanned yet or there is no search.
    fn match_position(&self, start: &gtk::TextIter, end: &gtk::TextIter) -> i32 {
        self.context()
            .map_or(-1, |context| context.occurrence_position(start, end))
    }

    /// Makes a move, or keeps it for when the count is known.
    fn make_move(&self, direction: Direction, hide: bool) {
        let Some(context) = self.context() else {
            return;
        };
        let imp = self.imp();
        imp.jump_back_on_hide.set(false);
        if context.occurrences_count() < 0 {
            imp.pending_move.set(Some((direction, hide)));
            return;
        }
        imp.pending_move.set(None);
        let buffer = context.buffer();
        let (start, end) = buffer.selection_bounds().unwrap_or_else(|| {
            let insert = buffer.iter_at_mark(&buffer.get_insert());
            (insert, insert)
        });
        // The search of the scanned region, which is quick; see the module.
        let found = match direction {
            Direction::Forward => context.forward(&end),
            Direction::Backward => context.backward(&start),
        };
        let Some((found_start, found_end, _)) = found else {
            return;
        };
        buffer.select_range(&found_start, &found_end);
        self.scroll_to_insert();
        if hide {
            self.request_stop();
        }
    }

    /// The count changed: the entry shows it, the view scrolls to the first
    /// match from where the search began, and a waiting move is made.
    fn counted(&self, context: &sourceview5::SearchContext) {
        let imp = self.imp();
        let count = context.occurrences_count();
        imp.search_entry
            .set_occurrence_count(u32::try_from(count).unwrap_or(0));
        let typed = !imp.search_entry.text().is_empty();
        imp.search_entry
            .set_invalid(typed && (count == 0 || context.regex_error().is_some()));
        if count > 0 && imp.scroll_to_first_match.replace(false) {
            self.scroll_to_first(context);
        }
        if count >= 0
            && let Some((direction, hide)) = imp.pending_move.take()
        {
            self.make_move(direction, hide);
        }
        self.update();
    }

    /// Scrolls the view to the first match after where the search began,
    /// leaving the cursor where it is; the search wraps around, so a search
    /// that counted a match finds one.
    fn scroll_to_first(&self, context: &sourceview5::SearchContext) {
        let from = context
            .buffer()
            .iter_at_offset(self.imp().offset_when_shown.get());
        if let Some(view) = self.imp().view.upgrade()
            && let Some((mut start, _, _)) = context.forward(&from)
        {
            view.scroll_to_iter(&mut start, 0.1, false, 0.0, 0.0);
            self.imp().jump_back_on_hide.set(true);
        }
    }

    /// Updates the current match at the main loop's next idle moment, once
    /// for a run of cursor moves.
    fn schedule_update(&self) {
        if self.imp().update_pending.replace(true) {
            return;
        }
        glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = bar)]
            self,
            move || {
                bar.imp().update_pending.set(false);
                bar.update();
            }
        ));
    }

    /// Updates what follows the selection: the current-match tag, the
    /// entry's position, and what may be done.
    fn update(&self) {
        let imp = self.imp();
        let context = self.context();
        let count = context
            .as_ref()
            .map_or(0, sourceview5::SearchContext::occurrences_count);
        let mut position = -1;
        if let Some(context) = &context {
            let buffer = context.buffer();
            let mut onto = None;
            if let Some((start, end)) = buffer.selection_bounds() {
                position = context.occurrence_position(&start, &end);
                if position > 0 {
                    onto = Some((start, end));
                }
            }
            self.move_current(&buffer, onto);
        }
        imp.search_entry.set_occurrence_position(position);
        let can_move = count > 0;
        let can_replace = can_move && position > 0;
        if imp.can_move.replace(can_move) != can_move {
            self.notify_can_move();
        }
        if imp.can_replace.replace(can_replace) != can_replace {
            self.notify_can_replace();
        }
        if imp.can_replace_all.replace(can_move) != can_move {
            self.notify_can_replace_all();
        }
        // A move is allowed while the buffer is still being scanned, and
        // waits for the count.
        let movable = context.is_some() && count != 0;
        self.action_set_enabled("search.move-next", movable);
        self.action_set_enabled("search.move-previous", movable);
        self.action_set_enabled("search.replace-one", can_replace);
        self.action_set_enabled("search.replace-all", can_move);
    }

    /// Moves the current-match tag: off the range it lies on, and onto
    /// `onto`, above every tag, where given.
    fn move_current(
        &self,
        buffer: &sourceview5::Buffer,
        onto: Option<(gtk::TextIter, gtk::TextIter)>,
    ) {
        let imp = self.imp();
        let (Some(tag), Some((first, last))) = (
            imp.current_tag.borrow().clone(),
            imp.current_range.borrow().clone(),
        ) else {
            return;
        };
        let from = buffer.iter_at_mark(&first);
        let to = buffer.iter_at_mark(&last);
        if from != to {
            buffer.remove_tag(&tag, &from, &to);
            buffer.move_mark(&last, &from);
        }
        if let Some((start, end)) = onto {
            buffer.move_mark(&first, &start);
            buffer.move_mark(&last, &end);
            tag.set_priority(buffer.tag_table().size() - 1);
            buffer.apply_tag(&tag, &start, &end);
        }
    }

    /// Removes the current-match tag from `table`, where there is one.
    fn drop_current_tag(&self, table: &gtk::TextTagTable) {
        if let Some(tag) = self.imp().current_tag.take() {
            table.remove(&tag);
        }
    }

    /// Scrolls the view to the cursor.
    fn scroll_to_insert(&self) {
        if let Some(view) = self.imp().view.upgrade() {
            view.scroll_to_mark(&view.buffer().get_insert(), 0.1, false, 0.0, 0.0);
        }
    }

    /// Enter in the search entry: on a match, closes the bar; elsewhere
    /// moves to the next match and closes it after (upstream, D57).
    fn activate_search(&self) {
        if self.context().is_none() {
            return;
        }
        if self.imp().search_entry.occurrence_position() > 0 {
            self.request_stop();
        } else {
            self.move_next(true);
        }
    }

    /// Escape: returns the cursor and the selection to where the search
    /// began, and closes the bar.
    fn cancel(&self) {
        let imp = self.imp();
        if let (Some(buffer), Some((insert, bound))) =
            (self.buffer(), imp.saved_selection.borrow().clone())
        {
            let insert = buffer.iter_at_mark(&insert);
            let bound = buffer.iter_at_mark(&bound);
            buffer.select_range(&insert, &bound);
        }
        imp.jump_back_on_hide.set(false);
        self.scroll_to_insert();
        self.request_stop();
    }

    /// Asks the page to close the bar.
    fn request_stop(&self) {
        self.emit_by_name::<()>("stopped", &[]);
    }
}
