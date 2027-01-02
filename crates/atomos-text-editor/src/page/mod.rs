// SPDX-License-Identifier: GPL-3.0-or-later

//! The page: one tab of a window, its document's text in a source view with
//! its map, the info bar above it, and the go-to-line and search bars below
//! (GNOME Text Editor 51.0's `EditorPage`).
//!
//! The page is a view of two `ViewModels`: the [`Document`] and its
//! [`PageSettings`], whose properties are bound onto the source view; the
//! preferences that are no page's own (line height, drawn spaces, snippets,
//! the Vim keys) are bound from GSettings. Saving, discarding and reading
//! again are the page's, for they ask the person through dialogs.

mod actions;
mod autosave;
mod imp;

use adw::prelude::*;
use atomos_desktop_kit::label;
use atomos_journal::message::text_editor::TEXT_EDITOR_DOCUMENT_NOT_PRINTED;
use atomos_quantity_notation::Count;
use atomos_text_editor_model::arguments::Target;
use atomos_text_editor_model::{encoding, path, position, weight};
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use crate::consent;
use crate::document::{Document, LargeFileMode};
use crate::messages::{self, filled, translated};
use crate::page_settings::PageSettings;
use crate::position_label::PositionLabel;
use crate::search_bar::{self, SearchBar};
use crate::settings::{Keybindings, enumerated, keys};
use crate::source_map::SourceMap;
use crate::source_view::SourceView;
use crate::style;

pub use actions::{GROUP, READS};

glib::wrapper! {
    /// One page: a document in its view.
    pub struct Page(ObjectSubclass<imp::Page>)
        @extends gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

impl Page {
    /// The page of `document` under the preferences `settings`.
    #[must_use]
    pub fn new(document: &Document, settings: &gio::Settings) -> Self {
        let page_settings = PageSettings::new(settings, document);
        let page: Self = glib::Object::builder()
            .property("document", document)
            .property("page-settings", &page_settings)
            .property("preferences", settings)
            .build();
        page.bind_preferences(settings);
        page
    }

    /// The source view of the text.
    #[must_use]
    pub fn view(&self) -> SourceView {
        self.imp()
            .view
            .get_or_init(|| glib::Object::new::<SourceView>())
            .clone()
    }

    /// The overview map beside the text.
    fn map(&self) -> &SourceMap {
        let imp = self.imp();
        imp.map.get_or_init(|| {
            let map: SourceMap = glib::Object::builder()
                .property("view", self.view())
                .build();
            map.set_hexpand(false);
            imp.view_box.append(&map);
            map
        })
    }

    /// The position shown a moment after a jump, over the text's end.
    fn position_label(&self) -> &PositionLabel {
        let imp = self.imp();
        imp.position_label.get_or_init(|| {
            let label: PositionLabel = glib::Object::new();
            label.set_halign(gtk::Align::End);
            label.set_valign(gtk::Align::End);
            imp.overlay.add_overlay(&label);
            label
        })
    }

    /// The search bar, in its clamp above the text; when it asks to stop,
    /// the page hides it.
    fn search_bar(&self) -> &SearchBar {
        let imp = self.imp();
        imp.search_bar.get_or_init(|| {
            let search_bar = SearchBar::new();
            search_bar.connect_local(
                "stopped",
                false,
                glib::clone!(
                    #[weak(rename_to = page)]
                    self,
                    #[upgrade_or]
                    None,
                    move |_| {
                        page.hide_search();
                        None
                    }
                ),
            );
            imp.search_clamp.set_child(Some(&search_bar));
            search_bar
        })
    }

    /// The Vim input method, while the Vim keys are on.
    #[must_use]
    pub fn vim(&self) -> Option<sourceview5::VimIMContext> {
        self.view().vim()
    }

    /// Builds the parts the template leaves to code, and follows the
    /// document.
    fn set_up(&self) {
        let imp = self.imp();
        let document = self.document();
        let view = self.view();
        view.set_buffer(Some(&document));
        view.set_auto_indent(true);
        view.set_top_margin(12);
        view.set_bottom_margin(12);
        view.set_left_margin(12);
        view.set_right_margin(12);
        view.set_monospace(true);
        view.set_smart_backspace(true);
        view.set_smart_home_end(sourceview5::SmartHomeEndType::Before);
        view.set_input_hints(gtk::InputHints::WORD_COMPLETION);
        imp.scroller.set_child(Some(&view));

        let map = self.map().clone();

        self.position_label().set_visible(false);
        self.search_bar().attach(&view);

        self.bind_page_settings(&map);
        self.follow_document();
        view.connect_font_scale_notify(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| page.update_actions()
        ));
        self.update_actions();
        self.set_up_go_to_line();
        self.update_title();
        self.update_position();
        self.update_info_bar();
        self.update_large_file_mode();
        self.update_remnant_banner();
        self.update_read_only_banner();
    }

    /// Binds the page's settings onto the view, `map` and the document.
    fn bind_page_settings(&self, map: &SourceMap) {
        let imp = self.imp();
        let settings = self.page_settings();
        let view = self.view();
        let document = self.document();
        let mut bindings = Vec::new();
        for name in [
            "tab-width",
            "indent-width",
            "insert-spaces-instead-of-tabs",
            "auto-indent",
            "show-line-numbers",
            "show-right-margin",
            "right-margin-position",
            "highlight-current-line",
            "font",
        ] {
            bindings.push(
                settings
                    .bind_property(name, &view, name)
                    .sync_create()
                    .build(),
            );
        }
        bindings.push(
            settings
                .bind_property("wrap-text", &view, "wrap-mode")
                .transform_to(|_, wrap: bool| {
                    Some(if wrap {
                        gtk::WrapMode::WordChar
                    } else {
                        gtk::WrapMode::None
                    })
                })
                .sync_create()
                .build(),
        );
        bindings.push(
            settings
                .bind_property("show-map", map, "visible")
                .sync_create()
                .build(),
        );
        for name in [
            "highlight-matching-brackets",
            "implicit-trailing-newline",
            "tab-width",
            "trim-trailing-whitespace",
        ] {
            bindings.push(
                settings
                    .bind_property(name, &document, name)
                    .sync_create()
                    .build(),
            );
        }
        imp.bindings.replace(bindings);
        let apply_scheme = glib::clone!(
            #[weak]
            document,
            move || document.set_style_scheme(style::scheme().as_ref())
        );
        apply_scheme();
        imp.style_handlers
            .replace(style::connect_changed(apply_scheme).into());
    }

    /// Binds the preferences that are no page's own onto the view.
    fn bind_preferences(&self, settings: &gio::Settings) {
        let view = self.view();
        settings
            .bind(keys::LINE_HEIGHT, &view, "line-height")
            .get()
            .build();
        settings
            .bind(keys::DRAW_SPACES, &view, "draw-spaces")
            .get()
            .build();
        settings
            .bind(keys::ENABLE_SNIPPETS, &view, "enable-snippets")
            .get()
            .build();
        let vim = glib::clone!(
            #[weak]
            view,
            move |settings: &gio::Settings, _: &str| {
                let keybindings = enumerated::<Keybindings>(settings, keys::KEYBINDINGS);
                view.set_property("vim", keybindings == Some(Keybindings::Vim));
            }
        );
        vim(settings, keys::KEYBINDINGS);
        let handler = settings.connect_changed(Some(keys::KEYBINDINGS), vim);
        self.imp()
            .preferences_handlers
            .replace(vec![(settings.clone(), handler)]);
    }

    /// Follows the document: its title, its changes, its progress, its
    /// state for the info bar, and its cursor.
    fn follow_document(&self) {
        let document = self.document();
        let mut handlers = Vec::new();
        handlers.push(document.connect_title_changed(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| page.update_title()
        )));
        handlers.push(document.connect_modified_changed(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| {
                page.notify("is-modified");
                page.update_title();
                page.update_actions();
            }
        )));
        handlers.push(document.connect_notify_local(
            None,
            glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_, spec| page.document_changed(spec.name())
            ),
        ));
        handlers.push(document.connect_cursor_moved(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| page.update_position()
        )));
        handlers.push(document.connect_changed(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| page.queue_autosave()
        )));
        handlers.push(document.connect_cursor_jumped(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| {
                page.view().jump_to_insert();
                page.show_position();
            }
        )));
        self.imp().handlers.replace(handlers);
    }

    /// A property of the document changed, named `name`: what the page shows
    /// of it follows.
    fn document_changed(&self, name: &str) {
        match name {
            "busy" | "busy-progress" => {
                self.update_progress();
                self.update_info_bar();
                self.update_actions();
            }
            "externally-modified" | "had-error" => {
                self.update_info_bar();
                self.update_actions();
                self.update_read_only_banner();
            }
            "was-restored" | "encoding-guessed" | "overwrite-refused" | "renamed-to" => {
                self.update_info_bar();
            }
            "read-only" => self.update_read_only_banner(),
            "draft-failed" => self.update_draft_banner(),
            "remnant" => self.update_remnant_banner(),
            "file" => {
                self.update_title();
                self.update_info_bar();
                self.update_actions();
            }
            "language" => self.notify("language-name"),
            "large-file" => self.update_large_file_mode(),
            _ => {}
        }
    }

    /// Says in a banner over the text that its unsaved changes could not
    /// be kept as a draft, and why, while the draft's writes fail; the
    /// journal says each failure (R13.2: a banner for a state that lasts).
    /// The banner is made the first time it is needed: the document tells a
    /// change of the state, so a failure first.
    fn update_draft_banner(&self) {
        let imp = self.imp();
        let failure = self.document().draft_failure();
        let banner = imp.draft_banner.get_or_init(|| {
            let banner = adw::Banner::new("");
            imp.column
                .insert_child_after(&banner, Some(&*imp.info_revealer));
            banner
        });
        if let Some(failure) = &failure {
            banner.set_title(&filled(
                messages::DRAFT_UNKEPT,
                &[&self.document().title(), &atomos_error::said(failure)],
            ));
        }
        banner.set_revealed(failure.is_some());
    }

    /// Says, in a banner over the text, that the document's text is only
    /// the part an earlier read in part took in, its draft and its file gone
    /// since, as long as it is (R13.2: a banner for a state that lasts):
    /// from the page's making on -- a document restored from a remnant's
    /// draft is one before its page is -- and as the state changes. The
    /// banner is made the first time it is needed.
    fn update_remnant_banner(&self) {
        let imp = self.imp();
        let document = self.document();
        if !document.remnant() && imp.remnant_banner.get().is_none() {
            return;
        }
        let banner = imp.remnant_banner.get_or_init(|| {
            let banner = adw::Banner::new("");
            imp.column
                .insert_child_after(&banner, Some(&*imp.info_revealer));
            banner
        });
        if document.remnant() {
            banner.set_title(&filled(messages::REMNANT, &[&document.title()]));
        }
        banner.set_revealed(document.remnant());
    }

    /// Says, in a banner over the text, that the person may not change the
    /// document's file, as long as they may not (R13.2: a banner for a state
    /// that lasts): from its read on, before a key is typed -- the document
    /// takes no edit of theirs meanwhile (`Document::read_only`) -- with
    /// "Save a Copy", which saves the text as another file, theirs to
    /// change. While the encoding bar is shown, the bar says it, with Save
    /// a Copy, and the banner is hidden: one bar, not two over the text
    /// (the coordinator's ruling of 2026-12-30) -- a text showing codes in
    /// the bar's one sentence, a file the person may not write in a line
    /// of its own. The banner is made the first time it is needed.
    fn update_read_only_banner(&self) {
        let imp = self.imp();
        let document = self.document();
        let read_only = document.read_only() || document.shows_codes();
        let said_by_the_bar = imp.info_revealer.reveals_child()
            && imp.info_stack.visible_child_name().as_deref() == Some("encoding");
        imp.read_only_copy_button.set_visible(read_only);
        imp.read_only_said
            .set_label(&translated(messages::READ_ONLY));
        imp.read_only_said
            .set_visible(document.read_only() && !document.shows_codes());
        let read_only = read_only && !said_by_the_bar;
        if !read_only && imp.read_only_banner.get().is_none() {
            return;
        }
        let banner = imp.read_only_banner.get_or_init(|| {
            let banner = adw::Banner::new(&translated(messages::READ_ONLY));
            label::set_banner_button(&banner, messages::SAVE_A_COPY, translated);
            banner.set_action_name(Some("page.save-as"));
            imp.column
                .insert_child_after(&banner, Some(&*imp.info_revealer));
            banner
        });
        banner.set_revealed(read_only);
    }

    /// Shows the document's large-file mode as it changes: in it, the
    /// matching brackets not highlighted and the map hidden, and a banner
    /// over the text saying why, whose button leaves the mode (R13.2: a
    /// banner for a state that lasts) -- a wrapped text's says that it is
    /// read-only, with its longest line's length, and has no button, for
    /// only a read ends its mode (the desktop's rule R12.7); outside it,
    /// both as the page's settings say. The banner is made the first time
    /// it is needed.
    fn update_large_file_mode(&self) {
        let imp = self.imp();
        let document = self.document();
        let mode = document.large_file_mode();
        if imp.large_file_mode.replace(mode) == mode {
            return;
        }
        let settings = self.page_settings().settings();
        document.set_highlight_matching_brackets(
            mode.is_none() && settings.highlight_matching_brackets,
        );
        self.map().set_visible(mode.is_none() && settings.show_map);
        let banner = imp.large_file_banner.get_or_init(|| {
            let banner = adw::Banner::new("");
            banner.connect_button_clicked(glib::clone!(
                #[weak(rename_to = page)]
                self,
                move |_| page.document().leave_large_file_mode()
            ));
            imp.column
                .insert_child_after(&banner, Some(&*imp.info_revealer));
            banner
        });
        match mode {
            Some(LargeFileMode::Wrapped(longest)) => {
                let notation = atomos_desktop_kit::numbers::notation();
                banner.set_title(&messages::counted(
                    messages::WRAPPED_LINES,
                    longest,
                    &[
                        &Count(longest).written(&notation),
                        &Count(weight::LINE_BOUND).written(&notation),
                    ],
                ));
                label::remove_banner_button(banner);
            }
            Some(LargeFileMode::LongLine) => {
                banner.set_title(&translated(messages::LONG_LINES));
                label::set_banner_button(banner, messages::HIGHLIGHT_ANYWAY, translated);
            }
            Some(LargeFileMode::Large) | None => {
                banner.set_title(&translated(messages::LARGE_DOCUMENT));
                label::set_banner_button(banner, messages::HIGHLIGHT_ANYWAY, translated);
            }
        }
        banner.set_revealed(mode.is_some());
    }

    /// The title and subtitle from the document.
    fn update_title(&self) {
        let document = self.document();
        let title = document.title();
        let subtitle = subtitle(&document);
        let imp = self.imp();
        if imp.title.replace(title.clone()) != title {
            // The text is named after its document for a screen reader.
            self.view()
                .update_property(&[gtk::accessible::Property::Label(&title)]);
            self.notify_title();
        }
        if imp.subtitle.replace(subtitle.clone()) != subtitle {
            self.notify_subtitle();
        }
    }

    /// Where `iter` stands, its line and column counted from one, as the
    /// page shows a position: its column counted on screen, tabs at their
    /// width (upstream's visual column); in a text shown wrapped, its place
    /// in the text as it was read, its column counted in characters, as a
    /// line shown in parts has no column on screen (the desktop's rule
    /// R12.7, [`Document::read_place`]).
    #[must_use]
    pub fn position_of(&self, iter: &gtk::TextIter) -> (u32, u32) {
        let document = self.document();
        let counted = |index: u64| u32::try_from(index).unwrap_or(u32::MAX).saturating_add(1);
        if document.is_wrapped() {
            let place = document.read_place(iter);
            return (counted(place.line), counted(place.column));
        }
        let line = u32::try_from(iter.line()).unwrap_or(0).saturating_add(1);
        (line, self.view().visual_column(iter).saturating_add(1))
    }

    /// The cursor's position from the document ([`Self::position_of`]).
    fn update_position(&self) {
        let document = self.document();
        let (line, column) = self.position_of(&document.iter_at_mark(&document.get_insert()));
        let text = filled(
            messages::POSITION,
            &[&line.to_string(), &column.to_string()],
        );
        if self.imp().position.replace(text.clone()) != text {
            self.notify_position();
        }
    }

    /// Shows the position for a moment after a jump, where the preferences
    /// show line numbers (upstream's `editor_page_document_cursor_jumped_cb`,
    /// which reads the application's setting, not the page's).
    fn show_position(&self) {
        if !self.preferences().boolean(keys::SHOW_LINE_NUMBERS) {
            return;
        }
        let document = self.document();
        let (line, column) = self.position_of(&document.iter_at_mark(&document.get_insert()));
        self.position_label().show(line, column);
    }

    /// The page's own actions, inserted into the page as they are made.
    fn actions(&self) -> &actions::Actions {
        self.imp().actions.get_or_init(|| {
            let made = actions::made(self);
            self.insert_action_group(GROUP, Some(&made.group));
            made
        })
    }

    /// The group of the page's `page.*` actions, which a window inserts
    /// into itself while it shows the page.
    pub(crate) fn action_group(&self) -> gio::SimpleActionGroup {
        self.actions().group.clone()
    }

    /// Enables the page's actions as the document and the view allow
    /// (`actions::enabled`): those that read or write the document only
    /// while it is idle, one read or save running at a time
    /// (`Document::load_in`), Discard Changes only while there are changes
    /// to discard, Reset Zoom only while the view is zoomed.
    fn update_actions(&self) {
        let document = self.document();
        let conditions = actions::Conditions {
            idle: !document.busy(),
            discardable: document.externally_modified()
                || (document.is_modified() && !document.is_draft()),
            zoomed: self.view().font_scale() != 0,
            has_file: !document.is_draft(),
            failed: document.read_failed(),
        };
        for (name, action) in &self.actions().named {
            action.set_enabled(actions::enabled(name, conditions));
        }
    }

    /// Shows the progress of a load or save, where it lasts.
    fn update_progress(&self) {
        let document = self.document();
        let bar = &self.imp().progress_bar;
        bar.set_fraction(document.busy_progress());
        bar.set_visible(document.busy() && document.busy_progress() < 1.0);
    }

    /// Shows the info bar's state for the document, none while it is busy
    /// (upstream's flapping guard): a save by hand refused over another
    /// program's change -- the state of a file changed elsewhere, with what
    /// the refusal says and Save a Copy --; a failed load, with Retry only
    /// where a read again may succeed (`document::retriable`); bytes read
    /// as their codes, in one sentence that says the file is open
    /// read-only, with Reopen With Encoding -- the encoding read and the
    /// whole of it are the properties' encoding row's
    /// (`messages::BYTES_SHOWN`); a file changed elsewhere, or renamed
    /// within its folder, naming its new name; a restored draft; a file
    /// whose encoding was guessed, read in the legacy set of the person's
    /// language or in the last resort, naming the encoding read
    /// ([`reading_said`]). The encoding bar's Save a Copy and its read-only
    /// line are the read-only banner's to show.
    fn update_info_bar(&self) {
        let imp = self.imp();
        let document = self.document();
        // A save by hand refused over another program's change is said
        // first: the person asked for it just now, and nothing else says it.
        let refused = document.overwrite_refused();
        imp.overwrite_refused_label.set_visible(refused);
        imp.save_copy_button.set_visible(refused);
        let renamed_to = document.renamed_to();
        imp.changed_said.set_visible(renamed_to.is_none());
        imp.renamed_said.set_visible(renamed_to.is_some());
        if let Some(renamed_to) = &renamed_to {
            imp.renamed_said.set_label(&filled(
                messages::RENAMED,
                &[&crate::document::display_name(renamed_to)],
            ));
        }
        let shown = if document.busy() {
            None
        } else if refused {
            Some("changed")
        } else if let Some(failure) = document.failure() {
            if failure.matches(sourceview5::FileLoaderError::ConversionFallback) {
                imp.shown_label
                    .set_label(&translated(messages::CODES_SHOWN));
                Some("encoding")
            } else {
                imp.failure_label.set_label(failure.message());
                imp.retry_button
                    .set_visible(crate::document::retriable(&failure));
                Some("failed")
            }
        } else if document.externally_modified() {
            Some("changed")
        } else if document.was_restored() {
            let changed = document
                .draft_changed()
                .map_or_else(String::new, changed_at);
            Some(if document.is_draft() {
                imp.restored_draft_said
                    .set_label(&filled(messages::RESTORED_DRAFT_CHANGED, &[&changed]));
                "restored-draft"
            } else {
                imp.restored_file_said
                    .set_label(&filled(messages::RESTORED_CHANGES_FROM, &[&changed]));
                "restored-file"
            })
        } else if let Some(said) = reading_said(&document) {
            imp.shown_label.set_label(&said);
            Some("encoding")
        } else {
            None
        };
        if let Some(name) = shown {
            imp.info_stack.set_visible_child_name(name);
        }
        imp.info_revealer.set_reveal_child(shown.is_some());
        self.update_read_only_banner();
    }

    /// Hides the info bar until the document's state changes again; the
    /// read-only banner says what the bar said of it.
    pub fn dismiss_info(&self) {
        self.imp().info_revealer.set_reveal_child(false);
        self.update_read_only_banner();
    }

    /// Readies the go-to-line bar: only digits and a colon are typed, and
    /// Enter goes.
    fn set_up_go_to_line(&self) {
        let entry = &self.imp().go_to_line_entry;
        entry.connect_insert_text(|entry, text, _| {
            if !text.chars().all(position::typable) {
                entry.stop_signal_emission_by_name("insert-text");
                entry.error_bell();
            }
        });
        entry.connect_activate(glib::clone!(
            #[weak(rename_to = page)]
            self,
            move |_| page.go_to_line()
        ));
    }

    /// Shows the go-to-line bar, the current line in it.
    pub fn show_go_to_line(&self) {
        let imp = self.imp();
        self.hide_search();
        let cursor = self.document().cursor();
        imp.go_to_line_entry.set_text(&cursor.line.to_string());
        imp.go_to_line_revealer.set_reveal_child(true);
        imp.go_to_line_entry.grab_focus();
    }

    /// Goes to the line the go-to-line bar names, and hides it; a line that
    /// cannot be read is said with the error bell.
    pub fn go_to_line(&self) {
        let imp = self.imp();
        if !self.go_to(&imp.go_to_line_entry.text()) {
            imp.go_to_line_entry.error_bell();
        }
    }

    /// Goes to the line, and column, `written` names as the go-to-line bar
    /// takes it (`12`, `12:4`), and hides the bar; whether it could be read.
    #[must_use = "whether the position could be read"]
    pub fn go_to(&self, written: &str) -> bool {
        let imp = self.imp();
        match position::read(written) {
            Ok(read) => {
                self.document().place_cursor_at(Target::At(read));
                imp.go_to_line_revealer.set_reveal_child(false);
                self.view().jump_to_insert();
                self.view().grab_focus();
                self.show_position();
                true
            }
            Err(_) => false,
        }
    }

    /// Shows the search bar, for replacing as well where `replace`.
    pub fn begin_search(&self, replace: bool) {
        let imp = self.imp();
        imp.go_to_line_revealer.set_reveal_child(false);
        imp.search_revealer.set_reveal_child(true);
        self.search_bar().begin(if replace {
            search_bar::Mode::Replace
        } else {
            search_bar::Mode::Search
        });
    }

    /// Moves to the next match, or the previous, from anywhere in the page
    /// (Ctrl+G, Ctrl+Shift+G): the search bar is shown first where it is
    /// hidden, and hidden after where `hide`.
    pub fn move_search(&self, forward: bool, hide: bool) {
        let imp = self.imp();
        if !imp.search_revealer.reveals_child() {
            self.begin_search(false);
        }
        if forward {
            self.search_bar().move_next(hide);
        } else {
            self.search_bar().move_previous(hide);
        }
    }

    /// Hides the search and go-to-line bars, and gives the text the focus.
    pub fn hide_search(&self) {
        let imp = self.imp();
        let shown = imp.search_revealer.reveals_child() || imp.go_to_line_revealer.reveals_child();
        if imp.search_revealer.reveals_child() {
            self.search_bar().stop();
        }
        imp.search_revealer.set_reveal_child(false);
        imp.go_to_line_revealer.set_reveal_child(false);
        if shown {
            self.view().grab_focus();
        }
    }

    /// The window the page is in.
    fn window(&self) -> Option<gtk::Window> {
        self.root().and_downcast::<gtk::Window>()
    }

    /// The session of the window the page is in.
    fn session(&self) -> Option<crate::session::Session> {
        self.root()
            .and_downcast::<crate::window::Window>()
            .and_then(|window| window.session())
    }

    /// Saves the document, through the save dialog where it has no file
    /// yet; a failure is said in an alert. Whether it was saved.
    pub async fn save(&self) -> bool {
        let document = self.document();
        if document.busy() {
            return false;
        }
        if document.is_draft() {
            return self.save_as().await;
        }
        let kept = document.charset();
        // A text showing bytes as their codes is open read-only: the
        // document refuses to write over its file, and the alert says why
        // (`Document::shows_codes`); a copy is the banner's Save a Copy.
        if !document.shows_codes() && !self.encodable().await {
            return false;
        }
        self.saved_or_kept(&kept, document.save(None).await)
    }

    /// Whether the document's encoding holds every character of its text,
    /// or the person had it saved as UTF-8 instead, once asked: a save in
    /// an encoding that cannot hold a character asks first, naming how
    /// many, with "Save as UTF-8", the default, and Cancel (Kate's "Possible
    /// Data Loss" before such a save, with the way out it lacks); the
    /// document itself refuses the save it would not hold
    /// (`Document::save`). A text showing bytes as their codes is asked
    /// about first ([`Self::codes_saved_as_asked`]).
    async fn encodable(&self) -> bool {
        let document = self.document();
        if document.shows_codes() && !self.codes_saved_as_asked().await {
            return false;
        }
        let count = document.unencodable();
        if count == 0 {
            return true;
        }
        let charset = document.encoding().charset();
        let name = atomos_text_editor_model::encoding::find(&charset)
            .map_or_else(|| charset.to_string(), |found| found.registered.to_owned());
        let dialog = adw::AlertDialog::new(
            Some(&translated(messages::SAVE_AS_UTF8_HEADING)),
            Some(&messages::counted(
                messages::UNENCODABLE_ASKED,
                u64::try_from(count).unwrap_or(u64::MAX),
                &[&count.to_string(), &name],
            )),
        );
        label::add_responses(
            &dialog,
            &[
                ("cancel", messages::CANCEL),
                ("utf-8", messages::SAVE_AS_UTF8),
            ],
            translated,
        );
        dialog.set_response_appearance("utf-8", adw::ResponseAppearance::Suggested);
        dialog.set_default_response(Some("utf-8"));
        dialog.set_close_response("cancel");
        if dialog.choose_future(Some(self)).await != "utf-8" {
            return false;
        }
        document.set_charset(atomos_text_editor_model::encoding::UTF_8.charset.to_owned());
        true
    }

    /// Whether the person has the codes shown in the place of bytes no
    /// encoding read saved as text in a copy, once asked: the copy holds the
    /// codes, not those bytes (the coordinator's ruling of 2026-12-28 on the
    /// review's finding 1); the file itself is never saved over (the ruling
    /// on U+0000, 2026-12-29). Cancel, the default, saves nothing.
    async fn codes_saved_as_asked(&self) -> bool {
        let dialog = adw::AlertDialog::new(
            Some(&translated(messages::SAVE_CODES_HEADING)),
            Some(&translated(messages::SAVE_CODES_ASKED)),
        );
        label::add_responses(
            &dialog,
            &[
                ("cancel", messages::CANCEL),
                ("codes", messages::SAVE_CODES),
            ],
            translated,
        );
        dialog.set_response_appearance("codes", adw::ResponseAppearance::Destructive);
        dialog.set_default_response(Some("cancel"));
        dialog.set_close_response("cancel");
        dialog.choose_future(Some(self)).await == "codes"
    }

    /// Saves the document as the question before closing does: to its file,
    /// or a draft to a free name of the Documents folder without a further
    /// question (upstream's `editor-save-changes-dialog.c:303-337`; the
    /// target is [`crate::save_changes::target`]), once a read or save that
    /// runs has ended: what the person asked is done, not refused. Whether
    /// it was saved; a failure is said, and the closing stops.
    pub async fn save_on_closing(&self) -> bool {
        let document = self.document();
        document.until_idle().await;
        let kept = document.charset();
        // A file showing codes is never saved over: the document refuses,
        // and the alert says why (`Document::shows_codes`).
        let over_codes = document.shows_codes() && !document.is_draft();
        if !over_codes && !self.encodable().await {
            return false;
        }
        if !document.is_draft() {
            return self.saved_or_kept(&kept, idle_save(&document, None).await);
        }
        match crate::save_changes::target(&document).await {
            Ok(target) => {
                let saved = idle_save(&document, Some(&target)).await;
                target.release().await;
                self.saved_or_kept(&kept, saved)
            }
            Err(error) => self.saved_or_kept(&kept, Err(error)),
        }
    }

    /// Saves the document where the person chooses, in the encoding and
    /// line ends they choose. Whether it was saved.
    pub async fn save_as(&self) -> bool {
        let document = self.document();
        if document.busy() {
            return false;
        }
        let dialog = gtk::FileDialog::new();
        let preferences = self.preferences();
        if let Some(parent) = document.file().and_then(|file| file.parent()) {
            dialog.set_initial_folder(Some(&parent));
        } else {
            let last = preferences.string(keys::LAST_SAVE_DIRECTORY);
            if !last.is_empty() {
                dialog.set_initial_folder(Some(&gio::File::for_uri(&last)));
            }
        }
        dialog.set_initial_name(Some(&document.suggested_name()));
        let Ok((file, encoding, line_ends)) =
            dialog.save_text_file_future(self.window().as_ref()).await
        else {
            return false;
        };
        if let Some(directory) = file.parent() {
            let _ = preferences.set_string(keys::LAST_SAVE_DIRECTORY, &directory.uri());
        }
        // A read or save begun while the dialog was open ends first: the
        // encoding and line ends chosen are set only for the save that
        // follows it at once, which is not refused then.
        document.until_idle().await;
        let kept = document.charset();
        if !encoding.is_empty()
            && encoding != "automatic"
            && sourceview5::Encoding::from_charset(&encoding).is_some()
        {
            document.set_charset(encoding.to_string());
        }
        if !self.encodable().await {
            // Not saved: the encoding it is saved in stays the one it was.
            document.set_charset(kept);
            return false;
        }
        match line_ends.as_str() {
            "\n" => document.set_newline_type(sourceview5::NewlineType::Lf),
            "\r\n" => document.set_newline_type(sourceview5::NewlineType::CrLf),
            "\r" => document.set_newline_type(sourceview5::NewlineType::Cr),
            _ => {}
        }
        self.saved_or_kept(&kept, document.save(Some(&file)).await)
    }

    /// After a save asked for in the encoding the document had, `kept`, or
    /// another -- chosen in Save As, or UTF-8 for one that could not hold
    /// the text -- as [`Self::saved`], the encoding `kept` the document's
    /// again where nothing was written: the properties go on saying the
    /// encoding the file is in. Whether it was saved.
    fn saved_or_kept(&self, kept: &str, result: Result<(), glib::Error>) -> bool {
        if result.is_err() {
            self.document().set_charset(kept.to_owned());
        }
        self.saved(result)
    }

    /// After a save: the language guessed where none was, or a failure
    /// said. A save refused over another program's change is no failure:
    /// the info bar says it, on the page shown -- the question before
    /// closing may have saved one the person does not see. Whether it was
    /// saved.
    fn saved(&self, result: Result<(), glib::Error>) -> bool {
        match result {
            Ok(()) => {
                let document = self.document();
                if document.language().is_none() {
                    document.guess_language_again();
                }
                self.resume_autosave();
                true
            }
            Err(error) if error.matches(sourceview5::FileSaverError::ExternallyModified) => {
                if let Some(window) = self.root().and_downcast::<crate::window::Window>()
                    && window.visible_page().as_ref() != Some(self)
                {
                    window.raise(self);
                }
                false
            }
            Err(error) => {
                crate::journal::document_not_saved(format_args!(
                    "a document could not be saved: {}",
                    atomos_desktop_kit::journal::said(&error)
                ));
                let dialog = adw::AlertDialog::new(
                    Some(&translated(messages::SAVE_FAILED)),
                    Some(error.message()),
                );
                label::add_responses(&dialog, &[("close", messages::CLOSE)], translated);
                dialog.present(Some(self));
                false
            }
        }
    }

    /// Discards the document's changes after asking, the one way for the
    /// menu's Discard Changes and the changed bar's Discard Changes and
    /// Reload (R23.8: a command that cannot be undone asks first, whatever
    /// its label says): it is read again from its file -- where another
    /// program renamed it, under its new name (`Document::reload`). A text
    /// with nothing to lose is read again at once (`consent::ask`). A draft
    /// has no file to go back to, and its Discard Changes is never offered
    /// (`actions::enabled`, as upstream).
    pub async fn discard_changes(&self) {
        let document = self.document();
        // The document saves itself not while the person is asked, nor
        // before the text is read again.
        self.hold_autosave();
        if let Some(consent) = consent::ask(self, &document, consent::DISCARD).await {
            // A read or save begun while the person was asked ends first,
            // and the reading again follows it at once, unrefused.
            document.until_idle().await;
            let _ = document.reload(consent, None).await;
        }
        self.release_autosave();
    }

    /// Prints the document; a failure is said in an alert, headed by what
    /// happened -- not printed, or printed without its settings kept --
    /// over why (upstream left it to a TODO).
    pub async fn print(&self) {
        let Some(window) = self.window() else {
            return;
        };
        if let Err(error) = crate::print::print(&window, self).await {
            atomos_journal::say(
                atomos_journal::Priority::Warning,
                &TEXT_EDITOR_DOCUMENT_NOT_PRINTED,
                format_args!(
                    "a document could not be printed: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
            let dialog =
                adw::AlertDialog::new(Some(&translated(error.heading())), Some(&error.told()));
            label::add_responses(&dialog, &[("close", messages::CLOSE)], translated);
            dialog.present(Some(self));
        }
    }

    /// Copies the whole text to the clipboard, a wrapped text's as it was
    /// read (the desktop's rule R12.7).
    pub fn copy_all(&self) {
        self.clipboard().set_text(&self.document().text_as_read());
    }
}

/// What the encoding bar says of a file whose encoding was guessed by the
/// step of the reading order that read it (`Document::reading`), naming
/// the encoding: read in the legacy set of the person's language, or in
/// the last resort; `None` for every other step, which guessed nothing.
fn reading_said(document: &Document) -> Option<String> {
    let (step, charset) = document.reading()?;
    let message = match step {
        encoding::Step::Legacy => messages::LEGACY_READ,
        encoding::Step::LastResort => messages::LAST_RESORT,
        encoding::Step::ByteOrderMark
        | encoding::Step::Utf8
        | encoding::Step::Unpacked
        | encoding::Step::Codes => return None,
    };
    Some(filled(
        message,
        &[&crate::encoding_dialog::name_of(&charset)],
    ))
}

/// The name of `document`'s language, or "Plain Text".
#[must_use]
pub fn language_name(document: &Document) -> String {
    document.language().map_or_else(
        || translated(messages::PLAIN_TEXT),
        |language| language.name().to_string(),
    )
}

/// Where `document`'s file lies, as the header bar shows it: its directory,
/// home-relative; "Draft" where it has none.
#[must_use]
pub fn subtitle(document: &Document) -> String {
    let Some(directory) = document.file().and_then(|file| file.parent()) else {
        return translated(messages::DRAFT);
    };
    match directory.path() {
        Some(path) if directory.is_native() => collapse(&path.to_string_lossy()),
        _ => glib::Uri::unescape_string(&directory.uri(), None::<&str>)
            .map_or_else(|| directory.uri().to_string(), |text| text.to_string()),
    }
}

/// `path` with the home directory written `~`.
fn collapse(path: &str) -> String {
    path::collapse(path, &glib::home_dir().to_string_lossy())
}

/// Saves `document` to `target`, or its own file, once no read or save
/// runs: the save then follows at once and is not refused.
async fn idle_save(document: &Document, target: Option<&gio::File>) -> Result<(), glib::Error> {
    document.until_idle().await;
    document.save(target).await
}

/// How a restored draft's bar writes when it was last changed: the
/// weekday, the day, the month and the year, and the time of day, as Files
/// writes the moment a version was kept ("Friday, 1 January 2027, 01:28");
/// never the C library's `%c`, which in the C locale a machine has by
/// default writes a log's form ("Fri Jan  1 01:28:24 2027"), its day padded
/// by a figure space.
pub const CHANGED_FORMAT: &str = "%A, %-e %B %Y, %R";

/// The moment `changed` in the person's zone, as [`CHANGED_FORMAT`]
/// writes it: when a restored draft was last changed.
#[must_use]
pub fn changed_at(changed: std::time::SystemTime) -> String {
    let seconds = changed
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    glib::DateTime::from_unix_local(seconds)
        .and_then(|at| at.format(CHANGED_FORMAT))
        .map_or_else(|_| String::new(), |text| text.to_string())
}
