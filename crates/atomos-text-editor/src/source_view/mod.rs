// SPDX-License-Identifier: GPL-3.0-or-later

//! The source view: GtkSourceView's view of a document, with the editor's
//! zoom, font and line height, its Vim input method, the white space it
//! draws, its own line actions, and the scrolling that keeps the cursor in
//! sight (GNOME Text Editor 51.0's `EditorSourceView`,
//! `src/editor-source-view.c`, its word selection from
//! `src/editor-source-iter.c`, and the space drawing and Vim set-up of
//! `src/editor-page.c` and `src/editor-page-vim.c`).
//!
//! The view's font and line height are a rule of the display's stylesheet
//! that names this view's own class (upstream gave the view a style
//! context of its own, which GTK deprecates, R5.5). The rule is written by
//! `textview_css` from the Pango description the page binds, its size
//! moved by the zoom, a whole point at a step, as upstream's.
//!
//! Improvements over upstream, each an item of the porting specification:
//!
//! - the font's family is quoted and escaped one name at a time, so a
//!   fallback list or a quote in a name cannot break the rule; its italic or
//!   oblique style is written (upstream read the style's flag but wrote the
//!   variant); `ultra-condensed` and `ultra-expanded` are spelled as CSS
//!   spells them (upstream wrote `untra-`); a size in device units stays in
//!   pixels, and a size of a fraction of a point keeps its fraction;
//! - the zoom is counted from the font the view is drawn in, the system's
//!   included (upstream counted from 11 points while the system's font was
//!   used), it never goes below one point nor above [`LARGEST_SIZE`], and a
//!   zoom the bound moves is told (upstream changed `font-scale` silently);
//! - `Ctrl+Shift+A` increments the number at the cursor as the shortcuts
//!   dialog says (`GtkTextView`'s own binding took it first, upstream #623);
//! - `Home` and `Ctrl+Home` on the first line or column scroll into the
//!   view's padding (upstream #721);
//! - a double click selects a word from the characters of the line around
//!   it alone, at most [`WORD_REACH`] on each side, so that a minified file's
//!   one long line selects at once (upstream #742).

mod imp;

use std::fmt::Write as _;

use atomos_desktop_kit::label;
use atomos_quantity_notation::Share;
use atomos_text_editor_model::editing;
use gtk::glib::translate::IntoGlib as _;
use gtk::pango;
use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

use crate::settings::DrawSpaces;

/// The size of a font whose description names none, in points: upstream's.
pub const DEFAULT_SIZE: f64 = 11.0;

/// The largest size the zoom draws a font at, in points.
pub const LARGEST_SIZE: f64 = 256.0;

/// The line height a view starts with: GSettings' default.
pub const DEFAULT_LINE_HEIGHT: f64 = 1.2;

/// How many characters on each side of a double click its word is looked
/// for in.
pub const WORD_REACH: i32 = 4096;

/// The share of the view's height that may be scrolled past the last line,
/// so that it can be read at eye height (upstream's overscroll).
const OVERSCROLL: f64 = 0.75;

/// The share of the view's width and height at its edges that a jump keeps
/// the cursor out of (upstream's `within_margin`).
const JUMP_MARGIN: f64 = 0.25;

glib::wrapper! {
    /// The view of a document.
    pub struct SourceView(ObjectSubclass<imp::SourceView>)
        @extends sourceview5::View, gtk::TextView, gtk::Widget,
        @implements gtk::Accessible, gtk::AccessibleText, gtk::Buildable, gtk::ConstraintTarget,
            gtk::Scrollable;
}

impl SourceView {
    /// Draws the text a point larger.
    pub fn zoom_in(&self) {
        self.set_font_scale(self.font_scale().saturating_add(1));
    }

    /// Draws the text a point smaller.
    pub fn zoom_out(&self) {
        self.set_font_scale(self.font_scale().saturating_sub(1));
    }

    /// Draws the text at the font's own size.
    pub fn zoom_one(&self) {
        self.set_font_scale(0);
    }

    /// The Vim input method, while the view takes Vim's keys: its `write`,
    /// `edit` and `execute-command` signals are the page's to answer. The
    /// view tells `vim` after the input method is made or gone.
    #[must_use]
    pub fn vim(&self) -> Option<sourceview5::VimIMContext> {
        self.imp()
            .vim_input
            .borrow()
            .as_ref()
            .map(|input| input.context.clone())
    }

    /// Scrolls the cursor into sight, a quarter of the view away from its
    /// edges, at the view's middle height (upstream's jump after the view
    /// is shown).
    pub fn jump_to_insert(&self) {
        let buffer = self.buffer();
        let iter = buffer.iter_at_mark(&buffer.get_insert());
        self.jump_to_iter(&iter, JUMP_MARGIN, true, 1.0, 0.5);
    }

    /// Scrolls `iter` into sight at once, without GTK's animation: as
    /// `jump_target` places it (upstream's
    /// `editor_source_view_jump_to_iter`).
    pub fn jump_to_iter(
        &self,
        iter: &gtk::TextIter,
        within_margin: f64,
        use_align: bool,
        xalign: f64,
        yalign: f64,
    ) {
        // GtkScrollable's adjustments are construct properties: a view has
        // both from its making on, its own where no scrolled window gives it
        // one.
        let horizontal = self.hadjustment().unwrap_or_default();
        let vertical = self.vadjustment().unwrap_or_default();
        let location = self.iter_location(iter);
        let visible = self.visible_rect();
        let (x, y) = jump_target(
            Area::of(&location),
            Area::of(&visible),
            Placement {
                within_margin,
                use_align,
                xalign,
                yalign,
            },
        );
        horizontal.set_value(f64::from(x));
        vertical.set_value(f64::from(y) + f64::from(self.top_margin()));
    }

    /// Writes the view's rule of the display's stylesheet again: its font,
    /// zoomed, and its line height.
    fn update_css(&self) {
        let imp = self.imp();
        let description = pango::FontDescription::from_string(&imp.font.borrow());
        let css = textview_css(
            &imp.class_name,
            &description,
            imp.font_scale.get(),
            imp.line_height.get(),
        );
        imp.provider.load_from_string(&css);
    }

    /// The size of the view's font in its unit, before the zoom.
    fn base_size(&self) -> f64 {
        font_size(&pango::FontDescription::from_string(
            &self.imp().font.borrow(),
        ))
        .0
    }

    /// Sets the white space drawn from the flags of `draw-spaces`
    /// (upstream's `on_draw_spaces_changed`).
    fn apply_draw_spaces(&self, flags: DrawSpaces) {
        let drawer = self.space_drawer();
        if flags.is_empty() {
            drawer.set_enable_matrix(false);
            return;
        }
        drawer.set_types_for_locations(
            sourceview5::SpaceLocationFlags::ALL,
            sourceview5::SpaceTypeFlags::NONE,
        );
        let mut types = sourceview5::SpaceTypeFlags::NONE;
        let mut locations = sourceview5::SpaceLocationFlags::NONE;
        if flags.contains(DrawSpaces::SPACE) {
            types |= sourceview5::SpaceTypeFlags::SPACE;
        }
        if flags.contains(DrawSpaces::TAB) {
            types |= sourceview5::SpaceTypeFlags::TAB;
        }
        if flags.contains(DrawSpaces::NEWLINE) {
            drawer.set_types_for_locations(
                sourceview5::SpaceLocationFlags::ALL,
                sourceview5::SpaceTypeFlags::NEWLINE,
            );
            types |= sourceview5::SpaceTypeFlags::NEWLINE;
        }
        if flags.contains(DrawSpaces::NBSP) {
            types |= sourceview5::SpaceTypeFlags::NBSP;
        }
        if flags.contains(DrawSpaces::LEADING) {
            locations |= sourceview5::SpaceLocationFlags::LEADING;
        }
        if flags.contains(DrawSpaces::TEXT) {
            locations |= sourceview5::SpaceLocationFlags::INSIDE_TEXT;
        }
        if flags.contains(DrawSpaces::TRAILING) {
            locations |= sourceview5::SpaceLocationFlags::TRAILING;
        }
        if !types.is_empty() && locations.is_empty() {
            locations = sourceview5::SpaceLocationFlags::ALL;
        }
        drawer.set_enable_matrix(true);
        drawer.set_types_for_locations(locations, types);
    }

    /// Selects the cursor's lines whole, or one line more where they are
    /// selected already (`buffer.select-line`, `Shift+Ctrl+L`: `Ctrl+L` is the location across the desktop, R23.9).
    fn select_line(&self) {
        let buffer = self.buffer();
        let (begin, mut end) = line_bounds(&buffer);
        if let Some((mut current_begin, mut current_end)) = buffer.selection_bounds() {
            current_begin.order(&mut current_end);
            if current_begin == begin && current_end == end {
                end.forward_line();
            }
        }
        buffer.select_range(&begin, &end);
        // Upstream redraws here, for the line cache's invalidation.
        self.queue_draw();
    }

    /// Copies the selection to the clipboard as it was read where the text
    /// is a wrapped document's ([`crate::document::Document::is_wrapped`]),
    /// the breaks it is shown with left out (the desktop's rule R12.7);
    /// whether it did.
    pub(crate) fn copied_as_read(&self) -> bool {
        let selected = self
            .buffer()
            .downcast::<crate::document::Document>()
            .ok()
            .and_then(|document| document.selected_as_read());
        let Some(selected) = selected else {
            return false;
        };
        self.clipboard().set_text(&selected);
        true
    }

    /// Deletes the cursor's lines, puts them on the primary selection, and
    /// puts the cursor on the next line's first character that is not a
    /// space (`buffer.delete-line`, `Ctrl+D`).
    fn delete_line(&self) {
        let buffer = self.buffer();
        buffer.begin_user_action();
        let (mut begin, mut end) = line_bounds(&buffer);
        // At the buffer's end the line end before the line goes, so that a
        // line appears removed.
        if end.is_end() && begin.line() == end.line() {
            begin.backward_char();
        }
        let text = buffer.slice(&begin, &end, true);
        buffer.delete(&mut begin, &mut end);
        buffer.end_user_action();
        begin.set_line_offset(0);
        while !begin.ends_line() && begin.char().is_whitespace() {
            if !begin.forward_char() {
                break;
            }
        }
        buffer.select_range(&begin, &begin);
        self.primary_clipboard().set_text(&text);
    }

    /// Duplicates the cursor's line, or every line the selection touches,
    /// below them, and moves the selection onto the copy, as one step to
    /// undo (`buffer.duplicate-line`, `Shift+Ctrl+D`); the model's
    /// [`editing::touched`] and [`editing::duplicated`] say which lines and
    /// where everything goes (upstream copied the selected text before it).
    fn duplicate_line(&self) {
        let buffer = self.buffer();
        let place = |iter: &gtk::TextIter| editing::Place {
            line: usize::try_from(iter.line()).unwrap_or(0),
            column: usize::try_from(iter.line_offset()).unwrap_or(0),
        };
        let insert = place(&buffer.iter_at_mark(&buffer.get_insert()));
        let bound = place(&buffer.iter_at_mark(&buffer.selection_bound()));
        let lines = editing::touched(insert, bound);
        // Every line asked for is the buffer's: the model's lines touched
        // and their copy, once inserted.
        let line = |index: usize| {
            let mut iter = buffer.start_iter();
            iter.set_line(i32::try_from(index).unwrap_or(i32::MAX));
            iter
        };
        let start = line(lines.first);
        let mut end = line(lines.last);
        if !end.ends_line() {
            end.forward_to_line_end();
        }
        let duplication =
            editing::duplicated(&buffer.text(&start, &end, true), lines, insert, bound);
        buffer.begin_user_action();
        buffer.insert(&mut end, &duplication.inserted);
        let at = |place: editing::Place| {
            let mut iter = line(place.line);
            iter.set_line_offset(i32::try_from(place.column).unwrap_or(0));
            iter
        };
        buffer.select_range(&at(duplication.insert), &at(duplication.bound));
        buffer.end_user_action();
    }

    /// Trims the spaces and tabs every line ends in, as one step to undo;
    /// the cursor stays where it was, or at its line's new end where it
    /// stood among them (`buffer.trim-trailing-whitespace`, the context
    /// menu's "Trim Trailing Whitespace").
    fn trim_trailing_whitespace(&self) {
        crate::document::trim_trailing_whitespace(&self.buffer(), None);
    }

    /// Adds the editor's own items to `GtkTextView`'s context menu, below
    /// its own: [`crate::messages::CONTEXT_MENU`], "Trim Trailing
    /// Whitespace" (new in the port, M12.22).
    fn add_context_menu_items(&self) {
        let menu = gio::Menu::new();
        label::append_entry(
            &menu,
            crate::messages::TRIM_TRAILING_WHITESPACE,
            "buffer.trim-trailing-whitespace",
            crate::messages::translated,
        );
        self.set_extra_menu(Some(&menu));
    }

    /// The word around `location`, from the characters of its line within
    /// [`WORD_REACH`] of it.
    fn word_around(&self, location: &gtk::TextIter) -> (gtk::TextIter, gtk::TextIter) {
        let buffer = self.buffer();
        let offset = location.line_offset();
        let mut first = *location;
        first.set_line_offset((offset - WORD_REACH).max(0));
        let mut last = *location;
        if !last.ends_line() {
            last.forward_to_line_end();
        }
        if last.offset() - location.offset() > WORD_REACH {
            last = *location;
            last.forward_chars(WORD_REACH);
        }
        let characters: Vec<char> = buffer.text(&first, &last, true).chars().collect();
        let at = usize::try_from(location.offset() - first.offset()).unwrap_or(0);
        let (start, end) = word_bounds(&characters, at);
        let mut start_iter = first;
        start_iter.forward_chars(i32::try_from(start).unwrap_or(0));
        let mut end_iter = first;
        end_iter.forward_chars(i32::try_from(end).unwrap_or(0));
        (start_iter, end_iter)
    }

    /// After a cursor movement by key: where the cursor is on the first
    /// line, or at a line's start, scrolls the view's padding into sight,
    /// once GTK has scrolled to the cursor (upstream #721).
    fn reveal_padding(&self) {
        let imp = self.imp();
        if imp.padding_source.borrow().is_some() {
            return;
        }
        let source = glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move || {
                view.imp().padding_source.replace(None);
                let buffer = view.buffer();
                let insert = buffer.iter_at_mark(&buffer.get_insert());
                if let Some(vertical) = view.vadjustment()
                    && insert.line() == 0
                    && vertical.value() <= f64::from(view.top_margin()) + 1.0
                {
                    vertical.set_value(vertical.lower());
                }
                if let Some(horizontal) = view.hadjustment()
                    && insert.starts_line()
                    && horizontal.value() <= f64::from(view.left_margin()) + 1.0
                {
                    horizontal.set_value(horizontal.lower());
                }
            }
        ));
        imp.padding_source.replace(Some(source));
    }

    /// Lets the view be scrolled three quarters of its height past the last
    /// line, once it is laid out.
    fn queue_overscroll(&self) {
        let imp = self.imp();
        if imp.overscroll_source.borrow().is_some() {
            return;
        }
        let source = glib::idle_add_local_once(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move || {
                view.imp().overscroll_source.replace(None);
                if view.is_mapped() {
                    let height = f64::from(view.visible_rect().height());
                    #[expect(
                        clippy::cast_possible_truncation,
                        reason = "a share of a height in pixels, which an i32 holds"
                    )]
                    let margin = (height * OVERSCROLL) as i32;
                    if view.bottom_margin() != margin {
                        view.set_bottom_margin(margin);
                    }
                }
            }
        ));
        imp.overscroll_source.replace(Some(source));
    }

    /// Adds the view's controllers: `Ctrl+Shift+A` before `GtkTextView`'s
    /// own binding, the context menu's click, and `Ctrl` with the wheel,
    /// which zooms.
    fn add_controllers(&self) {
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(glib::clone!(
            #[weak(rename_to = view)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, state| view.key_pressed(key, state)
        ));
        self.add_controller(keys);

        // The secondary button's single press, which opens GtkTextView's
        // context menu (gtk/gtktextview.c, its click gesture). GDK opens
        // none for one made while the primary or middle button is held;
        // such a chord moves the cursor all the same.
        let click = gtk::GestureClick::new();
        click.set_button(gtk::gdk::BUTTON_SECONDARY);
        click.connect_pressed(glib::clone!(
            #[weak(rename_to = view)]
            self,
            move |_, presses, x, y| {
                if presses == 1 {
                    view.place_for_menu(x, y);
                }
            }
        ));
        self.add_controller(click);

        let scroll = gtk::EventControllerScroll::new(gtk::EventControllerScrollFlags::VERTICAL);
        scroll.set_propagation_phase(gtk::PropagationPhase::Capture);
        scroll.connect_scroll(glib::clone!(
            #[weak(rename_to = view)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |scroll, _, dy| {
                if !scroll
                    .current_event_state()
                    .contains(gtk::gdk::ModifierType::CONTROL_MASK)
                    || dy.abs() < f64::EPSILON
                {
                    return glib::Propagation::Proceed;
                }
                if dy < 0.0 {
                    view.zoom_in();
                } else {
                    view.zoom_out();
                }
                glib::Propagation::Stop
            }
        ));
        // A touchpad's smooth scrolling zooms a step at a time while Ctrl
        // is held (upstream).
        scroll.connect_scroll_begin(|scroll| {
            scroll.set_flags(begun_scroll(scroll.current_event_state()));
        });
        scroll.connect_scroll_end(|scroll| {
            scroll.set_flags(gtk::EventControllerScrollFlags::VERTICAL);
        });
        self.add_controller(scroll);
    }

    /// A key before the view's own bindings: the key table's increment key,
    /// `Ctrl+Alt+A`, increments the number at the cursor, as the shortcuts
    /// dialog says; `Shift+Ctrl+A`, upstream's increment key (upstream
    /// #623), is `GtkTextView`'s Select None, as in every list and text of
    /// the desktop (R23.9). Vim's keys are Vim's.
    fn key_pressed(&self, key: gtk::gdk::Key, state: gtk::gdk::ModifierType) -> glib::Propagation {
        let modifiers = state
            & (gtk::gdk::ModifierType::CONTROL_MASK
                | gtk::gdk::ModifierType::SHIFT_MASK
                | gtk::gdk::ModifierType::ALT_MASK
                | gtk::gdk::ModifierType::SUPER_MASK);
        let increment =
            crate::keys::is_key_of(crate::messages::shortcuts::INCREMENT, key, modifiers);
        if increment && self.imp().vim_input.borrow().is_none() && self.is_editable() {
            self.emit_change_number(1);
            return glib::Propagation::Stop;
        }
        glib::Propagation::Proceed
    }

    /// Gives the gutter's first renderer a margin, the line numbers shown
    /// so that their renderer exists (upstream's `tweak_gutter_spacing`);
    /// the page's settings then show or hide them. A gutter's children are
    /// its renderers (upstream checked each child's type all the same).
    fn space_gutter(&self) {
        let gutter = ViewExt::gutter(self, gtk::TextWindowType::Left);
        self.set_show_line_numbers(true);
        let mut child = gutter.first_child();
        let mut index = 0;
        while let Some(renderer) = child {
            renderer.set_margin_start(if index == 0 { 4 } else { 0 });
            child = renderer.next_sibling();
            index += 1;
        }
    }

    /// Moves the cursor to `x`, `y` of the view, where a context menu was
    /// asked for, where nothing is selected, so that the menu acts there
    /// (upstream).
    pub fn place_for_menu(&self, x: f64, y: f64) {
        let buffer = self.buffer();
        if buffer.has_selection() {
            return;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a pointer's position on the widget, which an i32 holds"
        )]
        let (x, y) = (x as i32, y as i32);
        let (x, y) = self.window_to_buffer_coords(gtk::TextWindowType::Widget, x, y);
        if let Some(iter) = self.iter_at_location(x, y) {
            buffer.select_range(&iter, &iter);
        }
    }
}

/// The flags of a scroll that begins with the modifiers `state`: vertical
/// and smooth, and a step at a time while Ctrl is held, so that a
/// touchpad zooms by steps (upstream).
fn begun_scroll(state: gtk::gdk::ModifierType) -> gtk::EventControllerScrollFlags {
    if state.contains(gtk::gdk::ModifierType::CONTROL_MASK) {
        gtk::EventControllerScrollFlags::VERTICAL | gtk::EventControllerScrollFlags::DISCRETE
    } else {
        gtk::EventControllerScrollFlags::VERTICAL
    }
}

/// The cursor's or the selection's lines, from the first's start to past
/// the last's end, as upstream's `select_line` widens them; a selection of
/// whole lines is kept.
fn line_bounds(buffer: &gtk::TextBuffer) -> (gtk::TextIter, gtk::TextIter) {
    let selected = buffer.selection_bounds();
    let (mut begin, mut end) = selected.unwrap_or_else(|| {
        let insert = buffer.iter_at_mark(&buffer.get_insert());
        (insert, insert)
    });
    begin.order(&mut end);
    if selected.is_some() && begin.starts_line() && end.starts_line() && begin.line() != end.line()
    {
        return (begin, end);
    }
    if !begin.starts_line() {
        begin.set_line_offset(0);
    }
    if !end.ends_line() {
        end.forward_to_line_end();
    }
    if !end.is_end() {
        end.forward_line();
    }
    (begin, end)
}

/// What a character is for the selection of words.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    /// A letter, a digit or the underscore, which programs join words with.
    Word,
    /// White space.
    Blank,
    /// Anything else: punctuation and symbols, whose runs are words too.
    Other,
}

/// The class of `character`.
fn class(character: char) -> Class {
    if character.is_alphanumeric() || character == '_' {
        Class::Word
    } else if character.is_whitespace() {
        Class::Blank
    } else {
        Class::Other
    }
}

/// The word a double click at `at` selects in `characters`, as indices of
/// its first character and of the one after its last: the run of letters,
/// digits and underscores at or before `at`, else the run of punctuation,
/// else the run of white space between two words (upstream's custom word
/// boundaries, `src/editor-source-iter.c`).
fn word_bounds(characters: &[char], at: usize) -> (usize, usize) {
    let at = at.min(characters.len());
    let after = characters.get(at).copied().map(class);
    let before = at
        .checked_sub(1)
        .and_then(|index| characters.get(index))
        .copied()
        .map(class);
    let chosen = match (before, after) {
        (_, Some(Class::Word)) | (Some(Class::Word), _) => Class::Word,
        (_, Some(Class::Other)) | (Some(Class::Other), _) => Class::Other,
        (Some(Class::Blank), _) | (_, Some(Class::Blank)) => Class::Blank,
        (None, None) => return (at, at),
    };
    let mut start = at;
    while start > 0 && class(characters[start - 1]) == chosen {
        start -= 1;
    }
    let mut end = at;
    while end < characters.len() && class(characters[end]) == chosen {
        end += 1;
    }
    (start, end)
}

/// A rectangle in a view's buffer coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Area {
    /// Its left edge.
    x: i32,
    /// Its top edge.
    y: i32,
    /// Its width.
    width: i32,
    /// Its height.
    height: i32,
}

impl Area {
    /// GDK's rectangle as an area.
    fn of(rectangle: &gtk::gdk::Rectangle) -> Self {
        Self {
            x: rectangle.x(),
            y: rectangle.y(),
            width: rectangle.width(),
            height: rectangle.height(),
        }
    }
}

/// Where a jump places its target.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Placement {
    /// The share of the screen at each edge the target is kept out of,
    /// from 0 to 0.5.
    within_margin: f64,
    /// Whether the target is aligned, rather than moved the least into
    /// sight.
    use_align: bool,
    /// The horizontal alignment, from 0 to 1.
    xalign: f64,
    /// The vertical alignment, from 0 to 1.
    yalign: f64,
}

/// The scroll position, horizontal and vertical, that shows `target` on
/// `screen`, the part of the buffer now visible: aligned there, or moved
/// the least into sight (upstream's `editor_source_view_jump_to_iter`,
/// itself GTK's `gtk_text_view_scroll_to_iter` without its animation).
#[expect(
    clippy::cast_possible_truncation,
    reason = "shares of a screen's size in pixels, which an i32 holds, truncated as upstream's C"
)]
fn jump_target(target: Area, screen: Area, placement: Placement) -> (i32, i32) {
    let within_margin = placement.within_margin.clamp(0.0, 0.5);
    let xalign = placement.xalign.clamp(0.0, 1.0);
    let yalign = placement.yalign.clamp(0.0, 1.0);
    let current_x = screen.x;
    let current_y = screen.y;
    let x_offset = (f64::from(screen.width) * within_margin) as i32;
    let y_offset = (f64::from(screen.height) * within_margin) as i32;
    let inner = Area {
        x: screen.x + x_offset,
        y: screen.y + y_offset,
        width: (screen.width - x_offset * 2).max(1),
        height: (screen.height - y_offset * 2).max(1),
    };
    let right = inner.x + inner.width - 1;
    let bottom = inner.y + inner.height;
    let y = if placement.use_align {
        let destination = (f64::from(target.y) + f64::from(target.height) * yalign
            - f64::from(inner.height) * yalign) as i32;
        destination - inner.y + y_offset
    } else if target.y < inner.y {
        target.y - inner.y - y_offset
    } else if target.y + target.height > bottom {
        target.y + target.height - bottom + y_offset
    } else {
        0
    };
    let x = if placement.use_align {
        let destination = (f64::from(target.x) + f64::from(target.width) * xalign
            - f64::from(inner.width) * xalign) as i32;
        destination - inner.x + x_offset
    } else if target.x < inner.x {
        target.x - inner.x - x_offset
    } else if target.x + target.width > right {
        target.x + target.width - right + x_offset
    } else {
        0
    };
    (x + current_x, y + current_y)
}

/// The size of `description` and its unit: points, or pixels where the
/// description gives it in device units; upstream's 11 points where it
/// gives none.
fn font_size(description: &pango::FontDescription) -> (f64, &'static str) {
    if !description.set_fields().contains(pango::FontMask::SIZE) || description.size() <= 0 {
        return (DEFAULT_SIZE, "pt");
    }
    let size = f64::from(description.size()) / f64::from(pango::SCALE);
    if description.is_size_absolute() {
        (size, "px")
    } else {
        (size, "pt")
    }
}

/// The zoom, a whole number of points added to `size`, held where the
/// size stays within one point and [`LARGEST_SIZE`]; a zoom of 0 is always
/// kept.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a number of points between -256 and 256, which an i32 holds"
)]
fn bounded_scale(size: f64, scale: i32) -> i32 {
    let lowest = (1.0 - size).ceil().min(0.0) as i32;
    let highest = (LARGEST_SIZE - size).floor().max(0.0) as i32;
    scale.clamp(lowest, highest)
}

/// The share of its own size a font of `size` is drawn at, zoomed by
/// `scale` points.
fn zoom_level(size: f64, scale: i32) -> f64 {
    (size + f64::from(scale)).max(1.0) / size
}

/// The zoom as the menu shows it: a whole percentage, `100%` unzoomed
/// (upstream's `_editor_page_get_zoom_label`), in the language's percent
/// pattern (CONTRIBUTING §5d rule 55): German "100 %".
fn zoom_label(level: f64) -> String {
    Share::whole(level * 100.0).written(&atomos_desktop_kit::numbers::notation())
}

/// A family as a CSS string: quoted, its quotes and backslashes escaped,
/// and the control characters CSS cannot hold dropped.
fn quoted(family: &str) -> String {
    let mut quoted = String::with_capacity(family.len() + 2);
    quoted.push('"');
    for character in family.chars() {
        match character {
            '"' | '\\' => {
                quoted.push('\\');
                quoted.push(character);
            }
            character if character.is_control() => {}
            character => quoted.push(character),
        }
    }
    quoted.push('"');
    quoted
}

/// The CSS declarations of `description`, its size zoomed by `scale`
/// points (upstream's `_editor_font_description_to_css`, corrected: see
/// the module's documentation).
fn font_css(description: &pango::FontDescription, scale: i32) -> String {
    let fields = description.set_fields();
    let mut css = String::new();
    if fields.contains(pango::FontMask::FAMILY)
        && let Some(family) = description.family()
    {
        let families: Vec<String> = family
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(quoted)
            .collect();
        if !families.is_empty() {
            let _ = write!(css, "font-family:{};", families.join(","));
        }
    }
    if fields.contains(pango::FontMask::STYLE) {
        let style = match description.style() {
            pango::Style::Italic => Some("italic"),
            pango::Style::Oblique => Some("oblique"),
            pango::Style::Normal => Some("normal"),
            _ => None,
        };
        if let Some(style) = style {
            let _ = write!(css, "font-style:{style};");
        }
    }
    if fields.contains(pango::FontMask::VARIANT) {
        let variant = match description.variant() {
            pango::Variant::Normal => Some("normal"),
            pango::Variant::SmallCaps => Some("small-caps"),
            pango::Variant::AllSmallCaps => Some("all-small-caps"),
            pango::Variant::PetiteCaps => Some("petite-caps"),
            pango::Variant::AllPetiteCaps => Some("all-petite-caps"),
            pango::Variant::Unicase => Some("unicase"),
            pango::Variant::TitleCaps => Some("titling-caps"),
            _ => None,
        };
        if let Some(variant) = variant {
            let _ = write!(css, "font-variant:{variant};");
        }
    }
    if fields.contains(pango::FontMask::WEIGHT) {
        let _ = write!(
            css,
            "font-weight:{};",
            description.weight().into_glib().clamp(1, 1000)
        );
    }
    if fields.contains(pango::FontMask::STRETCH) {
        let stretch = match description.stretch() {
            pango::Stretch::UltraCondensed => Some("ultra-condensed"),
            pango::Stretch::ExtraCondensed => Some("extra-condensed"),
            pango::Stretch::Condensed => Some("condensed"),
            pango::Stretch::SemiCondensed => Some("semi-condensed"),
            pango::Stretch::Normal => Some("normal"),
            pango::Stretch::SemiExpanded => Some("semi-expanded"),
            pango::Stretch::Expanded => Some("expanded"),
            pango::Stretch::ExtraExpanded => Some("extra-expanded"),
            pango::Stretch::UltraExpanded => Some("ultra-expanded"),
            _ => None,
        };
        if let Some(stretch) = stretch {
            let _ = write!(css, "font-stretch:{stretch};");
        }
    }
    let (size, unit) = font_size(description);
    let scaled = (size + f64::from(bounded_scale(size, scale))).max(1.0);
    let _ = write!(css, "font-size:{}{unit};", number(scaled));
    css
}

/// A number as CSS writes it: at most three decimals, none where it is
/// whole, a point whatever the locale.
fn number(value: f64) -> String {
    let written = format!("{value:.3}");
    written
        .trim_end_matches('0')
        .trim_end_matches('.')
        .to_owned()
}

/// The display stylesheet's rule for the view of class `class`: its font,
/// zoomed by `scale` points, and its `line_height`.
fn textview_css(
    class: &str,
    description: &pango::FontDescription,
    scale: i32,
    line_height: f64,
) -> String {
    format!(
        "textview.{class} {{\n{}\nline-height: {};\n}}\n",
        font_css(description, scale),
        number(line_height)
    )
}

#[cfg(test)]
mod tests {
    use gtk::pango;

    use super::{
        Area, Placement, begun_scroll, bounded_scale, font_css, jump_target, number, quoted,
        textview_css, word_bounds, zoom_label, zoom_level,
    };

    fn chars(text: &str) -> Vec<char> {
        text.chars().collect()
    }

    /// A scroll begun with Ctrl held goes a step at a time, which a
    /// touchpad zooms by; one without stays smooth, whatever else is held.
    #[test]
    fn a_scroll_begun_with_ctrl_zooms_by_steps() {
        let vertical = gtk::EventControllerScrollFlags::VERTICAL;
        assert_eq!(
            begun_scroll(gtk::gdk::ModifierType::CONTROL_MASK | gtk::gdk::ModifierType::SHIFT_MASK),
            vertical | gtk::EventControllerScrollFlags::DISCRETE
        );
        assert_eq!(begun_scroll(gtk::gdk::ModifierType::empty()), vertical);
        assert_eq!(begun_scroll(gtk::gdk::ModifierType::SHIFT_MASK), vertical);
    }

    #[test]
    fn a_word_is_letters_digits_and_underscores() {
        let text = chars("let some_name2 = 4;");
        assert_eq!(word_bounds(&text, 6), (4, 14));
        assert_eq!(word_bounds(&text, 4), (4, 14));
        // At a word's end, the word before.
        assert_eq!(word_bounds(&text, 14), (4, 14));
    }

    #[test]
    fn punctuation_and_blanks_are_words_of_their_own() {
        let text = chars("call()  x");
        assert_eq!(word_bounds(&text, 5), (4, 6));
        assert_eq!(word_bounds(&text, 7), (6, 8));
        let blank = chars("a   b");
        assert_eq!(word_bounds(&blank, 2), (1, 4));
    }

    #[test]
    fn an_empty_line_selects_nothing() {
        assert_eq!(word_bounds(&[], 0), (0, 0));
        assert_eq!(word_bounds(&chars("ab"), 9), (0, 2));
    }

    #[test]
    fn letters_of_every_script_are_words() {
        let text = chars("\u{3b1}\u{3b2}\u{3b3} \u{5d0}\u{5d1}");
        assert_eq!(word_bounds(&text, 1), (0, 3));
        assert_eq!(word_bounds(&text, 4), (4, 6));
    }

    #[test]
    fn the_zoom_stays_within_one_point_and_the_largest() {
        assert_eq!(bounded_scale(11.0, -20), -10);
        assert_eq!(bounded_scale(11.0, 3), 3);
        assert_eq!(bounded_scale(11.0, 1000), 245);
        assert_eq!(bounded_scale(10.5, -20), -9);
        // A font beyond the bounds keeps its own size.
        assert_eq!(bounded_scale(300.0, 0), 0);
        assert_eq!(bounded_scale(0.5, 0), 0);
    }

    #[test]
    fn the_zoom_is_a_share_of_the_font_and_its_label_a_percentage() {
        assert!((zoom_level(10.0, 0) - 1.0).abs() < f64::EPSILON);
        assert!((zoom_level(10.0, 5) - 1.5).abs() < f64::EPSILON);
        assert!((zoom_level(10.0, -20) - 0.1).abs() < f64::EPSILON);
        assert_eq!(zoom_label(1.0), "100%");
        assert_eq!(zoom_label(13.0 / 11.0), "118%");
    }

    #[test]
    fn numbers_are_written_short_and_with_a_point() {
        assert_eq!(number(1.2), "1.2");
        assert_eq!(number(12.0), "12");
        assert_eq!(number(1.234_56), "1.235");
    }

    #[test]
    fn families_are_quoted_and_escaped() {
        assert_eq!(quoted("Source Code Pro"), "\"Source Code Pro\"");
        assert_eq!(quoted("a\"b\\c\nd"), "\"a\\\"b\\\\cd\"");
    }

    #[test]
    fn a_font_is_written_as_css() {
        // Pango's parser sets the style, variant, weight and stretch of
        // every description it reads.
        let description =
            pango::FontDescription::from_string("Monospace, Noto Mono Bold Italic Condensed 10.5");
        assert_eq!(
            font_css(&description, 2),
            "font-family:\"Monospace\",\"Noto Mono\";font-style:italic;font-variant:normal;\
             font-weight:700;font-stretch:condensed;font-size:12.5pt;"
        );
        let plain = pango::FontDescription::from_string("");
        assert_eq!(
            font_css(&plain, 0),
            "font-style:normal;font-variant:normal;font-weight:400;font-stretch:normal;font-size:11pt;"
        );
        let mut variants = pango::FontDescription::new();
        variants.set_variant(pango::Variant::SmallCaps);
        variants.set_stretch(pango::Stretch::UltraExpanded);
        variants.set_style(pango::Style::Oblique);
        variants.set_absolute_size(20.0 * f64::from(pango::SCALE));
        assert_eq!(
            font_css(&variants, -100),
            "font-style:oblique;font-variant:small-caps;font-stretch:ultra-expanded;font-size:1px;"
        );
    }

    #[test]
    fn every_variant_and_stretch_has_its_css_word() {
        for (variant, word) in [
            (pango::Variant::Normal, "normal"),
            (pango::Variant::AllSmallCaps, "all-small-caps"),
            (pango::Variant::PetiteCaps, "petite-caps"),
            (pango::Variant::AllPetiteCaps, "all-petite-caps"),
            (pango::Variant::Unicase, "unicase"),
            (pango::Variant::TitleCaps, "titling-caps"),
        ] {
            let mut description = pango::FontDescription::new();
            description.set_variant(variant);
            assert_eq!(
                font_css(&description, 0),
                format!("font-variant:{word};font-size:11pt;")
            );
        }
        for (stretch, word) in [
            (pango::Stretch::UltraCondensed, "ultra-condensed"),
            (pango::Stretch::ExtraCondensed, "extra-condensed"),
            (pango::Stretch::SemiCondensed, "semi-condensed"),
            (pango::Stretch::Normal, "normal"),
            (pango::Stretch::SemiExpanded, "semi-expanded"),
            (pango::Stretch::Expanded, "expanded"),
            (pango::Stretch::ExtraExpanded, "extra-expanded"),
        ] {
            let mut description = pango::FontDescription::new();
            description.set_stretch(stretch);
            assert_eq!(
                font_css(&description, 0),
                format!("font-stretch:{word};font-size:11pt;")
            );
        }
        let mut normal = pango::FontDescription::new();
        normal.set_style(pango::Style::Normal);
        assert_eq!(font_css(&normal, 0), "font-style:normal;font-size:11pt;");
        let mut blank = pango::FontDescription::new();
        blank.set_family(" , ");
        assert_eq!(font_css(&blank, 0), "font-size:11pt;");
    }

    #[test]
    fn a_style_variant_or_stretch_unknown_to_css_is_left_out() {
        // A value of a later Pango than the one these words were written for.
        let mut description = pango::FontDescription::new();
        description.set_style(pango::Style::__Unknown(9));
        description.set_variant(pango::Variant::__Unknown(99));
        description.set_stretch(pango::Stretch::__Unknown(99));
        assert_eq!(font_css(&description, 0), "font-size:11pt;");
    }

    #[test]
    fn the_rule_names_the_view_and_its_line_height() {
        let description = pango::FontDescription::from_string("Monospace 11");
        assert_eq!(
            textview_css("document-view-1", &description, 0, 1.2),
            "textview.document-view-1 {\nfont-family:\"Monospace\";font-style:normal;font-variant:normal;\
             font-weight:400;font-stretch:normal;font-size:11pt;\nline-height: 1.2;\n}\n"
        );
    }

    fn area(x: i32, y: i32, width: i32, height: i32) -> Area {
        Area {
            x,
            y,
            width,
            height,
        }
    }

    #[test]
    fn an_aligned_jump_centres_its_target() {
        let placement = Placement {
            within_margin: 0.25,
            use_align: true,
            xalign: 0.5,
            yalign: 0.5,
        };
        // A screen of 400 by 200 at the top; a line of 20 at 1000.
        assert_eq!(
            jump_target(area(0, 1000, 10, 20), area(0, 0, 400, 200), placement),
            (-95, 960)
        );
    }

    #[test]
    fn an_unaligned_jump_moves_the_least() {
        let placement = Placement {
            within_margin: 0.0,
            use_align: false,
            xalign: 0.0,
            yalign: 0.0,
        };
        let screen = area(0, 100, 400, 200);
        // Visible already: nothing moves.
        assert_eq!(
            jump_target(area(10, 150, 10, 20), screen, placement),
            (0, 100)
        );
        // Above: its top at the screen's top.
        assert_eq!(
            jump_target(area(10, 40, 10, 20), screen, placement),
            (0, 40)
        );
        // Below: its bottom at the screen's bottom.
        assert_eq!(
            jump_target(area(10, 400, 10, 20), screen, placement),
            (0, 220)
        );
        // Left and right of the screen.
        let wide = area(100, 100, 400, 200);
        assert_eq!(
            jump_target(area(50, 150, 10, 20), wide, placement),
            (50, 100)
        );
        assert_eq!(
            jump_target(area(600, 150, 10, 20), wide, placement),
            (211, 100)
        );
    }

    #[test]
    fn a_tiny_screen_still_has_a_pixel() {
        let placement = Placement {
            within_margin: 0.5,
            use_align: false,
            xalign: 0.0,
            yalign: 0.0,
        };
        // The screen keeps one pixel, which the target's right edge passes.
        assert_eq!(
            jump_target(area(0, 0, 1, 1), area(0, 0, 0, 0), placement),
            (1, 0)
        );
    }
}
