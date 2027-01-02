// SPDX-License-Identifier: GPL-3.0-or-later

//! The source view's subclass.

use std::cell::{Cell, RefCell};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicU64, Ordering};

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::subclass::prelude::*;

use crate::keys;
use crate::settings::DrawSpaces;

/// How many views were made, which names each view's style class.
static VIEWS: AtomicU64 = AtomicU64::new(0);

/// The Vim input method while the view takes Vim's keys.
#[derive(Debug)]
pub(super) struct VimInput {
    /// The controller that hands the keys to the input method first.
    pub(super) controller: gtk::EventControllerKey,
    /// The input method.
    pub(super) context: sourceview5::VimIMContext,
    /// Its handlers, which tell the view's command texts.
    pub(super) handlers: Vec<glib::SignalHandlerId>,
}

/// The source view's subclass.
#[derive(Debug, glib::Properties)]
#[properties(wrapper_type = super::SourceView)]
pub struct SourceView {
    /// The font, as Pango describes it (`Monospace 11`).
    #[property(get, set = Self::set_font, explicit_notify)]
    pub(super) font: RefCell<String>,
    /// The points the zoom adds to the font's size.
    #[property(get, set = Self::set_font_scale, explicit_notify)]
    pub(super) font_scale: Cell<i32>,
    /// The share of its own size the font is drawn at.
    #[property(get = Self::zoom_level, type = f64)]
    zoom_level: PhantomData<f64>,
    /// The zoom as the menu shows it (`100%`).
    #[property(get = Self::zoom_label, type = String)]
    zoom_label: PhantomData<String>,
    /// The height of a line, a multiple of the font's size.
    #[property(get, set = Self::set_line_height, explicit_notify, minimum = 0.5, maximum = 10.0, default = 1.2)]
    pub(super) line_height: Cell<f64>,
    /// The white space drawn, as GSettings' `draw-spaces` holds it.
    #[property(name = "draw-spaces", get = Self::draw_spaces, set = Self::set_draw_spaces, explicit_notify, type = DrawSpaces)]
    pub(super) draw_spaces: Cell<u32>,
    /// Whether the view takes Vim's keys. Written only: the input method
    /// itself is [`super::SourceView::vim`], there while the keys are Vim's.
    #[property(set = Self::set_vim, explicit_notify, type = bool)]
    vim: PhantomData<bool>,
    /// What Vim's command bar shows (`:w`), empty without Vim.
    #[property(get = Self::command_bar_text, type = String)]
    command_bar_text: PhantomData<String>,
    /// The Vim command being typed (`d2`), empty without Vim.
    #[property(get = Self::command_text, type = String)]
    command_text: PhantomData<String>,
    /// The view's own style class, which its rule of the display's
    /// stylesheet names.
    pub(super) class_name: String,
    /// The stylesheet that holds the view's rule, one of its display's
    /// while the view lives.
    pub(super) provider: gtk::CssProvider,
    /// The Vim input method, while on.
    pub(super) vim_input: RefCell<Option<VimInput>>,
    /// The pending setting of the overscroll.
    pub(super) overscroll_source: RefCell<Option<glib::SourceId>>,
    /// The pending scroll into the padding.
    pub(super) padding_source: RefCell<Option<glib::SourceId>>,
    /// The pending jump to the cursor after the view is shown.
    pub(super) root_source: RefCell<Option<glib::SourceId>>,
    /// Whether the view has been in a window: the jump is its first
    /// window's alone.
    pub(super) rooted: Cell<bool>,
}

impl Default for SourceView {
    fn default() -> Self {
        Self {
            font: RefCell::default(),
            font_scale: Cell::new(0),
            zoom_level: PhantomData,
            zoom_label: PhantomData,
            line_height: Cell::new(super::DEFAULT_LINE_HEIGHT),
            draw_spaces: Cell::new(0),
            vim: PhantomData,
            command_bar_text: PhantomData,
            command_text: PhantomData,
            // Ordering: Relaxed -- a count that only makes each view's class name its own; the
            // read-modify-write alone yields distinct values, and nothing is published through it.
            class_name: format!("document-view-{}", VIEWS.fetch_add(1, Ordering::Relaxed)),
            provider: gtk::CssProvider::new(),
            vim_input: RefCell::new(None),
            overscroll_source: RefCell::new(None),
            padding_source: RefCell::new(None),
            root_source: RefCell::new(None),
            rooted: Cell::new(false),
        }
    }
}

#[glib::object_subclass]
impl ObjectSubclass for SourceView {
    const NAME: &'static str = "AtomosTextEditorSourceView";
    type Type = super::SourceView;
    type ParentType = sourceview5::View;

    fn class_init(class: &mut Self::Class) {
        class.install_action("buffer.select-line", None, |view, _, _| view.select_line());
        class.install_action("buffer.delete-line", None, |view, _, _| view.delete_line());
        class.install_action("buffer.duplicate-line", None, |view, _, _| {
            view.duplicate_line();
        });
        class.install_action("buffer.trim-trailing-whitespace", None, |view, _, _| {
            view.trim_trailing_whitespace();
        });
        // The view's keys are the key table's (R7.3): its own line actions,
        // and the search's moves, which the page carries.
        for shortcut in keys::shortcuts(keys::rows(keys::VIEW)) {
            class.add_shortcut(&shortcut);
        }
    }
}

#[glib::derived_properties]
impl ObjectImpl for SourceView {
    fn constructed(&self) {
        self.parent_constructed();
        let view = self.obj();
        view.add_css_class(&self.class_name);
        gtk::style_context_add_provider_for_display(
            &view.display(),
            &self.provider,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
        view.update_css();
        view.add_controllers();
        view.space_gutter();
        view.add_context_menu_items();
    }

    fn dispose(&self) {
        for source in [
            &self.overscroll_source,
            &self.padding_source,
            &self.root_source,
        ] {
            if let Some(source) = source.take() {
                source.remove();
            }
        }
        // The display the provider was added to: a view is not moved to
        // another, and removing a provider twice is no error.
        gtk::style_context_remove_provider_for_display(&self.obj().display(), &self.provider);
        if let Some(input) = self.vim_input.take() {
            for handler in input.handlers {
                input.context.disconnect(handler);
            }
            input.context.set_client_widget(None::<&gtk::Widget>);
        }
    }
}

impl WidgetImpl for SourceView {
    fn root(&self) {
        self.parent_root();
        // Once the view is in a window, the cursor is scrolled into sight,
        // after the window is laid out (upstream). In its first window
        // alone: the window's layout moves the view at a breakpoint, which
        // roots it again, and a jump then scrolled where the reader was --
        // by as much as the line the new width wraps, as the jump came
        // before GTK had laid the text out at that width or after (the
        // flake hunt, 2026-12-21). A jump still pending stays.
        if self.rooted.replace(true) {
            return;
        }
        let source = glib::idle_add_local_full(
            glib::Priority::LOW,
            glib::clone!(
                #[weak(rename_to = view)]
                self.obj(),
                #[upgrade_or]
                glib::ControlFlow::Break,
                move || {
                    view.imp().root_source.replace(None);
                    view.jump_to_insert();
                    glib::ControlFlow::Break
                }
            ),
        );
        self.root_source.replace(Some(source));
    }

    fn size_allocate(&self, width: i32, height: i32, baseline: i32) {
        self.parent_size_allocate(width, height, baseline);
        self.obj().queue_overscroll();
    }
}

impl TextViewImpl for SourceView {
    fn extend_selection(
        &self,
        granularity: gtk::TextExtendSelection,
        location: &gtk::TextIter,
        start: &mut gtk::TextIter,
        end: &mut gtk::TextIter,
    ) -> glib::ControlFlow {
        if granularity == gtk::TextExtendSelection::Word {
            let (first, last) = self.obj().word_around(location);
            *start = first;
            *end = last;
            // GDK_EVENT_STOP, which is TRUE: the selection is extended, and
            // no other handler runs. gtk-rs carries TRUE as `Continue`.
            return glib::ControlFlow::Continue;
        }
        self.parent_extend_selection(granularity, location, start, end)
    }

    fn move_cursor(&self, step: gtk::MovementStep, count: i32, extend_selection: bool) {
        self.parent_move_cursor(step, count, extend_selection);
        self.obj().reveal_padding();
    }

    // A wrapped text's selection is copied as it was read, without the
    // breaks it is shown with; cut copies it alone, as no edit goes into
    // the text (the desktop's rule R12.7).
    fn copy_clipboard(&self) {
        if !self.obj().copied_as_read() {
            self.parent_copy_clipboard();
        }
    }

    fn cut_clipboard(&self) {
        if !self.obj().copied_as_read() {
            self.parent_cut_clipboard();
        }
    }
}

impl ViewImpl for SourceView {}

impl SourceView {
    /// Sets the font, which starts the zoom again (upstream).
    fn set_font(&self, font: String) {
        if *self.font.borrow() == font {
            return;
        }
        self.font.replace(font);
        self.font_scale.set(0);
        let view = self.obj();
        view.update_css();
        view.notify_font();
        view.notify_font_scale();
        view.notify_zoom_level();
        view.notify_zoom_label();
    }

    /// Sets the zoom, held where the font's size stays within one point
    /// and the largest; the zoom the bound leaves is told.
    fn set_font_scale(&self, scale: i32) {
        let view = self.obj();
        let scale = super::bounded_scale(view.base_size(), scale);
        if self.font_scale.replace(scale) == scale {
            return;
        }
        view.update_css();
        view.notify_font_scale();
        view.notify_zoom_level();
        view.notify_zoom_label();
    }

    /// The share of its own size the font is drawn at.
    fn zoom_level(&self) -> f64 {
        super::zoom_level(self.obj().base_size(), self.font_scale.get())
    }

    /// The zoom as the menu shows it.
    fn zoom_label(&self) -> String {
        super::zoom_label(self.zoom_level())
    }

    /// Sets the height of a line.
    fn set_line_height(&self, line_height: f64) {
        if (self.line_height.replace(line_height) - line_height).abs() > f64::EPSILON {
            let view = self.obj();
            view.update_css();
            view.notify_line_height();
        }
    }

    /// The white space drawn.
    fn draw_spaces(&self) -> DrawSpaces {
        DrawSpaces::from_bits_truncate(self.draw_spaces.get())
    }

    /// Sets the white space drawn.
    fn set_draw_spaces(&self, flags: DrawSpaces) {
        if self.draw_spaces.replace(flags.bits()) != flags.bits() {
            let view = self.obj();
            view.apply_draw_spaces(flags);
            view.notify_draw_spaces();
        }
    }

    /// What Vim's command bar shows.
    fn command_bar_text(&self) -> String {
        self.vim_input
            .borrow()
            .as_ref()
            .map_or_else(String::new, |input| {
                input.context.command_bar_text().to_string()
            })
    }

    /// The Vim command being typed.
    fn command_text(&self) -> String {
        self.vim_input
            .borrow()
            .as_ref()
            .map_or_else(String::new, |input| {
                input.context.command_text().to_string()
            })
    }

    /// Makes or removes the Vim input method, which takes the keys before
    /// the view (upstream's `on_keybindings_changed_cb`); leaving Vim leaves
    /// its replace mode too.
    fn set_vim(&self, on: bool) {
        let view = self.obj();
        match (on, self.vim_input.take()) {
            (true, None) => {
                let context = sourceview5::VimIMContext::new();
                context.set_client_widget(Some(&*view));
                let controller = gtk::EventControllerKey::new();
                controller.set_propagation_phase(gtk::PropagationPhase::Capture);
                controller.set_im_context(Some(&context));
                view.add_controller(controller.clone());
                let handlers = vec![
                    context.connect_command_bar_text_notify(glib::clone!(
                        #[weak]
                        view,
                        move |_| view.notify_command_bar_text()
                    )),
                    context.connect_command_text_notify(glib::clone!(
                        #[weak]
                        view,
                        move |_| view.notify_command_text()
                    )),
                ];
                self.vim_input.replace(Some(VimInput {
                    controller,
                    context,
                    handlers,
                }));
            }
            (false, Some(input)) => {
                for handler in input.handlers {
                    input.context.disconnect(handler);
                }
                view.remove_controller(&input.controller);
                input.context.set_client_widget(None::<&gtk::Widget>);
                view.set_overwrite(false);
            }
            // Vim's keys taken already, or not: nothing changes.
            (_, unchanged) => {
                self.vim_input.replace(unchanged);
                return;
            }
        }
        view.notify_command_bar_text();
        view.notify_command_text();
        view.notify_vim();
    }
}
