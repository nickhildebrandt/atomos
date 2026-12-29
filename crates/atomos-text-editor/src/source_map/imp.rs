// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-text-editor`: `src/editor-source-map.c`; ported to Rust as a gtk-rs
//! subclass.
//!
//! The source map's subclass.

use std::cell::RefCell;
use std::marker::PhantomData;

use gtk::prelude::*;
use gtk::subclass::prelude::*;
use sourceview5::prelude::*;

/// The source map's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[properties(wrapper_type = super::SourceMap)]
#[template(file = "../../data/ui/source_map.ui")]
pub struct SourceMap {
    /// GtkSourceView's map.
    #[template_child]
    pub(super) map: TemplateChild<sourceview5::Map>,
    /// The view the map shows.
    #[property(get = Self::view, set = Self::set_view)]
    view: PhantomData<Option<sourceview5::View>>,
    /// The view the map follows, and its handler of a new buffer.
    pub(super) view_handler:
        RefCell<Option<(glib::WeakRef<sourceview5::View>, glib::SignalHandlerId)>>,
    /// The buffer the map follows, and its handler of a new style scheme.
    pub(super) buffer_handler:
        RefCell<Option<(glib::WeakRef<gtk::TextBuffer>, glib::SignalHandlerId)>>,
    /// The background painted behind the map.
    pub(super) background: RefCell<Option<gtk::gdk::RGBA>>,
}

#[glib::object_subclass]
impl ObjectSubclass for SourceMap {
    const NAME: &'static str = "AtomosTextEditorSourceMap";
    type Type = super::SourceMap;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        sourceview5::Map::ensure_type();
        class.bind_template();
        class.set_layout_manager_type::<gtk::BinLayout>();
        class.set_css_name("documentmap");
        // A picture of the text the view holds: nothing of its own to say
        // (R11.2); the map inside is hidden from assistive technology.
        class.set_accessible_role(gtk::AccessibleRole::Presentation);
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for SourceMap {
    fn dispose(&self) {
        self.release();
        self.dispose_template();
    }
}

impl WidgetImpl for SourceMap {
    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let widget = self.obj();
        if let Some(background) = self.background.borrow().as_ref()
            && background.alpha() > 0.0
        {
            #[expect(
                clippy::cast_precision_loss,
                reason = "a widget's size in pixels, far below f32's limit"
            )]
            let bounds =
                gtk::graphene::Rect::new(0.0, 0.0, widget.width() as f32, widget.height() as f32);
            snapshot.append_color(background, &bounds);
        }
        self.parent_snapshot(snapshot);
    }
}

impl SourceMap {
    /// The view the map shows.
    fn view(&self) -> Option<sourceview5::View> {
        self.map.view()
    }

    /// Shows `view` in the map, and follows its buffer.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "the Properties derive hands the value over"
    )]
    fn set_view(&self, view: Option<sourceview5::View>) {
        if self.map.view() == view {
            return;
        }
        self.release();
        let map = self.obj();
        // GtkSourceView's binding takes a view, not its absence.
        self.map.set_property("view", view.as_ref());
        if let Some(view) = &view {
            let handler = view.connect_notify_local(
                Some("buffer"),
                glib::clone!(
                    #[weak]
                    map,
                    move |_, _| map.follow_buffer()
                ),
            );
            self.view_handler.replace(Some((view.downgrade(), handler)));
        }
        map.follow_buffer();
        map.notify_view();
    }

    /// Lets go of the view and the buffer the map followed.
    fn release(&self) {
        if let Some((view, handler)) = self.view_handler.take()
            && let Some(view) = view.upgrade()
        {
            view.disconnect(handler);
        }
        if let Some((buffer, handler)) = self.buffer_handler.take()
            && let Some(buffer) = buffer.upgrade()
        {
            buffer.disconnect(handler);
        }
    }
}
