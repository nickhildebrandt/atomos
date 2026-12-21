// SPDX-License-Identifier: GPL-3.0-or-later

//! The workspace indicator's subclass.

use std::cell::{Cell, OnceCell, RefCell};

use adw::prelude::*;
use atomos_shell_model::workspaces::{self, Dot};
use glib::subclass::prelude::*;
use gtk::subclass::prelude::*;

use crate::workspace_item::WorkspaceItem;

/// The space between two dots (`_panel.scss`, `#panelActivities
/// StBoxLayout { spacing: 5px }`).
const SPACING: f64 = 5.0;

/// How long the active dot takes to move (`js/ui/workspacesView.js`,
/// `WORKSPACE_SWITCH_TIME`, 250 ms), eased out cubically as upstream's
/// adjustment eases.
const MOVE: u32 = 250;

/// The workspace indicator's subclass.
#[derive(Debug, Default, glib::Properties)]
#[properties(wrapper_type = super::WorkspaceDots)]
pub struct WorkspaceDots {
    /// The workspaces, of [`WorkspaceItem`].
    #[property(get, set = Self::set_model)]
    pub(super) model: RefCell<Option<gio::ListModel>>,
    /// The active position, eased between two workspaces' indices.
    #[property(get, set = Self::set_position)]
    pub(super) position: Cell<f64>,
    /// The animation that eases the position.
    pub(super) animation: OnceCell<adw::TimedAnimation>,
    /// The model's handler, while it has one.
    pub(super) handler: RefCell<Option<glib::SignalHandlerId>>,
}

impl WorkspaceDots {
    fn set_model(&self, model: Option<gio::ListModel>) {
        if let (Some(old), Some(handler)) = (self.model.take(), self.handler.take()) {
            old.disconnect(handler);
        }
        if let Some(model) = &model {
            let handler = model.connect_items_changed(glib::clone!(
                #[weak(rename_to = dots)]
                self.obj(),
                move |_, _, _, _| changed(&dots)
            ));
            self.handler.replace(Some(handler));
        }
        self.model.replace(model);
        changed(&self.obj());
    }

    fn set_position(&self, position: f64) {
        self.position.set(position);
        self.obj().queue_resize();
    }
}

/// The workspaces changed: the dots are laid out again, and the active
/// position eased to the active one.
fn changed(dots: &super::WorkspaceDots) {
    let target = active(dots);
    let animation = animation(dots);
    animation.set_value_from(dots.position());
    animation.set_value_to(target);
    animation.play();
    dots.queue_resize();
}

/// The animation that eases the dots' position, made when first needed.
fn animation(dots: &super::WorkspaceDots) -> &adw::TimedAnimation {
    dots.imp().animation.get_or_init(|| {
        let target = adw::PropertyAnimationTarget::new(dots, "position");
        adw::TimedAnimation::builder()
            .widget(dots)
            .duration(MOVE)
            .easing(adw::Easing::EaseOutCubic)
            .target(&target)
            .build()
    })
}

/// Makes the dots stand at the active one at once.
pub(super) fn settle(dots: &super::WorkspaceDots) {
    animation(dots).skip();
    dots.set_position(active(dots));
}

/// The active workspace's index, 0 where none is known.
fn active(dots: &super::WorkspaceDots) -> f64 {
    items(dots)
        .iter()
        .find(|item| item.active())
        .map_or(0.0, |item| f64::from(item.index()))
}

/// The workspaces shown.
fn items(dots: &super::WorkspaceDots) -> Vec<WorkspaceItem> {
    dots.model().map_or_default(|model| {
        model
            .iter::<WorkspaceItem>()
            .filter_map(Result::ok)
            .collect()
    })
}

/// Each dot as it looks at the position now.
pub(super) fn dots(dots: &super::WorkspaceDots) -> Vec<Dot> {
    let shown = items(dots);
    let multiplier = workspaces::width_multiplier(u32::try_from(shown.len()).unwrap_or(u32::MAX));
    let size = dots.dot_size();
    shown
        .iter()
        .map(|item| {
            let expansion = workspaces::expansion(item.index(), dots.position());
            workspaces::dot(size, expansion, multiplier)
        })
        .collect()
}

#[glib::object_subclass]
impl ObjectSubclass for WorkspaceDots {
    const NAME: &'static str = "AtomosShellWorkspaceDots";
    type Type = super::WorkspaceDots;
    type ParentType = gtk::Widget;

    fn class_init(class: &mut Self::Class) {
        class.set_css_name("workspace-dots");
        class.set_accessible_role(gtk::AccessibleRole::Presentation);
    }
}

#[glib::derived_properties]
impl ObjectImpl for WorkspaceDots {}

impl WidgetImpl for WorkspaceDots {
    fn measure(&self, orientation: gtk::Orientation, _for_size: i32) -> (i32, i32, i32, i32) {
        let obj = self.obj();
        let size = if orientation == gtk::Orientation::Horizontal {
            let shown = dots(&obj);
            let gaps = SPACING
                * f64::from(u32::try_from(shown.len().saturating_sub(1)).unwrap_or(u32::MAX));
            shown.iter().map(|dot| dot.width).sum::<f64>() + gaps
        } else {
            obj.dot_size()
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a few dots' width, far below i32's range"
        )]
        let size = size.ceil() as i32;
        (size, size, -1, -1)
    }

    fn snapshot(&self, snapshot: &gtk::Snapshot) {
        let obj = self.obj();
        let foreground = obj.color();
        let height = f64::from(obj.height());
        let size = obj.dot_size();
        let mut x = 0.0;
        for dot in dots(&obj) {
            let (width, tall) = (dot.width * dot.scale, size * dot.scale);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a dot's geometry, a few pixels, which an f32 holds exactly"
            )]
            let bounds = gtk::graphene::Rect::new(
                (x + (dot.width - width) / 2.0) as f32,
                ((height - tall) / 2.0) as f32,
                width as f32,
                tall as f32,
            );
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a dot's radius, a few pixels"
            )]
            let radius = gtk::graphene::Size::new((tall / 2.0) as f32, (tall / 2.0) as f32);
            let rounded = gtk::gsk::RoundedRect::new(bounds, radius, radius, radius, radius);
            snapshot.push_rounded_clip(&rounded);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "an opacity between 0 and 1"
            )]
            let alpha = foreground.alpha() * dot.opacity as f32;
            snapshot.append_color(&foreground.with_alpha(alpha), &bounds);
            snapshot.pop();
            x += dot.width + SPACING;
        }
    }
}
