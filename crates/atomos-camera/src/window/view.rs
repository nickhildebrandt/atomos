// SPDX-License-Identifier: GPL-3.0-or-later

//! What lies over the viewfinder and beside it: the composition guidelines
//! -- the rule of thirds over the picture the viewfinder shows (upstream's
//! `guidelines_bin.rs`) -- and the cameras to choose from, by their names,
//! where three or more are connected (upstream's `camera_controls.rs`: a
//! switch for two, a menu for more).

use adw::prelude::*;
use adw::subclass::prelude::*;

use super::Window;

/// The guidelines' width, in pixels.
const LINE: f64 = 1.0;

impl Window {
    /// Draws the guidelines over the viewfinder's picture, and names the
    /// countdown's and the camera menu's toggles by their buttons, as the
    /// kit names the primary menu's.
    pub(super) fn prepare_view(&self) {
        let imp = self.imp();
        atomos_desktop_kit::accessible::name_toggle(&imp.countdown_button);
        atomos_desktop_kit::accessible::name_toggle(&imp.camera_button);
        imp.guidelines.set_draw_func(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, context, width, height| window.draw_guidelines(context, width, height)
        ));
        imp.viewfinder.connect_paintable_notify(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_| window.imp().guidelines.queue_draw()
        ));
    }

    /// The two lines across and two lines down that part the picture the
    /// viewfinder shows, in an area `width` by `height`, into thirds: over
    /// the picture as it is fitted in, not over the bars beside it.
    fn draw_guidelines(&self, context: &gtk::cairo::Context, width: i32, height: i32) {
        let (width, height) = (f64::from(width), f64::from(height));
        let ratio = self
            .imp()
            .viewfinder
            .paintable()
            .map_or(0.0, |paintable| paintable.intrinsic_aspect_ratio());
        let (shown_width, shown_height) = fitted(width, height, ratio);
        let (left, top) = ((width - shown_width) / 2.0, (height - shown_height) / 2.0);
        context.set_source_rgba(1.0, 1.0, 1.0, 0.5);
        context.set_line_width(LINE);
        for third in [1.0, 2.0] {
            let x = left + shown_width * third / 3.0;
            let y = top + shown_height * third / 3.0;
            context.move_to(x, top);
            context.line_to(x, top + shown_height);
            context.move_to(left, y);
            context.line_to(left + shown_width, y);
        }
        // A context that cannot draw leaves the viewfinder without lines.
        let _ = context.stroke();
    }

    /// The stateful action of the settings' `key`, a string or a boolean:
    /// its state the key's value, a string set by its parameter and a
    /// boolean turned by its activation.
    ///
    /// Not the settings' own action (`g_settings_create_action`): its
    /// changes reach the window's action group by a handler that outlives
    /// the window, so that a key changed after a window ended, by another
    /// window or the preferences, crashed the program (seen as a
    /// segmentation fault in `g_action_group_action_state_changed` when
    /// one window followed another). This one follows the key only while
    /// its window lives.
    pub(super) fn setting_action(&self, key: &'static str) -> gio::SimpleAction {
        let settings = self.settings();
        let value = settings.value(key);
        let boolean = value.is::<bool>();
        let action =
            gio::SimpleAction::new_stateful(key, (!boolean).then_some(value.type_()), &value);
        action.connect_activate(glib::clone!(
            #[weak]
            settings,
            move |action, parameter| {
                let wanted = match parameter {
                    Some(parameter) => parameter.clone(),
                    None => (!settings.boolean(key)).to_variant(),
                };
                crate::settings::written(settings.set_value(key, &wanted));
                action.set_state(&settings.value(key));
            }
        ));
        settings.connect_changed(
            Some(key),
            glib::clone!(
                #[weak]
                action,
                move |settings, key| action.set_state(&settings.value(key))
            ),
        );
        action
    }

    /// The stateful action that shows a camera by its key, as the menu of
    /// cameras names it.
    pub(super) fn camera_action(&self) -> gio::SimpleAction {
        let action = gio::SimpleAction::new_stateful(
            "camera",
            Some(glib::VariantTy::STRING),
            &String::new().to_variant(),
        );
        action.connect_activate(glib::clone!(
            #[weak(rename_to = window)]
            self,
            move |_, key| {
                // The action's type is a string.
                window.choose_camera(key.and_then(glib::Variant::str).unwrap_or_default());
            }
        ));
        action
    }

    /// The menu of cameras made anew: each listed camera by its name.
    pub(super) fn cameras_listed(&self) {
        let imp = self.imp();
        let menu = &*imp.camera_menu;
        menu.remove_all();
        for listed in imp.cameras.borrow().iter() {
            #[expect(
                clippy::disallowed_methods,
                reason = "the camera menu's entry names a camera, by its own name (ci/owners.tsv)"
            )]
            let item = gio::MenuItem::new(Some(&listed.camera.name), None);
            item.set_action_and_target_value(
                Some("win.camera"),
                Some(&listed.camera.key.to_variant()),
            );
            menu.append_item(&item);
        }
    }

    /// The camera shown is the menu's chosen one.
    pub(super) fn camera_chosen(&self) {
        let key = self.current().unwrap_or_default();
        gio::prelude::ActionGroupExt::change_action_state(self, "camera", &key.to_variant());
    }
}

/// The size a picture of aspect `ratio` (its width over its height) takes
/// fitted whole into an area `width` by `height`, as the viewfinder's
/// `contain` fits it; the whole area where the ratio is not known.
fn fitted(width: f64, height: f64, ratio: f64) -> (f64, f64) {
    if ratio <= 0.0 || width <= 0.0 || height <= 0.0 {
        (width, height)
    } else if width / height > ratio {
        (height * ratio, height)
    } else {
        (width, width / ratio)
    }
}

#[cfg(test)]
mod tests {
    use super::fitted;

    #[test]
    fn a_picture_is_fitted_whole_into_the_area_as_contain_fits_it() {
        // A 4:3 picture in a wide area: bars at the sides.
        assert_eq!(fitted(800.0, 300.0, 4.0 / 3.0), (400.0, 300.0));
        // A 16:9 picture in a tall area: bars above and below.
        assert_eq!(fitted(320.0, 600.0, 16.0 / 9.0), (320.0, 180.0));
        // The ratio of the area itself: the whole area.
        assert_eq!(fitted(400.0, 300.0, 4.0 / 3.0), (400.0, 300.0));
        // No picture, or an area of nothing: the whole area.
        assert_eq!(fitted(400.0, 300.0, 0.0), (400.0, 300.0));
        assert_eq!(fitted(0.0, 300.0, 1.5), (0.0, 300.0));
        assert_eq!(fitted(400.0, 0.0, 1.5), (400.0, 0.0));
    }
}
