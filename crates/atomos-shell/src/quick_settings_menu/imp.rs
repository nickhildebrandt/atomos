// SPDX-License-Identifier: GPL-3.0-or-later

//! The quick settings menu's subclass.

use std::cell::{Cell, RefCell};

use atomos_desktop_kit::label;
use atomos_shell_model::quick_settings::{Action, Direction, Item};
use glib::prelude::*;
use glib::subclass::prelude::*;
use gtk::prelude::*;
use gtk::subclass::prelude::*;

use crate::messages;
use crate::quick_menu_toggle::QuickMenuToggle;
use crate::quick_settings::QuickSettings;
use crate::state::State;

/// The quick settings menu's subclass.
#[derive(Debug, Default, gtk::CompositeTemplate, glib::Properties)]
#[template(file = "../../data/ui/quick_settings_menu.ui")]
#[properties(wrapper_type = super::QuickSettingsMenu)]
pub struct QuickSettingsMenu {
    /// What it shows.
    #[property(get, construct_only)]
    pub(super) quick_settings: RefCell<QuickSettings>,
    /// The shell's state, which apps are started through.
    #[property(get, construct_only)]
    pub(super) state: RefCell<State>,
    /// Do Not Disturb, bound both ways to the `ViewModel`'s.
    #[property(get, set)]
    pub(super) do_not_disturb: Cell<bool>,
    /// Keeping awake, as the `ViewModel` holds it: set, the `ViewModel` is
    /// asked, and what it holds then is taken.
    #[property(get, set = Self::set_keep_awake)]
    pub(super) keep_awake: Cell<bool>,
    /// The grid.
    #[template_child]
    pub(super) grid: gtk::TemplateChild<gtk::Box>,
    /// The system row.
    #[template_child]
    pub(super) system: gtk::TemplateChild<gtk::Box>,
    /// The spacer that keeps the power menu's item at the right on a
    /// machine without a battery.
    #[template_child]
    pub(super) desktop_spacer: gtk::TemplateChild<gtk::Box>,
    /// The Settings' button.
    #[template_child]
    pub(super) settings: gtk::TemplateChild<gtk::Button>,
    /// The Settings' icon.
    #[template_child]
    pub(super) settings_icon: gtk::TemplateChild<gtk::Image>,
    /// The power menu's item, which opens it.
    #[template_child]
    pub(super) power: gtk::TemplateChild<QuickMenuToggle>,
    /// The power menu.
    #[template_child]
    pub(super) power_menu: gtk::TemplateChild<gtk::Revealer>,
    /// Suspend's entry.
    #[template_child]
    pub(super) suspend: gtk::TemplateChild<gtk::Button>,
    /// Restart's entry.
    #[template_child]
    pub(super) restart: gtk::TemplateChild<gtk::Button>,
    /// Power Off's entry.
    #[template_child]
    pub(super) power_off: gtk::TemplateChild<gtk::Button>,
    /// Log Out's entry.
    #[template_child]
    pub(super) log_out: gtk::TemplateChild<gtk::Button>,
    /// Why Suspend cannot be taken, under its name.
    #[template_child]
    pub(super) suspend_hindrance: gtk::TemplateChild<gtk::Label>,
    /// Why Restart cannot be taken, under its name.
    #[template_child]
    pub(super) restart_hindrance: gtk::TemplateChild<gtk::Label>,
    /// Why Power Off cannot be taken, under its name.
    #[template_child]
    pub(super) power_off_hindrance: gtk::TemplateChild<gtk::Label>,
    /// Why Log Out cannot be taken, or was refused, under its name.
    #[template_child]
    pub(super) log_out_hindrance: gtk::TemplateChild<gtk::Label>,
    /// The output's slider's row.
    #[template_child]
    pub(super) output: gtk::TemplateChild<gtk::Box>,
    /// The heading of the output's devices: the desktop's noun.
    #[template_child]
    pub(super) output_heading: gtk::TemplateChild<gtk::Label>,
    /// The heading of the input's devices: the desktop's noun.
    #[template_child]
    pub(super) input_heading: gtk::TemplateChild<gtk::Label>,
    /// The output's icon, the button that mutes it.
    #[template_child]
    pub(super) output_mute: gtk::TemplateChild<gtk::Button>,
    /// The output's slider.
    #[template_child]
    pub(super) output_scale: gtk::TemplateChild<gtk::Scale>,
    /// The arrow that opens the output's menu of devices.
    #[template_child]
    pub(super) output_arrow: gtk::TemplateChild<gtk::ToggleButton>,
    /// The output's menu of devices.
    #[template_child]
    pub(super) output_menu: gtk::TemplateChild<gtk::Revealer>,
    /// The output's devices, an item each.
    #[template_child]
    pub(super) output_devices: gtk::TemplateChild<gtk::Box>,
    /// The input's slider's row.
    #[template_child]
    pub(super) input: gtk::TemplateChild<gtk::Box>,
    /// The input's icon, the button that mutes it.
    #[template_child]
    pub(super) input_mute: gtk::TemplateChild<gtk::Button>,
    /// The input's slider.
    #[template_child]
    pub(super) input_scale: gtk::TemplateChild<gtk::Scale>,
    /// The arrow that opens the input's menu of devices.
    #[template_child]
    pub(super) input_arrow: gtk::TemplateChild<gtk::ToggleButton>,
    /// The input's menu of devices.
    #[template_child]
    pub(super) input_menu: gtk::TemplateChild<gtk::Revealer>,
    /// The input's devices, an item each.
    #[template_child]
    pub(super) input_devices: gtk::TemplateChild<gtk::Box>,
    /// The power menu's Suspend, its label the session act's.
    #[template_child]
    pub(super) suspend_label: gtk::TemplateChild<gtk::Label>,
    /// The power menu's Restart.
    #[template_child]
    pub(super) restart_label: gtk::TemplateChild<gtk::Label>,
    /// The power menu's Power Off.
    #[template_child]
    pub(super) power_off_label: gtk::TemplateChild<gtk::Label>,
    /// The power menu's Log Out.
    #[template_child]
    pub(super) log_out_label: gtk::TemplateChild<gtk::Label>,
    /// The brightness slider's row.
    #[template_child]
    pub(super) brightness: gtk::TemplateChild<gtk::Box>,
    /// The brightness slider.
    #[template_child]
    pub(super) brightness_scale: gtk::TemplateChild<gtk::Scale>,
    /// Do Not Disturb's toggle.
    #[template_child(id = "do_not_disturb")]
    pub(super) do_not_disturb_toggle: gtk::TemplateChild<gtk::ToggleButton>,
    /// The keep-awake toggle.
    #[template_child(id = "keep_awake")]
    pub(super) keep_awake_toggle: gtk::TemplateChild<gtk::ToggleButton>,
    /// The submenu open, of the item that opened it: one at a time.
    pub(super) open: Cell<Option<Item>>,
    /// Each item's widget and each submenu, held while out of the grid.
    pub(super) held: RefCell<Vec<gtk::Widget>>,
    /// What the journal was told last of the power menu's entries: none
    /// before its first word.
    pub(super) entries_said: RefCell<Option<String>>,
    /// Whether the entries are to be said once what changes them settled.
    pub(super) entries_due: Cell<bool>,
}

#[glib::object_subclass]
impl ObjectSubclass for QuickSettingsMenu {
    const NAME: &'static str = "AtomosShellQuickSettingsMenu";
    type Type = super::QuickSettingsMenu;
    type ParentType = gtk::Box;

    fn class_init(class: &mut Self::Class) {
        QuickSettings::ensure_type();
        QuickMenuToggle::ensure_type();
        State::ensure_type();
        class.bind_template();
        class.install_property_action(super::DO_NOT_DISTURB, "do-not-disturb");
        class.install_property_action(super::KEEP_AWAKE, "keep-awake");
        class.install_action(super::SETTINGS, None, |menu, _, _| {
            menu.open_settings();
            menu.done();
        });
        for (mute, device, direction) in [
            (super::OUTPUT_MUTE, super::OUTPUT_DEVICE, Direction::Output),
            (super::INPUT_MUTE, super::INPUT_DEVICE, Direction::Input),
        ] {
            class.install_action(mute, None, move |menu, _, _| {
                menu.quick_settings().toggle_muted(direction);
            });
            // GTK hands the action no target of another type than its own:
            // a name always.
            class.install_action(
                device,
                Some(glib::VariantTy::STRING),
                move |menu, _, target| {
                    let name = target.and_then(glib::Variant::str).unwrap_or_default();
                    menu.quick_settings().choose_device(direction, name);
                    menu.set_submenu(direction.item(), false);
                },
            );
        }
        for (name, action) in [
            (super::SUSPEND, Action::Suspend),
            (super::RESTART, Action::Restart),
            (super::POWER_OFF, Action::PowerOff),
            (super::LOG_OUT, Action::LogOut),
        ] {
            class.install_action(name, None, move |menu, _, _| {
                menu.quick_settings().act(action);
                menu.done();
            });
        }
    }

    fn instance_init(object: &glib::subclass::InitializingObject<Self>) {
        object.init_template();
    }
}

#[glib::derived_properties]
impl ObjectImpl for QuickSettingsMenu {
    fn constructed(&self) {
        self.parent_constructed();
        self.command_labels();
        let obj = self.obj();
        let model = obj.quick_settings();
        // The devices' headings are the desktop's nouns, the Settings' own
        // (clarity round 3, root D1), where gnome-shell says "Sound
        // Output" and "Sound Input".
        for (heading, direction) in [
            (&*self.output_heading, Direction::Output),
            (&*self.input_heading, Direction::Input),
        ] {
            heading.set_label(&crate::messages::text(&direction.presented().device()));
        }
        model
            .bind_property("do-not-disturb", &*obj, "do-not-disturb")
            .bidirectional()
            .sync_create()
            .build();
        // One way: the menu asks the ViewModel, which holds the state, and
        // shows what it holds -- off where nothing could be held.
        model
            .bind_property("keep-awake", &*obj, "keep-awake")
            .sync_create()
            .build();
        model
            .bind_property(
                "notifications-reached",
                &*self.do_not_disturb_toggle,
                "sensitive",
            )
            .sync_create()
            .build();
        model
            .bind_property("battery-shown", &*self.desktop_spacer, "visible")
            .invert_boolean()
            .sync_create()
            .build();
        model
            .bind_property("brightness", &self.brightness_scale.adjustment(), "value")
            .transform_to(|_, brightness: i32| Some(f64::from(brightness.max(0))))
            .sync_create()
            .build();
        match model.settings() {
            Some(info) => {
                // An entry without an icon: the button named, no icon drawn.
                let icon = info.icon().map(|icon| super::symbolic(&icon));
                self.settings_icon.set_property("gicon", icon);
                self.settings
                    .update_property(&[gtk::accessible::Property::Label(&info.name())]);
            }
            None => self.settings.set_visible(false),
        }
        self.brightness_scale.connect_change_value(glib::clone!(
            #[weak]
            model,
            #[upgrade_or]
            glib::Propagation::Stop,
            move |_, scroll, value| super::slid(&model, scroll, value)
        ));
        for direction in Direction::ALL {
            obj.follow_sound(direction);
        }
        let mut held: Vec<gtk::Widget> = Item::ALL
            .into_iter()
            .map(|item| obj.widget_of(item))
            .collect();
        for item in Item::ALL {
            if let Some((opener, menu)) = obj.submenu_of(item) {
                held.push(menu.upcast());
                opener.update_property(&[gtk::accessible::Property::HasPopup(true)]);
                opener.update_state(&[gtk::accessible::State::Expanded(Some(false))]);
                opener.connect_toggled(glib::clone!(
                    #[weak]
                    obj,
                    move |opener| obj.set_submenu(item, opener.is_active())
                ));
            }
        }
        self.held.replace(held);
        self.power_entries(&model);
        for shown in ["backlight", "output-shown", "input-shown"] {
            model.connect_notify_local(
                Some(shown),
                glib::clone!(
                    #[weak]
                    obj,
                    move |_, _| obj.laid_out()
                ),
            );
        }
        obj.laid_out();
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        keys.connect_key_pressed(glib::clone!(
            #[weak]
            obj,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |_, key, _, _| obj.key_pressed(key)
        ));
        obj.add_controller(keys);
    }
}

impl QuickSettingsMenu {
    /// The session's acts are the desktop's words, as a command's label (no
    /// ellipsis: each asks first where it is final, R23.8).
    fn command_labels(&self) {
        for (text, label) in [
            (&*self.suspend_label, messages::SUSPEND),
            (&*self.restart_label, messages::RESTART),
            (&*self.power_off_label, messages::POWER_OFF),
            (&*self.log_out_label, messages::LOG_OUT),
        ] {
            label::set_text(text, label, |message| messages::text(&message));
        }
    }

    /// The person asks for keeping awake `on`: the `ViewModel` holds it or
    /// lets it go, and the menu shows what it then holds.
    fn set_keep_awake(&self, on: bool) {
        let model = self.quick_settings.borrow().clone();
        model.ask_keep_awake(on);
        self.keep_awake.set(model.keep_awake());
    }
}

impl WidgetImpl for QuickSettingsMenu {}

impl BoxImpl for QuickSettingsMenu {}

impl QuickSettingsMenu {
    /// Each of the power menu's actions taken where the session manager
    /// offers it -- its action enabled, which makes its entry sensitive --,
    /// and why it cannot be taken said under its name where its question
    /// failed (roadmap M22.377): a label shown only with something to say.
    fn power_entries(&self, model: &QuickSettings) {
        let obj = self.obj();
        for (name, offered) in [
            (super::SUSPEND, "can-suspend"),
            (super::RESTART, "can-restart"),
            (super::POWER_OFF, "can-power-off"),
            (super::LOG_OUT, "can-log-out"),
        ] {
            let enable = glib::clone!(
                #[weak]
                obj,
                move |model: &QuickSettings| {
                    obj.action_set_enabled(name, model.property::<bool>(offered));
                }
            );
            enable(model);
            model.connect_notify_local(Some(offered), move |model, _| enable(model));
        }
        for (label, hindrance) in [
            (&*self.suspend_hindrance, "suspend-hindrance"),
            (&*self.restart_hindrance, "restart-hindrance"),
            (&*self.power_off_hindrance, "power-off-hindrance"),
            (&*self.log_out_hindrance, "log-out-hindrance"),
        ] {
            model
                .bind_property(hindrance, label, "label")
                .sync_create()
                .build();
            model
                .bind_property(hindrance, label, "visible")
                .transform_to(|_, why: String| Some(!why.is_empty()))
                .sync_create()
                .build();
        }
        // What the entries show, said as the widgets show it -- each
        // shown or not, sensitive or not, and its reason's text --, once
        // after whatever changed them settled.
        let changed = glib::clone!(
            #[weak]
            obj,
            move || obj.power_entries_changed()
        );
        for entry in [
            self.suspend.upcast_ref::<gtk::Widget>(),
            self.restart.upcast_ref(),
            self.power_off.upcast_ref(),
            self.log_out.upcast_ref(),
            self.suspend_hindrance.upcast_ref(),
            self.restart_hindrance.upcast_ref(),
            self.power_off_hindrance.upcast_ref(),
            self.log_out_hindrance.upcast_ref(),
        ] {
            // A button's and a label's own properties alike.
            for property in ["visible", "sensitive", "label"] {
                let changed = changed.clone();
                entry.connect_notify_local(Some(property), move |_, _| changed());
            }
        }
        obj.power_entries_changed();
    }
}
