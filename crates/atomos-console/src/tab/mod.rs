// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-tab.c`, `src/kgx-simple-tab.c`, `src/kgx-terminal.c`; ported to
//! Rust, what a program writes read by the model first, the status asked on a change.
//!
//! A tab: one terminal, the shell the host's service started for it, and
//! what the tab shows of them (upstream's `KgxTab`, `KgxSimpleTab` and
//! `KgxTerminal`, `src/kgx-tab.c`, `src/kgx-simple-tab.c`,
//! `src/kgx-terminal.c`).
//!
//! VTE draws the terminal and reads the escape sequences; what a program
//! writes into them is read again by the model before the tab shows it
//! ([`atomos_console_model`]): the title (OSC 0 and 2), the directory
//! (OSC 7), and the links, marked (OSC 8) or found by upstream's five
//! patterns. The status -- another user's rights, another machine, a
//! container -- is asked of the host's service, which reads the shell's
//! unit, half a second after the terminal's contents change rather than
//! upstream's poll of every process on the system twice a second.
//!
//! Its actions are `term.*`, on the tab: copy, paste, select all, the link
//! under the pointer, and the shell's folder in the file manager. A paste
//! that holds `sudo` and a line break is shown first
//! ([`atomos_console_model::paste`]); a drop of files is pasted as their
//! paths, each quoted for the shell ([`atomos_console_model::quoting`]).

mod imp;

use std::path::PathBuf;
use std::time::Duration;

use adw::prelude::*;
use adw::subclass::prelude::*;
use atomos_console_model::interface;
use atomos_console_model::link::{self, Link};
use atomos_console_model::location::Location;
use atomos_console_model::status::Status;
use atomos_console_model::{paste, quoting, search, title};
use atomos_desktop_kit::{file_manager, label};
use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::console::{
    CONSOLE_CLIPBOARD_UNREAD, CONSOLE_LINK_PATTERN_REFUSED, CONSOLE_SEARCH_REFUSED,
    CONSOLE_SHELL_NOT_INSPECTED, CONSOLE_SHELL_NOT_STARTED, REFUSAL,
};
use vte4::prelude::*;

use crate::host::{self, Request};
use crate::messages::{self, translated};
use crate::palette;
use crate::settings::{self, keys};

glib::wrapper! {
    /// A tab of the Console.
    pub struct Tab(ObjectSubclass<imp::Tab>)
        @extends adw::Bin, gtk::Widget,
        @implements gtk::Accessible, gtk::Buildable, gtk::ConstraintTarget;
}

/// How long after the terminal's contents change the unit is inspected:
/// upstream's poll's period, once per burst of output.
pub const INSPECTION_DELAY: Duration = Duration::from_millis(500);

/// How long the bell rings in the header (upstream's).
pub const RING: Duration = Duration::from_millis(500);

/// The terminal's property of the title a program sets (OSC 0 and 2).
const TITLE: &str = "xterm.title";

/// The terminal's property of the shell's directory (OSC 7).
const DIRECTORY: &str = "vte.cwd";

/// PCRE2's flags a link pattern and a search are compiled with: UTF-8,
/// not checked again, Unicode's classes, and `^` and `$` at every line
/// (upstream's).
const PATTERN_FLAGS: u32 = 0x4000_0000 | 0x0008_0000 | 0x0002_0000 | 0x0000_0400;

/// PCRE2's flag of a caseless search.
const CASELESS: u32 = 0x0000_0008;

/// The paste dialog shows this many bytes of the text at most (upstream's).
const PASTE_SHOWN: usize = 8000;

/// Installs the tab's `term.*` actions.
fn actions(class: &mut <imp::Tab as ObjectSubclass>::Class) {
    class.install_action("term.copy", None, |tab, _, _| {
        tab.imp().terminal.copy_clipboard_format(vte4::Format::Text);
    });
    class.install_action_async("term.paste", None, |tab, _, _| async move {
        tab.paste_clipboard().await;
    });
    class.install_action("term.select-all", None, |tab, _, _| {
        tab.imp().terminal.select_all();
    });
    class.install_action("term.open-link", None, |tab, _, _| {
        let link = tab.imp().link.borrow().clone();
        tab.open(&link);
    });
    class.install_action("term.copy-link", None, |tab, _, _| {
        tab.clipboard().set_text(&tab.imp().link.borrow());
    });
    class.install_action("term.show-in-files", None, |tab, _, _| tab.show_in_files());
}

impl Tab {
    /// A tab drawn as `settings` choose, numbered `number`, showing
    /// `initial_title` until its program sets one. It closes as its shell
    /// ends where `closes_on_exit`.
    #[must_use]
    pub fn new(
        settings: &gio::Settings,
        number: u32,
        initial_title: Option<&str>,
        closes_on_exit: bool,
    ) -> Self {
        glib::Object::builder()
            .property("settings", settings)
            .property("number", number)
            .property("initial-title", initial_title)
            .property("closes-on-exit", closes_on_exit)
            .build()
    }

    /// The terminal.
    #[must_use]
    pub fn terminal(&self) -> vte4::Terminal {
        self.imp().terminal.get()
    }

    /// The search bar.
    #[must_use]
    pub fn search_bar(&self) -> gtk::SearchBar {
        self.imp().search_bar.get()
    }

    /// The shell's directory: the one it reported, where that is on this
    /// machine, else the one it was started in until it reports one
    /// (upstream's `initial-path`); none where it reported another
    /// machine's.
    #[must_use]
    pub fn directory(&self) -> Option<PathBuf> {
        let imp = self.imp();
        match imp.location.borrow().as_ref() {
            Some(location) => location
                .is_local(&glib::host_name())
                .then(|| location.path().to_path_buf()),
            None => imp.initial_directory.borrow().clone(),
        }
    }

    /// The unit the shell runs in, once started.
    #[must_use]
    pub fn unit(&self) -> Option<String> {
        self.imp().unit.borrow().clone()
    }

    /// The system bus the person's manager is anchored on for this tab's
    /// shell: its window's, given as the shell started.
    #[must_use]
    pub fn system_bus(&self) -> String {
        self.imp().system_bus.borrow().clone()
    }

    /// Starts the shell through the host's service on `connection`, its
    /// owner checked by the person's manager anchored on the system bus at
    /// `system` ([`host::owner`]), in `directory`, running `command` in
    /// place of the shell where given.
    pub fn start(
        &self,
        connection: &gio::DBusConnection,
        system: &str,
        directory: Option<PathBuf>,
        command: Option<Vec<String>>,
    ) {
        self.imp().system_bus.replace(system.to_owned());
        let flow_control = self.settings().boolean(keys::SOFTWARE_FLOW_CONTROL);
        self.action_set_enabled("term.show-in-files", directory.is_some());
        self.imp().initial_directory.replace(directory.clone());
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            #[strong]
            connection,
            async move {
                let request = Request {
                    directory: directory.as_deref(),
                    command: command.as_deref(),
                    flow_control,
                };
                let system = tab.system_bus();
                let owner = match host::owner(&connection, &system).await {
                    Ok(owner) => owner,
                    Err(error) => return tab.failed(&error, error.word()),
                };
                // A tab closed while its service was checked asks for no
                // shell, which would start for nobody.
                if tab.root().is_none() {
                    return;
                }
                tab.imp().owner.replace(Some(owner.clone()));
                tab.listen(&connection);
                match host::open(&connection, &owner, &request).await {
                    Ok(opened) => tab.attach(&connection, opened),
                    Err(error) => tab.failed(&error, error.word()),
                }
            }
        ));
    }

    /// Listens for the ends of shells, before the service is asked for
    /// this tab's.
    fn listen(&self, connection: &gio::DBusConnection) {
        let subscription = host::listen_for_ends(
            connection,
            glib::clone!(
                #[weak(rename_to = tab)]
                self,
                #[strong]
                connection,
                move |sender, unit, code, status| {
                    tab.heard_end(&connection, sender, unit, code, status);
                }
            ),
        );
        self.imp().ends.replace(Some(subscription));
    }

    /// Takes in that `sender` said the shell of `unit` ended, as `code`
    /// and `status` say: this tab's, another's, or one not yet known to be
    /// this tab's.
    fn heard_end(
        &self,
        connection: &gio::DBusConnection,
        sender: &str,
        unit: &str,
        code: i32,
        status: i32,
    ) {
        let ours = self.imp().unit.borrow().clone();
        match ours {
            Some(ours) if ours == unit => self.ended_by(connection, sender, code, status),
            Some(_) => {}
            None => self.imp().early_ends.borrow_mut().push((
                sender.to_owned(),
                unit.to_owned(),
                code,
                status,
            )),
        }
    }

    /// Ends the tab as `sender` says its shell ended, where `sender` is the
    /// service: the owner checked before, or -- the service ended and was
    /// started again -- the name's owner now, once it is checked.
    fn ended_by(&self, connection: &gio::DBusConnection, sender: &str, code: i32, status: i32) {
        if self.imp().owner.borrow().as_deref() == Some(sender) {
            self.exited(code, status);
            return;
        }
        let sender = sender.to_owned();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            #[strong]
            connection,
            async move {
                let system = tab.system_bus();
                match host::owner(&connection, &system).await {
                    Ok(owner) if owner == sender => {
                        tab.imp().owner.replace(Some(owner));
                        tab.exited(code, status);
                    }
                    Ok(_) => crate::journal::shell_end_passed_over(
                        &mut atomos_journal::Process,
                        Priority::Notice,
                        format_args!(
                            "an end of a shell said by {sender}, not the service, is passed over"
                        ),
                    ),
                    Err(error) => crate::journal::shell_end_passed_over(
                        &mut atomos_journal::Process,
                        Priority::Notice,
                        format_args!(
                            "an end of a shell said by {sender} was not checked: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    ),
                }
            }
        ));
    }

    /// Hands the shell's terminal to VTE.
    fn attach(&self, connection: &gio::DBusConnection, opened: host::Opened) {
        match vte4::Pty::foreign_sync(opened.terminal, None::<&gio::Cancellable>) {
            Ok(pty) => {
                let imp = self.imp();
                imp.terminal.set_pty(Some(&pty));
                let early = imp.early_ends.take();
                let ended = early.iter().find(|(_, unit, _, _)| *unit == opened.unit);
                imp.unit.replace(Some(opened.unit.clone()));
                self.watch(connection);
                if let Some((sender, _, code, status)) = ended {
                    self.ended_by(connection, sender, *code, *status);
                }
            }
            Err(error) => self.failed(&error, None),
        }
    }

    /// Ends the tab as its shell's end says, with the exit status where it
    /// ended other than well (upstream's `pid_died`); a banner an end of
    /// the terminal showed first is told the status. The shell's end is
    /// what ends the tab: a job it left behind may hold the terminal open.
    fn exited(&self, code: i32, status: i32) {
        let number = interface::exit_status(code, status);
        let text = if number == 0 {
            translated(messages::EXITED, &[] as &[&str])
        } else {
            translated(messages::EXITED_WITH, &[number.to_string().as_str()])
        };
        if self.ended() {
            self.say(&text);
        } else {
            self.end(&text);
        }
    }

    /// Ends the tab where its shell could not be started, with the reason,
    /// and the anchoring's `word` where the person's manager was not
    /// anchored ([`host::Error::word`]).
    fn failed(&self, error: &(dyn std::error::Error + 'static), word: Option<&'static str>) {
        let word: Vec<_> = word
            .map(|word| Field::new(REFUSAL, &Technical(word)))
            .into_iter()
            .collect();
        atomos_journal::record(
            &Entry::new(
                Priority::Warning,
                &CONSOLE_SHELL_NOT_STARTED,
                &atomos_desktop_kit::journal::said(error),
            )
            .with(&word),
        );
        // A tab that never ran its shell stays to say why, as upstream's.
        self.imp().closes_on_exit.set(false);
        let reason = atomos_error::said(error);
        self.end(&translated(
            messages::FAILED_TO_START,
            &[glib::markup_escape_text(&reason).as_str()],
        ));
    }

    /// Ends the tab, where nothing has ended it yet: the terminal takes no
    /// input, the banner says `text`, markup.
    fn end(&self, text: &str) {
        let imp = self.imp();
        if imp.ended.replace(true) {
            return;
        }
        imp.terminal.set_input_enabled(false);
        self.say(text);
        self.notify_ended();
    }

    /// Has the banner say `text`, markup.
    fn say(&self, text: &str) {
        let banner = self.imp().banner.get();
        banner.set_use_markup(true);
        banner.set_title(text);
        banner.set_revealed(true);
    }

    /// Inspects the shell's unit after the terminal's contents change.
    fn watch(&self, connection: &gio::DBusConnection) {
        let terminal = self.imp().terminal.get();
        terminal.connect_contents_changed(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            #[strong]
            connection,
            move |_| tab.inspect_soon(&connection)
        ));
        self.inspect_soon(connection);
    }

    /// Asks the service for the unit's status after [`INSPECTION_DELAY`],
    /// once however many changes come before it.
    fn inspect_soon(&self, connection: &gio::DBusConnection) {
        if self.imp().inspecting.replace(true) {
            return;
        }
        glib::timeout_add_local_once(
            INSPECTION_DELAY,
            glib::clone!(
                #[weak(rename_to = tab)]
                self,
                #[strong]
                connection,
                move || {
                    glib::spawn_future_local(async move {
                        let found = tab.running(&connection).await;
                        tab.imp().inspecting.set(false);
                        if let Some((status, _)) = found {
                            tab.set_status(status);
                        }
                    });
                }
            ),
        );
    }

    /// What runs in the shell's unit: its status and the commands beside
    /// the shell; none where the shell has ended or the service did not
    /// answer.
    pub async fn running(&self, connection: &gio::DBusConnection) -> Option<(Status, Vec<String>)> {
        if self.ended() {
            return None;
        }
        let unit = self.unit()?;
        let owner = self.imp().owner.borrow().clone()?;
        let found = match host::inspect(connection, &owner, &unit).await {
            // The service ended, and its name's owner now is asked, once
            // it is checked: one started again took up the shell.
            Err(error) if host::gone(&error) => {
                match host::owner(connection, &self.system_bus()).await {
                    Ok(again) => {
                        self.imp().owner.replace(Some(again.clone()));
                        host::inspect(connection, &again, &unit).await
                    }
                    Err(error) => Err(error),
                }
            }
            found => found,
        };
        match found {
            Ok(found) => Some(found),
            Err(error) => {
                atomos_journal::say(
                    Priority::Info,
                    &CONSOLE_SHELL_NOT_INSPECTED,
                    format_args!("{unit}: {}", atomos_desktop_kit::journal::said(&error)),
                );
                None
            }
        }
    }

    /// Shows `status`.
    fn set_status(&self, status: Status) {
        let bits = status.bits();
        if self.imp().status.replace(bits) != bits {
            self.notify_status();
        }
    }

    /// Connects the terminal to the settings, the style and the tab.
    fn setup(&self) {
        let imp = self.imp();
        let terminal = imp.terminal.get();
        let settings = self.settings();
        settings
            .bind(keys::FONT_SCALE, &terminal, "font-scale")
            .get()
            .build();
        settings
            .bind(keys::AUDIBLE_BELL, &terminal, "audible-bell")
            .get()
            .build();
        self.drawn();
        let mut held = Vec::new();
        let handler = settings.connect_changed(
            None,
            glib::clone!(
                #[weak(rename_to = tab)]
                self,
                move |_, _| tab.drawn()
            ),
        );
        held.push((settings.clone().upcast::<glib::Object>(), handler));
        let style = adw::StyleManager::default();
        for handler in [
            style.connect_dark_notify(glib::clone!(
                #[weak(rename_to = tab)]
                self,
                move |_| tab.drawn()
            )),
            style.connect_monospace_font_name_notify(glib::clone!(
                #[weak(rename_to = tab)]
                self,
                move |_| tab.drawn()
            )),
        ] {
            held.push((style.clone().upcast::<glib::Object>(), handler));
        }
        imp.held.replace(held);
        self.patterns();
        self.titles();
        self.pointer();
        self.searching();
        self.dropping();
        terminal.connect_selection_changed(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            move |terminal| tab.action_set_enabled("term.copy", terminal.has_selection())
        ));
        self.action_set_enabled("term.copy", false);
        self.action_set_enabled("term.show-in-files", false);
        self.action_set_enabled("term.open-link", false);
        self.action_set_enabled("term.copy-link", false);
        terminal.connect_eof(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            move |_| tab.end(&translated(messages::EXITED, &[] as &[&str]))
        ));
        terminal.connect_bell(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            move |_| tab.ring()
        ));
        for (signal, action) in [
            ("increase-font-size", "app.zoom-in"),
            ("decrease-font-size", "app.zoom-out"),
        ] {
            terminal.connect_local(
                signal,
                false,
                glib::clone!(
                    #[weak(rename_to = tab)]
                    self,
                    #[upgrade_or]
                    None,
                    move |_| {
                        let _ = tab.activate_action(action, None);
                        None
                    }
                ),
            );
        }
        self.refresh_title();
    }

    /// Draws the terminal as the settings and the style ask: its font,
    /// colours and scrollback.
    fn drawn(&self) {
        let terminal = self.imp().terminal.get();
        let settings = self.settings();
        terminal.set_font(Some(&settings::font(&settings)));
        let (foreground, background, colours) =
            palette::colours(adw::StyleManager::default().is_dark());
        let palette: Vec<&gtk::gdk::RGBA> = colours.iter().collect();
        terminal.set_colors(Some(&foreground), Some(&background), &palette);
        terminal.set_scrollback_lines(settings::scrollback(&settings));
    }

    /// Adds upstream's five link patterns to the terminal.
    fn patterns(&self) {
        let terminal = self.imp().terminal.get();
        let tags = compiled(&link::PATTERNS)
            .into_iter()
            .map(|(regex, flavour)| {
                let tag = terminal.match_add_regex(&regex, 0);
                terminal.match_set_cursor_name(tag, "pointer");
                (tag, flavour)
            })
            .collect();
        self.imp().patterns.replace(tags);
    }

    /// Follows the title and the directory programs set.
    fn titles(&self) {
        let terminal = self.imp().terminal.get();
        terminal.connect_termprop_changed(
            Some(TITLE),
            glib::clone!(
                #[weak(rename_to = tab)]
                self,
                move |terminal, _| {
                    let (text, _) = terminal.termprop_string(TITLE);
                    tab.imp()
                        .program_title
                        .replace(text.as_deref().and_then(title::read));
                    tab.refresh_title();
                }
            ),
        );
        terminal.connect_termprop_changed(
            Some(DIRECTORY),
            glib::clone!(
                #[weak(rename_to = tab)]
                self,
                move |terminal, _| tab.moved(directory_of(terminal).as_deref())
            ),
        );
    }

    /// Shows the directory the shell reported, `uri`.
    fn moved(&self, uri: Option<&str>) {
        let imp = self.imp();
        let location = uri.and_then(|uri| Location::read(uri).ok());
        let local = location
            .as_ref()
            .filter(|location| location.is_local(&glib::host_name()));
        let subtitle = local.map_or_else(String::new, |location| {
            location.abbreviated(&glib::home_dir())
        });
        let tooltip = local.map_or_else(String::new, |location| {
            location.path().to_string_lossy().into_owned()
        });
        imp.location.replace(location);
        self.action_set_enabled("term.show-in-files", self.directory().is_some());
        if imp.subtitle.replace(subtitle.clone()) != subtitle {
            self.notify_subtitle();
        }
        if imp.tooltip.replace(tooltip.clone()) != tooltip {
            self.notify_tooltip();
        }
    }

    /// The tab's title: its program's, else the one it was opened with,
    /// else "Tab" and its number.
    fn refresh_title(&self) {
        let imp = self.imp();
        let title = imp
            .program_title
            .borrow()
            .clone()
            .or_else(|| {
                imp.initial_title
                    .borrow()
                    .clone()
                    .filter(|title| !title.trim().is_empty())
            })
            .unwrap_or_else(|| translated(messages::TAB, &[self.number().to_string()]));
        if imp.title.replace(title.clone()) != title {
            self.notify_title();
        }
    }

    /// The link at `x`, `y` in the terminal, where there is one: the
    /// program's hyperlink, else a pattern's match.
    #[must_use]
    pub fn link_at(&self, x: f64, y: f64) -> Option<Result<Link, link::Refusal>> {
        let imp = self.imp();
        let terminal = imp.terminal.get();
        let directory = imp.location.borrow().clone();
        if let Some(uri) = terminal.check_hyperlink_at(x, y) {
            return Some(Link::read(
                &uri,
                None,
                directory.as_ref(),
                &glib::host_name(),
            ));
        }
        let (text, tag) = terminal.check_match_at(x, y);
        let flavour = imp
            .patterns
            .borrow()
            .iter()
            .find(|(known, _)| *known == tag)
            .map(|(_, flavour)| *flavour)?;
        Some(Link::read(
            &text?,
            Some(flavour),
            directory.as_ref(),
            &glib::host_name(),
        ))
    }

    /// Opens links on Ctrl and a click, readies the context menu's link
    /// actions, shows a link's tooltip, and zooms on Ctrl and the wheel.
    fn pointer(&self) {
        let terminal = self.imp().terminal.get();
        let click = gtk::GestureClick::builder()
            .button(0)
            .propagation_phase(gtk::PropagationPhase::Capture)
            .build();
        click.connect_pressed(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            move |gesture, presses, x, y| {
                let control = gesture
                    .current_event_state()
                    .contains(gtk::gdk::ModifierType::CONTROL_MASK);
                if tab.clicked(gesture.current_button(), control, presses, x, y) {
                    gesture.set_state(gtk::EventSequenceState::Claimed);
                }
            }
        ));
        terminal.add_controller(click);
        let scroll = gtk::EventControllerScroll::builder()
            .flags(
                gtk::EventControllerScrollFlags::VERTICAL
                    | gtk::EventControllerScrollFlags::DISCRETE,
            )
            .propagation_phase(gtk::PropagationPhase::Capture)
            .build();
        scroll.connect_scroll(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            #[upgrade_or]
            glib::Propagation::Proceed,
            move |controller, _, dy| {
                let control = controller
                    .current_event_state()
                    .contains(gtk::gdk::ModifierType::CONTROL_MASK);
                tab.scrolled(control, dy)
            }
        ));
        terminal.add_controller(scroll);
        let motion = gtk::EventControllerMotion::new();
        motion.connect_motion(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            move |_, x, y| tab.hovered(x, y)
        ));
        terminal.add_controller(motion);
    }

    /// Ctrl and the wheel, `dy` its direction, zoom; anything else scrolls.
    #[must_use]
    pub fn scrolled(&self, control: bool, dy: f64) -> glib::Propagation {
        if !control || dy == 0.0 {
            return glib::Propagation::Proceed;
        }
        let action = if dy > 0.0 {
            "app.zoom-out"
        } else {
            "app.zoom-in"
        };
        let _ = self.activate_action(action, None);
        glib::Propagation::Stop
    }

    /// The pointer at `x`, `y`: over a link, its tooltip says how to open
    /// it (upstream's, for the pointer only).
    pub fn hovered(&self, x: f64, y: f64) {
        let address = self
            .link_at(x, y)
            .and_then(Result::ok)
            .and_then(|link| link.address().ok());
        let text = address.map(|address| translated(messages::CTRL_CLICK, &[address]));
        self.imp().terminal.set_tooltip_text(text.as_deref());
    }

    /// A press of `button` at `x`, `y`, the `presses`th in a row, with Ctrl
    /// held where `control`: the context menu's link actions are readied
    /// for the link under it, and Ctrl with a single press of the primary
    /// or middle button opens the link. Whether the press was the tab's.
    #[must_use]
    pub fn clicked(&self, button: u32, control: bool, presses: i32, x: f64, y: f64) -> bool {
        // A link under the press, and its address: none where it is
        // refused, or is a file no URI names.
        let found = self
            .link_at(x, y)
            .map(|link| link.ok().and_then(|link| link.address().ok()));
        let address = found.clone().flatten();
        self.action_set_enabled("term.open-link", address.is_some());
        self.action_set_enabled("term.copy-link", address.is_some());
        self.imp().link.replace(address.unwrap_or_default());
        if presses != 1 || !control || !matches!(button, 1 | 2) {
            return false;
        }
        match found {
            Some(Some(address)) => self.open(&address),
            Some(None) => self.toast(&translated(messages::LINK_FAILED, &[] as &[&str])),
            None => return false,
        }
        true
    }

    /// Opens `address` in the app the desktop chooses.
    fn open(&self, address: &str) {
        let window = self.root().and_downcast::<gtk::Window>();
        let launcher = gtk::UriLauncher::new(address);
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            async move {
                if let Err(error) = launcher.launch_future(window.as_ref()).await
                    && !error.matches(gtk::DialogError::Dismissed)
                {
                    crate::journal::launch_failed(
                        &mut atomos_journal::Process,
                        Priority::Info,
                        format_args!(
                            "a link could not be opened: {}",
                            atomos_desktop_kit::journal::said(&error)
                        ),
                    );
                    tab.toast(&translated(messages::LINK_FAILED, &[] as &[&str]));
                }
            }
        ));
    }

    /// Shows the shell's directory in Files ([`Self::folder_shown`]).
    fn show_in_files(&self) {
        // The action is enabled only where there is a directory.
        self.directory()
            .map(gio::File::for_path)
            .into_iter()
            .for_each(|folder| self.folder_shown(folder));
    }

    /// Opens `folder` in Files -- the app that opens folders --, by the
    /// kit's one way (`atomos_desktop_kit::file_manager`); where it cannot,
    /// a toast says so and the journal why.
    fn folder_shown(&self, folder: gio::File) {
        let window = self.root().and_downcast::<gtk::Window>();
        glib::spawn_future_local(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            async move {
                if let Err(error) = file_manager::show_folder(window.as_ref(), &folder).await {
                    crate::journal::launch_failed(
                        &mut atomos_journal::Process,
                        Priority::Info,
                        atomos_desktop_kit::journal::said(&error),
                    );
                    tab.toast(&translated(messages::FOLDER_FAILED, &[] as &[&str]));
                }
            }
        ));
    }

    /// Shows `text` as a toast over the tab.
    pub fn toast(&self, text: &str) {
        self.imp().toasts.add_toast(adw::Toast::new(text));
    }

    /// Pastes the clipboard's text.
    async fn paste_clipboard(&self) {
        match self.clipboard().read_text_future().await {
            Ok(Some(text)) => self.paste(&text),
            Ok(None) => {}
            Err(error) => {
                atomos_journal::say(
                    Priority::Info,
                    &CONSOLE_CLIPBOARD_UNREAD,
                    atomos_desktop_kit::journal::said(&error),
                );
                self.toast(&translated(messages::PASTE_FAILED, &[] as &[&str]));
            }
        }
    }

    /// Pastes `text`, showing it first where it runs a command with root's
    /// rights as it lands. Text of white space alone is not pasted.
    pub fn paste(&self, text: &str) {
        if text.trim().is_empty() {
            return;
        }
        if !paste::asks(text) {
            self.imp().terminal.paste_text(text);
            return;
        }
        let shown = shortened(text, PASTE_SHOWN);
        let dialog = adw::AlertDialog::new(
            Some(&translated(messages::PASTE_HEADING, &[] as &[&str])),
            Some(&translated(messages::PASTE_BODY, &[shown])),
        );
        dialog.add_css_class("numeric");
        label::add_responses(
            &dialog,
            &[("cancel", messages::CANCEL), ("paste", messages::PASTE)],
            |message| translated(message, &[] as &[&str]),
        );
        dialog.set_response_appearance("paste", adw::ResponseAppearance::Destructive);
        dialog.set_close_response("cancel");
        dialog.set_default_response(Some("cancel"));
        let text = text.to_owned();
        dialog.connect_response(
            Some("paste"),
            glib::clone!(
                #[weak(rename_to = tab)]
                self,
                move |_, _| tab.imp().terminal.paste_text(&text)
            ),
        );
        dialog.present(Some(self));
    }

    /// Searches the scrollback as the search entry asks.
    fn searching(&self) {
        let imp = self.imp();
        let terminal = imp.terminal.get();
        terminal.search_set_wrap_around(true);
        imp.search_bar.connect_entry(&imp.search_entry.get());
        // A match's key -- Enter, Ctrl+G, the buttons -- finds a match of
        // what is typed, though GTK says the text changed a moment later
        // (R23.4).
        let entry = imp.search_entry.get();
        let search = atomos_desktop_kit::search::Search::new(
            &entry,
            glib::clone!(
                #[weak(rename_to = tab)]
                self,
                move |text: &str| tab.search(text)
            ),
        );
        search.on_next_match(glib::clone!(
            #[weak]
            terminal,
            move || {
                terminal.search_find_next();
            }
        ));
        search.on_previous_match(glib::clone!(
            #[weak]
            terminal,
            move || {
                terminal.search_find_previous();
            }
        ));
        imp.next_button.connect_clicked(glib::clone!(
            #[weak]
            entry,
            move |_| entry.emit_next_match()
        ));
        imp.previous_button.connect_clicked(glib::clone!(
            #[weak]
            entry,
            move |_| entry.emit_previous_match()
        ));
        imp.search_bar
            .connect_search_mode_enabled_notify(glib::clone!(
                #[weak]
                terminal,
                move |bar| {
                    if !bar.is_search_mode() {
                        terminal.grab_focus();
                    }
                }
            ));
    }

    /// Searches for `text`, literally; an empty text ends the search.
    fn search(&self, text: &str) {
        self.search_for(search::of(text).as_ref());
    }

    /// Searches for `search`'s pattern; none ends the search. A pattern
    /// PCRE2 refuses is said in the journal, and searches for nothing.
    pub fn search_for(&self, search: Option<&search::Search>) {
        let terminal = self.imp().terminal.get();
        let Some(search) = search else {
            terminal.search_set_regex(None, 0);
            return;
        };
        let flags = PATTERN_FLAGS | if search.caseless { CASELESS } else { 0 };
        match vte4::Regex::for_search(&search.pattern, flags) {
            Ok(regex) => {
                terminal.search_set_regex(Some(&regex), 0);
                terminal.search_find_previous();
            }
            Err(error) => atomos_journal::say(
                Priority::Warning,
                &CONSOLE_SEARCH_REFUSED,
                atomos_desktop_kit::journal::said(&error),
            ),
        }
    }

    /// Pastes files dropped on the terminal as their paths, quoted, and
    /// text as it is.
    fn dropping(&self) {
        let target = gtk::DropTarget::new(glib::Type::INVALID, gtk::gdk::DragAction::COPY);
        target.set_types(&[gtk::gdk::FileList::static_type(), String::static_type()]);
        target.connect_drop(glib::clone!(
            #[weak(rename_to = tab)]
            self,
            #[upgrade_or]
            false,
            move |_, value, _, _| tab.dropped(value)
        ));
        self.imp().terminal.add_controller(target);
    }

    /// Pastes what was dropped, `value`: files as their paths -- a file
    /// without one, of another machine, as its URI -- each quoted for the
    /// shell, text as it is. Whether it was of a kind the tab takes.
    pub fn dropped(&self, value: &glib::Value) -> bool {
        if let Ok(files) = value.get::<gtk::gdk::FileList>() {
            let paths: Vec<String> = files
                .files()
                .iter()
                .map(|file| {
                    file.path().map_or_else(
                        || file.uri().to_string(),
                        |path| path.to_string_lossy().into_owned(),
                    )
                })
                .collect();
            self.paste(&quoting::dropped(paths.iter().map(String::as_str)));
            return true;
        }
        if let Ok(text) = value.get::<String>() {
            self.paste(&text);
            return true;
        }
        false
    }

    /// Rings the bell: the tab's indicator and, where the settings ask,
    /// the header, for [`RING`].
    fn ring(&self) {
        if !self.settings().boolean(keys::VISUAL_BELL) || self.imp().ringing.replace(true) {
            return;
        }
        self.notify_ringing();
        glib::timeout_add_local_once(
            RING,
            glib::clone!(
                #[weak(rename_to = tab)]
                self,
                move || {
                    tab.imp().ringing.set(false);
                    tab.notify_ringing();
                }
            ),
        );
    }
}

/// The shell's directory as the terminal holds it, a URI.
fn directory_of(terminal: &vte4::Terminal) -> Option<String> {
    // VTE 0.80 keeps the directory as a URI property, which vte4 0.10
    // binds only through this getter; its replacement,
    // `vte_terminal_ref_termprop_uri`, is not bound (reported as a hack).
    #[expect(
        deprecated,
        reason = "vte4 0.10 does not bind vte_terminal_ref_termprop_uri, its replacement"
    )]
    let uri = terminal.current_directory_uri();
    uri.map(String::from)
}

/// `text` cut at `limit` bytes, on a character's boundary, with an
/// ellipsis where it was cut.
fn shortened(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    format!(
        "{}{}",
        &text[..text.floor_char_boundary(limit)],
        title::ELLIPSIS
    )
}

/// The link `patterns` compiled for VTE, each with its flavour; a pattern
/// PCRE2 refuses is said in the journal and left out.
#[must_use]
pub fn compiled(patterns: &[(&str, link::Flavour)]) -> Vec<(vte4::Regex, link::Flavour)> {
    let mut regexes = Vec::with_capacity(patterns.len());
    for (pattern, flavour) in patterns {
        match vte4::Regex::for_match(pattern, PATTERN_FLAGS) {
            Ok(regex) => regexes.push((regex, *flavour)),
            Err(error) => atomos_journal::say(
                Priority::Error,
                &CONSOLE_LINK_PATTERN_REFUSED,
                format_args!("{pattern}: {}", atomos_desktop_kit::journal::said(&error)),
            ),
        }
    }
    regexes
}
