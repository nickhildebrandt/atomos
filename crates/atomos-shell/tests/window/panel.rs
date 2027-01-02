// SPDX-License-Identifier: GPL-3.0-or-later

//! The top bar: the Activities button, which opens and leaves the
//! overview and shows the workspaces' dots; the clock, on a fixed time, in
//! the desktop's formats; and the date menu it opens, its month paged.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::picture::{self, Renderer};
use atomos_journal::message::shell::{SHELL_COMPONENT_NOT_STARTED, SHELL_SETTINGS_NOT_OWN};
use atomos_journal::notify::Told;
use atomos_journal::{Priority, Recording};
use atomos_shell::application;
use atomos_shell::calendar::Calendar;
use atomos_shell::connection::Request;
use atomos_shell::date_menu::DateMenu;
use atomos_shell::handed::Handed;
use atomos_shell::panel::Panel;
use atomos_shell::role::Role;
use atomos_shell::state::State;
use atomos_shell::wall_clock::{self, WallClock};
use atomos_shell_model::clock::Format;
use atomos_shell_model::desktop::{Client, Event};
use atomos_shell_model::{Date, Weekday};
use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::{drained, looks, overview_told, registered, state, test, told, until_undrained};

pub(crate) fn panel_tests() -> Vec<Test> {
    vec![
        test("panel::the_top_bar", the_top_bar),
        test(
            "panel::the_dots_fit_the_activities_button_for_one_to_ten_workspaces",
            the_dots_fit_the_activities_button_for_one_to_ten_workspaces,
        ),
        test(
            "panel::a_button_s_fill_is_whole_at_every_scale",
            a_button_s_fill_is_whole_at_every_scale,
        ),
        test("panel::the_date_menu", the_date_menu),
        test("panel::the_clock_s_formats", the_clock_s_formats),
        test("panel::the_system_clock_runs", the_system_clock_runs),
        test("panel::started", started),
        test(
            "panel::started_on_the_defaults_where_her_settings_are_not_hers",
            started_on_the_defaults_where_her_settings_are_not_hers,
        ),
        test(
            "panel::a_refused_clock_ends_the_panel",
            a_refused_clock_ends_the_panel,
        ),
        test(
            "panel::the_panel_is_ready_once_its_first_frame_is_committed",
            the_panel_is_ready_once_its_first_frame_is_committed,
        ),
        test(
            "panel::a_cell_of_another_type_is_empty",
            a_cell_of_another_type_is_empty,
        ),
        test(
            "panel::the_bar_draws_no_background_of_its_own",
            the_bar_draws_no_background_of_its_own,
        ),
    ]
}

/// Tuesday, 5 March 2024, 08:41 UTC: 09:41 in Berlin.
pub(crate) const START: i64 = 1_709_628_060;

/// A clock standing at [`START`] in Berlin, showing the date.
pub(crate) fn clock() -> WallClock {
    let zone = TimeZone::get("Europe/Berlin")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let wall = Timestamp::from_second(START)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    WallClock::fixed(
        wall,
        zone,
        Format {
            date: true,
            ..Format::default()
        },
    )
}

/// The calendar of `clock`'s day, its weeks from Monday, Saturday and Sunday
/// off.
pub(crate) fn calendar(clock: &WallClock) -> Calendar {
    Calendar::new(
        clock.date(),
        Weekday::Monday,
        vec![Weekday::Saturday, Weekday::Sunday],
    )
}

/// The top bar of `state`, on the fixed clock, 800 pixels wide.
pub(crate) fn panel(state: &State) -> (Panel, WallClock, Calendar) {
    beneath();
    let clock = clock();
    let calendar = calendar(&clock);
    let panel = Panel::new(&registered(), state, &clock, &calendar);
    panel.set_default_size(800, -1);
    panel.present();
    (panel, clock, calendar)
}

thread_local! {
    /// The bar's colour as the compositor fills it beneath the bar on the
    /// desktop -- black, `atomos_compositor::desktop::bar_colour` at 0 --
    /// laid once for the display while the tests live: a picture of the
    /// bar as a person sees it.
    static BENEATH: gtk::CssProvider = {
        let provider = gtk::CssProvider::new();
        provider.load_from_string("window.panel-window { background-color: #000000; }");
        if let Some(display) = gtk::gdk::Display::default() {
            gtk::style_context_add_provider_for_display(
                &display,
                &provider,
                gtk::STYLE_PROVIDER_PRIORITY_USER,
            );
        }
        provider
    };
}

/// Lays the compositor's colour beneath the bars of the tests' display
/// ([`BENEATH`]).
fn beneath() {
    BENEATH.with(|_| ());
}

/// The date menu of `panel`, made by its first opening.
///
/// Weston's headless output maps a popup that grabs only on a person's
/// input event, which a test has none of: the menu is drawn in a window of
/// its own, as the popover's content.
pub(crate) fn opened(panel: &Panel) -> DateMenu {
    atomos_desktop_testkit::picture::presented(panel)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let button = panel.clock_button();
    button.popup();
    drained();
    button
        .popover()
        .and_then(|popover| popover.child())
        .and_downcast::<DateMenu>()
        .unwrap_or_else(|| panic!("no date menu"))
}

/// `menu` in a window of its own, presented.
pub(crate) fn menu_window(menu: &DateMenu) -> gtk::Window {
    let calendar = menu.calendar();
    // The menu draws its own surface (.datemenu): the window adds none.
    let window = gtk::Window::builder()
        .decorated(false)
        .child(&DateMenu::new(&calendar, &menu.provided()))
        .css_classes(["datemenu-window"])
        .build();
    window.present();
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    window
}

/// For one to ten workspaces the Activities button holds a dot a
/// workspace: at rest the active one alone wide, the others alike; half
/// way between two, those two alike, narrower than the wide one and wider
/// than the others, the row as wide as at rest within a pixel a dot; and
/// the row whole within the button and the bar, at every count.
///
/// Verifies: M22.7. Technique: boundary. Oracle: gnome-shell 51.0
/// `WorkspaceIndicators._updateExpansion` (`js/ui/panel.js:178-195`).
fn the_dots_fit_the_activities_button_for_one_to_ten_workspaces() {
    let (state, _) = state();
    let mut client = Client::new();
    let (panel, _, _) = panel(&state);
    picture::presented(&panel).unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let bar = panel.height();
    let measured =
        |widget: &gtk::Widget, orientation: gtk::Orientation| widget.measure(orientation, -1).1;
    // From ten down, so that each count is a change the state takes.
    for count in (1..=10_u32).rev() {
        let active = count / 2;
        let at = |client: &mut Client, position: i32| {
            told(
                &state,
                client,
                vec![Event::Workspaces {
                    count,
                    active,
                    position,
                }],
            );
            panel.dots().widths()
        };
        let index = usize::try_from(active).unwrap_or(usize::MAX);
        let rest = at(&mut client, i32::try_from(active * 256).unwrap_or(i32::MAX));
        assert_eq!(rest.len(), usize::try_from(count).unwrap_or(usize::MAX));
        let wide = rest[index];
        let narrow = rest.iter().copied().fold(wide, f64::min);
        for (number, width) in rest.iter().enumerate() {
            if number == index {
                assert!(count == 1 || *width > narrow, "{count}: {rest:?}");
            } else {
                assert!((width - narrow).abs() < f64::EPSILON, "{count}: {rest:?}");
            }
        }
        if count > 1 {
            // Half way to the next, or from the one before at the last.
            let (low, position) = if active + 1 < count {
                (index, active * 256 + 128)
            } else {
                (index - 1, active * 256 - 128)
            };
            let mid = at(&mut client, i32::try_from(position).unwrap_or(i32::MAX));
            let (one, other) = (mid[low], mid[low + 1]);
            assert!((one - other).abs() < f64::EPSILON, "{count}: {mid:?}");
            assert!(one > narrow && one < wide, "{count}: {mid:?}");
            let (row, row_at_rest) = (mid.iter().sum::<f64>(), rest.iter().sum::<f64>());
            assert!(
                (row - row_at_rest).abs() <= 2.0,
                "{count}: {mid:?} {rest:?}"
            );
        }
        // The row whole in the button, the button within the bar.
        let dots = panel.dots().upcast::<gtk::Widget>();
        let activities = panel.activities().upcast::<gtk::Widget>();
        let gaps = 5.0 * f64::from(count - 1);
        let row = rest.iter().sum::<f64>() + gaps;
        #[expect(clippy::cast_possible_truncation, reason = "a few dots' width")]
        let whole = row.ceil() as i32;
        assert!(
            measured(&dots, gtk::Orientation::Horizontal) >= whole,
            "{count}"
        );
        assert!(
            measured(&activities, gtk::Orientation::Horizontal)
                >= measured(&dots, gtk::Orientation::Horizontal),
            "{count}"
        );
        assert!(
            measured(&activities, gtk::Orientation::Vertical) <= bar,
            "{count}"
        );
    }
}

fn the_top_bar() {
    let (state, asked) = state();
    let mut client = Client::new();
    told(
        &state,
        &mut client,
        vec![Event::Workspaces {
            count: 3,
            active: 1,
            position: 256,
        }],
    );
    let (panel, clock, _) = panel(&state);
    assert_eq!(clock.text(), "Mar 5\u{2002}09\u{2236}41");
    looks(&panel, "panel");
    let dots = panel.dots().widths();
    assert_eq!(dots.len(), 3);
    assert!(dots[1] > dots[0] && (dots[0] - dots[2]).abs() < f64::EPSILON);
    // The Activities button opens the overview, and shows it open.
    panel.activities().emit_clicked();
    drained();
    assert_eq!(*asked.borrow(), [Request::SetOverview(true)]);
    told(&state, &mut client, vec![overview_told(1)]);
    assert!(panel.activities().is_active());
    panel.activities().emit_clicked();
    assert_eq!(asked.borrow().last(), Some(&Request::SetOverview(false)));
    // A workspace more, the desktop a quarter of the way from the second
    // to the fourth's neighbour: the dots stand where the compositor says,
    // the wide one shrinking as the next grows, and move by nothing of
    // their own.
    told(
        &state,
        &mut client,
        vec![Event::Workspaces {
            count: 4,
            active: 2,
            position: 320,
        }],
    );
    assert!((panel.dots().position() - 1.25).abs() < f64::EPSILON);
    let dots = panel.dots().widths();
    assert_eq!(dots.len(), 4);
    assert!(dots[1] > dots[2] && dots[2] > dots[0], "{dots:?}");
    assert!((dots[0] - dots[3]).abs() < f64::EPSILON, "{dots:?}");
    // At rest on the third: it alone is wide.
    told(
        &state,
        &mut client,
        vec![Event::Workspaces {
            count: 4,
            active: 2,
            position: 512,
        }],
    );
    drained();
    assert!((panel.dots().position() - 2.0).abs() < f64::EPSILON);
    let dots = panel.dots().widths();
    assert!(dots[2] > dots[1] && (dots[1] - dots[0]).abs() < f64::EPSILON);
    // The day changes: the calendar follows, and made again only then.
    let made = std::rc::Rc::new(std::cell::Cell::new(0));
    panel.calendar().days().connect_items_changed({
        let made = made.clone();
        move |_, _, _, _| made.set(made.get() + 1)
    });
    clock.set_time(
        Timestamp::from_second(START + 86_400)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    let once = made.get();
    assert!(once > 0, "the next day did not make the calendar again");
    assert_eq!(
        panel.calendar().shown(),
        Date::new(2024, 3, 5).unwrap_or_default()
    );
    clock.set_time(
        Timestamp::from_second(START + 90_000)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    assert_eq!(made.get(), once, "the same day made the calendar again");
    panel
        .calendar()
        .set_today(Date::new(2024, 3, 6).unwrap_or_default());
    assert_eq!(made.get(), once, "the same day made the calendar again");
    // The workspaces' model taken away, the dots show none.
    panel.dots().set_property("model", None::<gio::ListModel>);
    assert_eq!(panel.dots().widths(), Vec::<f64>::new());
    panel.destroy();
}

/// The scales a display draws the top bar at: 100, 125, 150 and 200 %.
const SCALES: [f32; 4] = [1.0, 1.25, 1.5, 2.0];

/// The width of a panel button's transparent border, in logical pixels,
/// inside which its fill is drawn (`panel_button()`'s 3 pixels).
const BORDER: f32 = 3.0;

/// A picture's pixels as straight RGBA bytes, its width and height.
fn rgba(texture: &gtk::gdk::Texture) -> (Vec<u8>, usize, usize) {
    let mut downloader = gtk::gdk::TextureDownloader::new(texture);
    downloader.set_format(gtk::gdk::MemoryFormat::R8g8b8a8);
    let (bytes, stride) = downloader.download_bytes();
    let (width, height) = (
        usize::try_from(texture.width()).unwrap_or(0),
        usize::try_from(texture.height()).unwrap_or(0),
    );
    let mut packed = Vec::with_capacity(width * height * 4);
    for row in 0..height {
        packed.extend_from_slice(&bytes[row * stride..row * stride + width * 4]);
    }
    (packed, width, height)
}

/// Whether the device pixel (`x`, `y`) of a button `width` x `height`
/// device pixels lies, whole and a pixel from its edge, inside the pill its
/// fill covers: the button's box inset by its border at `scale`, its ends
/// half circles.
fn inside_the_fill(x: usize, y: usize, width: usize, height: usize, scale: f32) -> bool {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a button is far below the 2^24 pixels an f32 holds exactly"
    )]
    let (x, y, width, height) = (x as f32 + 0.5, y as f32 + 0.5, width as f32, height as f32);
    let inset = BORDER * scale + 1.5;
    let radius = height / 2.0 - inset;
    let centre_y = height / 2.0;
    let nearest_x = x.clamp(height / 2.0, width - height / 2.0);
    radius > 0.0 && ((x - nearest_x).powi(2) + (y - centre_y).powi(2)).sqrt() <= radius
}

/// Verifies: R21.1, R20.1. Technique: partition. Oracle: specification.
///
/// D-20261224-1450 (Nick, 2026-12-24 14:50): "a line in the hover".
/// Partitions over the button (Activities, the
/// clock, the system area), its state (hovered, pressed), the scale (100,
/// 125, 150, 200 %) and the renderer (Cairo; GL, whose drawing the GPU's
/// Vulkan shares, and where the line was seen).
/// Oracle: gnome-shell's `panel_button()`, one fill of the state's colour
/// inside the border (`_drawing.scss:409-433`), wherever the button's own
/// content leaves it.
fn a_button_s_fill_is_whole_at_every_scale() {
    let (state, _) = state();
    let (panel, _, _) = panel(&state);
    atomos_desktop_testkit::picture::presented(&panel)
        .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let buttons: [(&str, gtk::Widget); 3] = [
        ("Activities", panel.activities().upcast()),
        (
            "the clock",
            panel
                .clock_button()
                .first_child()
                .unwrap_or_else(|| panic!("the clock has no button")),
        ),
        (
            "the system area",
            panel
                .quick_settings_button()
                .first_child()
                .unwrap_or_else(|| panic!("the system area has no button")),
        ),
    ];
    for (name, button) in &buttons {
        for (renderer, scale) in [Renderer::Cairo, Renderer::Gl]
            .into_iter()
            .flat_map(|renderer| SCALES.map(|scale| (renderer, scale)))
        {
            button.unset_state_flags(gtk::StateFlags::PRELIGHT | gtk::StateFlags::ACTIVE);
            for (flags, alpha) in [
                (gtk::StateFlags::PRELIGHT, 0.17),
                (gtk::StateFlags::ACTIVE, 0.28),
            ] {
                button.set_state_flags(flags, true);
                let filled = picture::rendered_scaled(button, scale, renderer)
                    .unwrap_or_else(|error| panic!("{}", crate::said(&error)));
                button.unset_state_flags(flags);
                let (filled, width, height) = rgba(&filled);
                // Idle, a button may draw nothing at all: Activities' dots
                // are drawn only for the workspaces told.
                let idle = match picture::rendered_scaled(button, scale, renderer) {
                    Ok(idle) => rgba(&idle).0,
                    Err(picture::Error::Empty) => vec![0; filled.len()],
                    Err(error) => panic!("{}", crate::said(&error)),
                };
                assert_eq!(idle.len(), filled.len(), "{name}");
                #[expect(
                    clippy::cast_possible_truncation,
                    clippy::cast_sign_loss,
                    reason = "an alpha from 0 to 1, as a byte"
                )]
                let wanted = [255, 255, 255, (alpha * 255.0_f64).round() as u8];
                let mut seen = 0_usize;
                let mut pill = 0_usize;
                for y in 0..height {
                    for x in 0..width {
                        let at = (y * width + x) * 4;
                        if !inside_the_fill(x, y, width, height, scale) {
                            continue;
                        }
                        pill += 1;
                        // Where the button's own content draws nothing.
                        if idle[at + 3] != 0 {
                            continue;
                        }
                        let pixel = &filled[at..at + 4];
                        assert!(
                            pixel[..3] == wanted[..3] && pixel[3].abs_diff(wanted[3]) <= 1,
                            "{name} at {scale} by {renderer:?}, {flags:?}: ({x}, {y}) is {pixel:?}, not {wanted:?}"
                        );
                        seen += 1;
                    }
                }
                // The fill was looked at over most of the pill, not a
                // corner of it: the clock's text covers much of its own.
                assert!(
                    seen * 2 > pill,
                    "{name} at {scale} by {renderer:?}: only {seen} of the pill's {pill} pixels were fill"
                );
            }
        }
    }
    panel.destroy();
}

fn the_date_menu() {
    let (state, _) = state();
    let (panel, _, calendar) = panel(&state);
    let menu = opened(&panel);
    let window = menu_window(&menu);
    looks(&window, "date-menu");
    window.destroy();
    assert_eq!(calendar.heading(), "March");
    assert_eq!(calendar.weekday(), "Tuesday");
    assert_eq!(calendar.date(), "March 5 2024");
    assert_eq!(calendar.days().n_items(), 42);
    // Paged to another year, the heading names it; today goes back.
    for _ in 0..10 {
        let _ = menu.activate_action("date-menu.next", None);
    }
    assert_eq!(calendar.heading(), "January 2025");
    let _ = menu.activate_action("date-menu.previous", None);
    assert_eq!(calendar.heading(), "December");
    let _ = menu.activate_action("date-menu.today", None);
    assert_eq!(calendar.heading(), "March");
    calendar.set_show_weeks(true);
    assert_eq!(calendar.weeks().n_items(), 6);
    // Opened again, the same menu shows.
    panel.clock_button().popdown();
    let again = opened(&panel);
    assert_eq!(again, menu);
    panel.destroy();
}

fn the_clock_s_formats() {
    let clock = clock();
    clock.set_format(Format {
        twelve_hours: true,
        weekday: true,
        date: false,
        seconds: true,
    });
    let text = clock.text();
    assert!(
        text.starts_with("Tue") && text.ends_with("9\u{2236}41\u{2236}00 AM"),
        "{text}"
    );
    clock.set_zone(TimeZone::UTC);
    assert!(clock.text().contains("8\u{2236}41"));
    // Within the same second, the text stays, and is not notified.
    let notified = std::rc::Rc::new(std::cell::Cell::new(0));
    clock.connect_text_notify({
        let notified = notified.clone();
        move |_| notified.set(notified.get() + 1)
    });
    clock.set_time(
        Timestamp::from_second(START)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    );
    assert_eq!(notified.get(), 0);
    assert_eq!(
        wall_clock::format_of(None),
        Format {
            date: true,
            ..Format::default()
        }
    );
    let interface = gio::Settings::new("org.gnome.desktop.interface");
    interface
        .set_string("clock-format", "12h")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(wall_clock::format_of(Some(&interface)).twelve_hours);
    interface.reset("clock-format");
    // Before GLib's range, nothing is written.
    assert!(wall_clock::local(Timestamp::MIN, &TimeZone::UTC).is_none());
}

fn the_system_clock_runs() {
    let clock = WallClock::system(Format::default())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_ne!(clock.text(), "");
    until_undrained("the zone read", || {
        clock.zone() == TimeZone::try_system().unwrap_or(TimeZone::UTC)
    });
    // The date is taken in the zone the clock runs in: until the zone is
    // read the clock counts in UTC, whose date is a day ahead of a zone
    // west of it for part of every day (UTC-12 before noon UTC).
    let today = clock.date();
    clock.set_format(Format {
        seconds: true,
        ..Format::default()
    });
    let before = clock.text();
    until_undrained("a second passed", || clock.text() != before);
    assert!(clock.date() >= today);
    // A system clock is not set by a test.
    clock.set_time(Timestamp::UNIX_EPOCH);
    assert_ne!(clock.timestamp(), Timestamp::UNIX_EPOCH);
}

fn started() {
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    let _state = application::start(
        &application,
        Role::Panel,
        None,
        &crate::fixture("data"),
        atomos_shell::handed::Handed::HERS,
    );
    let shown: Vec<Panel> = application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Panel>().ok())
        .collect();
    assert_eq!(shown.len(), 1);
    assert!(shown[0].is_visible());
    assert_ne!(shown[0].clock().text(), "");
    // The clock follows the desktop's settings.
    let interface = gio::Settings::new("org.gnome.desktop.interface");
    interface
        .set_boolean("clock-show-seconds", true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    until_undrained("the seconds shown", || shown[0].clock().format().seconds);
    interface.reset("clock-show-seconds");
    until_undrained("the seconds hidden", || !shown[0].clock().format().seconds);
    for window in shown {
        window.destroy();
    }
}

/// Requirement: a part handed a settings' place that is not the
/// person's -- a link where her directory would be, to a directory of her
/// own here, as the part judges the object and never what it names --
/// runs on the settings' defaults; one that is hers reads them.
/// Technique: state against the harness's settings, changed before the
/// start. Oracle: the clock shows no seconds though her setting says so,
/// and the journal is told once, by the directory's role, never its place
/// (REQ-SEC-250); handed her own directory, the settings are hers, and
/// nothing is said.
fn started_on_the_defaults_where_her_settings_are_not_hers() {
    let directory = tempfile::tempdir().expect("a test's directory");
    let link = directory.path().join("dconf");
    std::os::unix::fs::symlink(directory.path(), &link).expect("a link");
    let own = atomos_syscall::process::geteuid();
    let mut journal = Recording::default();
    assert_eq!(
        Handed::of(directory.path(), own, &mut journal),
        Handed::HERS
    );
    assert_eq!(journal, Recording::default(), "hers, nothing is said");
    let handed = Handed::of(&link, own, &mut journal);
    assert_ne!(handed, Handed::HERS);
    assert_eq!(journal.said(), ["shell-settings-not-own"]);
    let foreign = &journal.of(&SHELL_SETTINGS_NOT_OWN)[0];
    assert_eq!(foreign.priority, Priority::Warning);
    // Whose settings they are, never where they lie (REQ-SEC-250).
    assert!(
        foreign.text.starts_with(
            "the settings handed as the person's dconf directory are not the person's own"
        ),
        "{}",
        foreign.text
    );
    assert!(
        !foreign
            .text
            .contains(&directory.path().display().to_string()),
        "{}",
        foreign.text
    );
    let interface = gio::Settings::new("org.gnome.desktop.interface");
    interface
        .set_boolean("clock-show-seconds", true)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    let _state = application::start(
        &application,
        Role::Panel,
        None,
        &crate::fixture("data"),
        handed,
    );
    let shown: Vec<Panel> = application
        .windows()
        .into_iter()
        .filter_map(|window| window.downcast::<Panel>().ok())
        .collect();
    assert_eq!(shown.len(), 1);
    assert!(!shown[0].clock().format().seconds, "her setting was read");
    interface.reset("clock-show-seconds");
    for window in shown {
        window.destroy();
    }
}

fn a_refused_clock_ends_the_panel() {
    let application = crate::quitting();
    let state = State::new();
    let refused = atomos_system_clock::Error::Timer(std::io::Error::from_raw_os_error(24));
    let cause = atomos_error::said(&refused);
    let mut journal = Recording::default();
    let systemd = Told::default();
    application::panel(
        &application,
        &state,
        None,
        Err(refused),
        atomos_shell::handed::Handed::HERS,
        (&mut journal, systemd.clone(), || ()),
    );
    assert!(application.windows().is_empty(), "a panel without a clock");
    // Never ready: its unit's start fails as the component ends.
    drained();
    assert!(systemd.states().is_empty(), "{:?}", systemd.states());
    // The component did not start, which is said with why.
    assert_eq!(journal.said(), ["shell-component-not-started"]);
    let unstarted = &journal.of(&SHELL_COMPONENT_NOT_STARTED)[0];
    assert_eq!(unstarted.priority, Priority::Error);
    assert!(unstarted.text.contains(&cause), "{}", unstarted.text);
    // Without the desktop's calendar settings, weeks are not numbered.
    let calendar = application::calendar_of(&clock(), None);
    assert!(!calendar.show_weeks());
    assert_eq!(calendar.date(), "March 5 2024");
    // Without the desktop's settings, the clock keeps its format.
    let mut journal = Recording::default();
    application::panel(
        &application,
        &state,
        None,
        Ok(clock()),
        atomos_shell::handed::Handed::HERS,
        (&mut journal, Told::default(), || ()),
    );
    assert_eq!(
        journal,
        Recording::default(),
        "a panel started says nothing"
    );
    let windows = application.windows();
    assert_eq!(windows.len(), 1);
    for window in windows {
        window.destroy();
    }
}

/// Verifies: R22.45, R12.4, M22.838. Technique: state-transition. Oracle: specification.
///
/// The panel tells systemd it is ready once its first frame is committed,
/// and once alone, whatever it draws after; its unit waits for the word,
/// and the parts that start after the bar for its unit (block barbeside);
/// what waits for the first frame -- the providers, the menu's owners --
/// runs once, after the word (R12.4): from a panel built and not yet drawn
/// to its first frame and the frames after, by what systemd was told, in
/// order, and what it had been told as the waiting work ran.
fn the_panel_is_ready_once_its_first_frame_is_committed() {
    let application = registered();
    for window in application.windows() {
        window.destroy();
    }
    let systemd = Told::default();
    let ran: std::rc::Rc<std::cell::RefCell<Vec<Vec<String>>>> = std::rc::Rc::default();
    let drawn = {
        let ran = std::rc::Rc::clone(&ran);
        let systemd = systemd.clone();
        move || ran.borrow_mut().push(systemd.states())
    };
    application::panel(
        &application,
        &State::new(),
        None,
        Ok(clock()),
        Handed::HERS,
        (&mut Recording::default(), systemd.clone(), drawn),
    );
    let windows = application.windows();
    let [window] = windows.as_slice() else {
        panic!("one panel: {windows:?}");
    };
    let clock = window
        .frame_clock()
        .expect("the panel realized as it was shown");
    let painted = std::rc::Rc::new(std::cell::Cell::new(0_u32));
    let counted = std::rc::Rc::clone(&painted);
    let _counting = clock.connect_after_paint(move |_| counted.set(counted.get() + 1));
    until_undrained("the panel ready", || !systemd.states().is_empty());
    assert_eq!(systemd.states(), ["READY=1"]);
    // Frames drawn after tell nothing more.
    window.queue_draw();
    let before = painted.get();
    until_undrained("a frame drawn after", || painted.get() > before);
    window.queue_draw();
    until_undrained("another frame", || painted.get() > before + 1);
    assert_eq!(systemd.states(), ["READY=1"], "told once");
    assert_eq!(*ran.borrow(), [["READY=1"]], "run once, after the word");
    window.destroy();
}

fn a_cell_of_another_type_is_empty() {
    let cell = atomos_shell::date_menu::cell(&glib::Object::with_type(glib::Object::static_type()));
    assert!(cell.first_child().is_none());
}

/// Verifies: R21.7, R21.1. Technique: example. Oracle: specification (the
/// owner, 2026-12-30 00:55: the bar one colour with the overview; the
/// compositor fills the bar's colour beneath it by the overview's progress,
/// so the bar's own widgets draw none: where no button is, nothing of the
/// bar's own is drawn, and its text is drawn white).
fn the_bar_draws_no_background_of_its_own() {
    let (state, _) = state();
    let (panel, _, _) = panel(&state);
    picture::presented(&panel).unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let bar = panel
        .child()
        .unwrap_or_else(|| panic!("the bar's window holds no bar"));
    assert!(bar.has_css_class("panel"));
    let drawn = picture::rendered(&bar).unwrap_or_else(|error| panic!("{}", crate::said(&error)));
    let (pixels, width, height) = rgba(&drawn);
    let at = |x: usize, y: usize| &pixels[(y * width + x) * 4..][..4];
    // Between the Activities button and the clock, and right of the clock
    // before the system area: nothing of the bar's own.
    let activities = panel.activities();
    let clock = panel
        .clock_button()
        .compute_bounds(&bar)
        .unwrap_or_else(|| panic!("the clock not laid out"));
    let after_activities = activities.compute_bounds(&bar).map_or_else(
        || panic!("Activities not laid out"),
        |rect| rect.x() + rect.width(),
    );
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "a place on the bar's picture, from nought to its width"
    )]
    let between = f32::midpoint(after_activities, clock.x()) as usize;
    for y in 0..height {
        assert_eq!(at(between, y)[3], 0, "({between}, {y}) drawn by the bar");
    }
    // Its text is drawn, white, over whatever lies beneath.
    assert!(
        pixels
            .chunks(4)
            .any(|pixel| pixel[3] > 200 && pixel[..3].iter().all(|channel| *channel >= 250)),
        "no white text"
    );
    panel.destroy();
}
