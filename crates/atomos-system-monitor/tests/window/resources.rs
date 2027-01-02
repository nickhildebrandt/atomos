// SPDX-License-Identifier: GPL-3.0-or-later

//! The Resources page and the File Systems page: each graph's lines and
//! legend, a machine of one processor, a machine that cannot be read, and
//! the file systems listed and sorted; the preferences' effect on the
//! graphs -- scale, smooth curves and the stacked chart, the
//! points held -- and the series' colours chosen in their legends and
//! kept.

use adw::prelude::*;
use atomos_desktop_testkit::harness::Test;
use atomos_desktop_testkit::journal::{self, Sought};
use atomos_desktop_testkit::picture;
use atomos_journal::Priority;
use atomos_system_monitor::graph;
use atomos_system_monitor::resources_page::ResourcesPage;
use atomos_system_monitor::settings::keys;
use atomos_system_monitor_model::resources::Resources;
use atomos_system_monitor_model::sample::{Source, Wanted};

use super::source::Scripted;
use super::{
    activated, descendants, drained, fresh_settings, golden, labels, read, said, scripted,
    scripted_half_minute, window,
};

/// The tests of this module.
pub(crate) fn resources_tests() -> Vec<Test> {
    vec![
        Test::new("the_graphs_draw_what_was_measured", graphs),
        Test::new("a_machine_of_one_processor_names_it_cpu", one_processor),
        Test::new("an_unreadable_machine_is_said_once", unreadable),
        Test::new("the_file_systems_are_listed_by_directory", file_systems),
        Test::new("a_page_before_any_reading_says_not_available", unmeasured),
        Test::new("a_changed_count_of_processors_renews_the_legend", renewed),
        Test::new("every_legend_is_written_by_one_rule", units),
        Test::new(
            "the_memory_graph_follows_the_logarithmic_scale",
            logarithmic,
        ),
        Test::new("the_charts_are_drawn_smooth_and_stacked", charts),
        Test::new(
            "a_stacked_chart_of_one_reading_draws_only_its_grid",
            one_reading_stacked,
        ),
        Test::new(
            "the_view_options_offer_how_the_graphs_are_drawn",
            graph_options,
        ),
        Test::new("a_colour_chosen_colours_its_line_and_is_kept", colours),
        Test::new(
            "a_processor_s_colour_is_written_into_the_list",
            processor_colours,
        ),
        Test::new("the_colour_buttons_name_their_series", colour_names),
        Test::new(
            "a_page_follows_the_first_settings_it_is_bound_to",
            bound_once,
        ),
    ]
}

/// The memory legend of the laptop's figures the scripted machine reads:
/// installed and usable, the part reserved at start, and what is in use
/// in its parts, set in under it, beside the cache and the free.
const LAPTOP_LEGEND: &str = "32\u{a0}GiB installed, 31.0\u{a0}GiB usable\n\
     1.0\u{a0}GiB reserved at start by the firmware, the graphics and the kernel\n\
     In use 1.8\u{a0}GiB (5.9%)\n\
     \u{a0}\u{a0}\u{a0}\u{a0}Programs 0.9\u{a0}GiB\n\
     \u{a0}\u{a0}\u{a0}\u{a0}System 0.3\u{a0}GiB\n\
     \u{a0}\u{a0}\u{a0}\u{a0}Kept free by the system 0.4\u{a0}GiB\n\
     \u{a0}\u{a0}\u{a0}\u{a0}Not named by the system 0.2\u{a0}GiB\n\
     Cache 0.4\u{a0}GiB\n\
     Free 28.8\u{a0}GiB";

/// The graphs of `window`'s Resources page, in their order.
fn graphs_of(window: &atomos_system_monitor::window::Window) -> Vec<graph::Graph> {
    descendants(window.resources_page().upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<graph::Graph>().ok())
        .collect()
}

/// After three readings, each graph has its lines of one point a reading
/// after the first, and each legend says the latest.
fn graphs() {
    let window = scripted();
    read(&window);
    let drawn = graphs_of(&window);
    assert_eq!(drawn.len(), 4);
    let lines: Vec<usize> = drawn.iter().map(|graph| graph.lines().len()).collect();
    assert_eq!(lines, [4, 2, 2, 2]);
    let cpus: Vec<Vec<f64>> = drawn[0]
        .lines()
        .iter()
        .map(|line| line.values.clone())
        .collect();
    assert_eq!(cpus[0], [0.25, 0.35]);
    assert_eq!(cpus[3], [0.7, 0.8]);
    let texts = labels(&window.resources_page());
    for expected in [
        "CPU1",
        "CPU4",
        "35.0%",
        "80.0%",
        LAPTOP_LEGEND,
        "1\u{a0}GiB (25.0%) of 4\u{a0}GiB",
        "20\u{a0}Mbit/s",
        "3.2\u{a0}Mbit/s",
        "10.2\u{a0}MB/s",
        "3.1\u{a0}MB/s",
    ] {
        assert!(
            texts.iter().any(|text| text == expected),
            "{expected:?} is not in {texts:?}"
        );
    }
    window.destroy();
}

/// A machine of one processor calls its line CPU, as upstream does.
fn one_processor() {
    let window = window(Some(Box::new(Scripted::with_cpus(1))));
    let texts = labels(&window.resources_page());
    assert!(texts.iter().any(|text| text == "CPU"), "{texts:?}");
    assert!(!texts.iter().any(|text| text == "CPU1"), "{texts:?}");
    window.destroy();
}

/// A machine that cannot be read is said once in a toast, however often
/// it is read, and warned of in the journal.
fn unreadable() {
    let window = window(Some(Box::new(Scripted::unreadable())));
    read(&window);
    let toasts = descendants(window.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<gtk::Label>().ok())
        .filter(|label| label.label() == "The system's state could not be read")
        .count();
    assert_eq!(toasts, 1);
    let failure = journal::awaited(Sought::Failure("the system could not be read"));
    assert_eq!(failure.priority, Priority::Warning);
    assert_eq!(window.processes_page().rows().len(), 0);
    window.destroy();
}

/// The file systems, by directory; each column sorts them.
fn file_systems() {
    let window = scripted();
    let page = window.file_systems_page();
    let directories = || -> Vec<String> {
        page.rows()
            .iter()
            .map(atomos_system_monitor::file_system::FileSystem::directory)
            .collect()
    };
    assert_eq!(directories(), ["/", "/boot/efi", "/home"]);
    let rows = page.rows();
    assert_eq!(rows[2].device(), "rpool/home");
    assert_eq!(rows[2].kind(), "zfs");
    assert!((rows[2].fraction() - 0.3).abs() < 1e-9);
    WidgetExt::activate_action(&window, "win.show-page", Some(&"disks".to_variant()))
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    atomos_desktop_testkit::picture::presented(&window)
        .unwrap_or_else(|error| panic!("{}", super::said(&error)));
    drained();
    let texts = labels(&page);
    assert!(texts.iter().any(|text| text == "429\u{a0}GB"), "{texts:?}");
    window.destroy();
}

/// A page shown what nothing was recorded in says its memory and swap
/// are not available, in upstream's words.
fn unmeasured() {
    let page: ResourcesPage = glib::Object::new();
    page.bind_settings(&fresh_settings());
    page.show(&Resources::new(graph::POINTS));
    let holder = gtk::Window::new();
    holder.set_child(Some(&page));
    holder.present();
    drained();
    let texts = labels(&page);
    holder.destroy();
    assert_eq!(
        texts
            .iter()
            .filter(|text| text.as_str() == "not available")
            .count(),
        2,
        "{texts:?}"
    );
}

/// A machine whose processors were four and are one -- one taken
/// offline -- names its one line CPU, its four entries gone.
fn renewed() {
    let window = scripted();
    let mut one = Scripted::with_cpus(1);
    let first = one
        .sample(&Wanted::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let second = one
        .sample(&Wanted::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut resources = Resources::new(graph::POINTS);
    resources.record(&first, &second);
    window.resources_page().show(&resources);
    let texts = labels(&window.resources_page());
    assert!(texts.iter().any(|text| text == "CPU"), "{texts:?}");
    assert!(!texts.iter().any(|text| text == "CPU4"), "{texts:?}");
    window.destroy();
}

/// The graphs of `window`'s Resources page, after three readings.
fn three_readings() -> atomos_system_monitor::window::Window {
    let window = scripted();
    read(&window);
    window
}

/// Every legend is written by the one writer of its kind, by one fixed
/// rule without a switch (§5d rule 55; Nick, 2026-12-27 15:26): memory and
/// swap in binary units, the network's speeds in bits a second, what the
/// network and the disks moved and the disks' rates in decimal bytes.
fn units() {
    let window = three_readings();
    let texts = labels(&window.resources_page());
    for expected in [
        LAPTOP_LEGEND,
        "1\u{a0}GiB (25.0%) of 4\u{a0}GiB",
        "20\u{a0}Mbit/s",
        "3.2\u{a0}Mbit/s",
        "7.5\u{a0}MB",
        "1.2\u{a0}MB",
        "10.2\u{a0}MB/s",
        "3.1\u{a0}MB/s",
        "30.7\u{a0}MB",
        "9.2\u{a0}MB",
    ] {
        assert!(
            texts.iter().any(|text| text == expected),
            "{expected:?} is not in {texts:?}"
        );
    }
    window.destroy();
}

/// The memory graph's scale is logarithmic where chosen in the page's
/// view options: a fraction `f` drawn at `log10(100 f) / 2`, upstream's;
/// the swap's too; the choice kept for the next window.
fn logarithmic() {
    let window = three_readings();
    let memory = graphs_of(&window)[1].clone();
    let linear: Vec<f64> = memory.lines()[0].values.clone();
    activated(&window, "win.logarithmic-scale", None);
    assert!(window.settings().boolean(keys::LOGARITHMIC_SCALE));
    drained();
    let scaled = memory.lines()[0].values.clone();
    assert_eq!(scaled.len(), linear.len());
    for (scaled, linear) in scaled.iter().zip(&linear) {
        assert!(
            (scaled - (linear * 100.0).log10() / 2.0).abs() < 1e-9,
            "{scaled} for {linear}"
        );
    }
    window.destroy();
}

/// Smooth curves reach every graph; the stacked chart only the
/// processors'; both drawn as upstream draws them, and chosen in the
/// page's view options, each choice kept (R23.10).
fn charts() {
    let window = scripted_half_minute();
    let settings = window.settings();
    let drawn = graphs_of(&window);
    assert!(drawn.iter().all(graph::Graph::smooth), "smooth by default");
    assert!(!drawn.iter().any(graph::Graph::stacked));
    activated(&window, "win.cpu-stacked-area-chart", None);
    assert!(settings.boolean(keys::CPU_STACKED_AREA_CHART));
    let stacked: Vec<bool> = drawn.iter().map(graph::Graph::stacked).collect();
    assert_eq!(stacked, [true, false, false, false]);
    shown_resources(&window, "stacked");
    activated(&window, "win.cpu-stacked-area-chart", None);
    activated(&window, "win.cpu-smooth-graph", None);
    activated(&window, "win.logarithmic-scale", None);
    assert!(!settings.boolean(keys::CPU_STACKED_AREA_CHART));
    assert!(!settings.boolean(keys::CPU_SMOOTH_GRAPH));
    assert!(settings.boolean(keys::LOGARITHMIC_SCALE));
    assert!(!drawn.iter().any(graph::Graph::smooth));
    shown_resources(&window, "lines-logarithmic");
    window.destroy();
}

/// A stacked chart needs two readings to draw an area: of one, it draws
/// its grid alone, as it does without lines, and of two, more.
fn one_reading_stacked() {
    let graph: graph::Graph = glib::Object::builder()
        .property("stacked", true)
        .property("points", 2)
        .build();
    graph.set_width_request(120);
    let window = gtk::Window::builder().child(&graph).build();
    window.present();
    picture::presented(&window).unwrap_or_else(|error| panic!("{}", said(&error)));
    let drawn = |values: &[f64]| {
        graph.set_lines(vec![graph::Line {
            values: values.to_vec(),
            colour: graph::colour("#e01b24"),
        }]);
        drained();
        picture::rendered(&graph).unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let empty = {
        graph.set_lines(Vec::new());
        drained();
        picture::rendered(&graph).unwrap_or_else(|error| panic!("{}", said(&error)))
    };
    let one = drawn(&[0.5]);
    let two = drawn(&[0.5, 0.5]);
    assert_eq!(
        picture::difference(&one, &empty).map(|difference| difference.pixels),
        Some(0)
    );
    assert!(
        picture::difference(&two, &empty).is_some_and(|difference| difference.pixels > 0),
        "two readings fill an area"
    );
    window.destroy();
}

/// The Resources page's view options offer how its graphs are drawn, on
/// that page alone: view state kept where it is shown, not a preference
/// (R23.10).
fn graph_options() {
    let window = scripted();
    let wanted = [
        "Draw Charts as S_mooth Graphs",
        "_Draw CPU Chart as Stacked Area Chart",
        "Show Memory in Logarithmic Scale",
    ];
    let offered = |page: &str| -> bool {
        activated(&window, "win.show-page", Some(&page.to_variant()));
        descendants(window.upcast_ref())
            .into_iter()
            .filter_map(|widget| widget.downcast::<gtk::MenuButton>().ok())
            .filter(|button| {
                std::iter::successors(Some(button.clone().upcast::<gtk::Widget>()), |widget| {
                    widget.parent()
                })
                .all(|widget| widget.is_visible())
            })
            .filter_map(|button| button.menu_model())
            .any(|model| {
                let mut labels = Vec::new();
                super::tree::collect(&model, &mut labels);
                wanted
                    .iter()
                    .all(|label| labels.iter().any(|own| own == label))
            })
    };
    assert!(offered("resources"));
    assert!(!offered("processes"));
    assert!(!offered("disks"));
    window.destroy();
}

/// The Resources page of `window`, drawn and compared with the golden
/// `name` of `resources`.
fn shown_resources(window: &atomos_system_monitor::window::Window, name: &str) {
    WidgetExt::activate_action(window, "win.show-page", Some(&"resources".to_variant()))
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::presented(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    drained();
    let drawn = picture::rendered(window).unwrap_or_else(|error| panic!("{}", said(&error)));
    picture::compare(&drawn, &golden("resources", &format!("{name}.png")))
        .unwrap_or_else(|error| panic!("{name}: {}", said(&error)));
}

/// A colour chosen in a legend is the series' setting and its line's
/// colour; a setting changed elsewhere recolours both.
fn colours() {
    let window = three_readings();
    let settings = window.settings();
    let buttons = window.resources_page().colour_buttons();
    // Four processors, then memory, swap, received, sent, read, written.
    assert_eq!(buttons.len(), 10);
    let memory = &buttons[4];
    assert_eq!(graph::written(&memory.rgba()), "#e01b24");
    memory.set_rgba(&graph::colour("#00ff00"));
    assert_eq!(settings.string(keys::MEMORY_COLOUR), "#00ff00");
    let drawn = graphs_of(&window);
    assert_eq!(graph::written(&drawn[1].lines()[0].colour), "#00ff00");
    settings
        .set_string(keys::WRITTEN_COLOUR, "#123456")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(graph::written(&buttons[9].rgba()), "#123456");
    assert_eq!(graph::written(&drawn[3].lines()[1].colour), "#123456");
    settings.reset(keys::MEMORY_COLOUR);
    settings.reset(keys::WRITTEN_COLOUR);
    window.destroy();
}

/// A processor's colour chosen in its legend is written into the list of
/// the processors' colours, those before it given the palette's; a list
/// changed elsewhere recolours the buttons, a processor it names none for
/// in the palette's colour.
fn processor_colours() {
    let window = three_readings();
    let settings = window.settings();
    let buttons = window.resources_page().colour_buttons();
    assert_eq!(settings.strv(keys::CPU_COLOURS).len(), 0, "nothing written");
    buttons[2].set_rgba(&graph::colour("#010203"));
    let written: Vec<String> = settings
        .strv(keys::CPU_COLOURS)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(written, ["#e01b24", "#ff7800", "#010203"]);
    let cpu = graphs_of(&window)[0].clone();
    assert_eq!(graph::written(&cpu.lines()[2].colour), "#010203");
    // A colour that differs only in what the settings do not keep, its
    // opacity, is the same colour written.
    buttons[1].set_rgba(&graph::colour("#ff7800").with_alpha(0.5));
    assert_eq!(graph::written(&buttons[1].rgba()), "#ff7800");
    let unchanged: Vec<String> = settings
        .strv(keys::CPU_COLOURS)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(unchanged, written, "the same colour");
    settings
        .set_strv(keys::CPU_COLOURS, ["#ffffff"])
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    assert_eq!(graph::written(&buttons[0].rgba()), "#ffffff");
    assert_eq!(graph::written(&buttons[2].rgba()), "#f6d32d");
    assert_eq!(graph::written(&cpu.lines()[0].colour), "#ffffff");
    assert_eq!(
        settings.strv(keys::CPU_COLOURS).len(),
        1,
        "not written back"
    );
    settings.reset(keys::CPU_COLOURS);
    window.destroy();
}

/// Each colour button's dialog is titled with the series it colours, as
/// upstream's, and the button is named so.
fn colour_names() {
    let window = three_readings();
    let titles: Vec<String> = window
        .resources_page()
        .colour_buttons()
        .iter()
        .filter_map(gtk::ColorDialogButton::dialog)
        .map(|dialog| dialog.title().to_string())
        .collect();
    assert_eq!(
        titles,
        [
            "Pick a Color for \u{201c}CPU1\u{201d}",
            "Pick a Color for \u{201c}CPU2\u{201d}",
            "Pick a Color for \u{201c}CPU3\u{201d}",
            "Pick a Color for \u{201c}CPU4\u{201d}",
            "Pick a Color for \u{201c}Memory\u{201d}",
            "Pick a Color for \u{201c}Swap\u{201d}",
            "Pick a Color for \u{201c}Receiving\u{201d}",
            "Pick a Color for \u{201c}Sending\u{201d}",
            "Pick a Color for \u{201c}Reading\u{201d}",
            "Pick a Color for \u{201c}Writing\u{201d}",
        ]
    );
    window.destroy();
}

/// A page draws nothing before it is bound to settings, and follows the
/// first settings it is bound to, not a second.
fn bound_once() {
    let page: ResourcesPage = glib::Object::new();
    let mut machine = Scripted::new();
    let first = machine
        .sample(&Wanted::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let second = machine
        .sample(&Wanted::default())
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    let mut resources = Resources::new(graph::POINTS);
    resources.record(&first, &second);
    page.show(&resources);
    let graphs: Vec<graph::Graph> = descendants(page.upcast_ref())
        .into_iter()
        .filter_map(|widget| widget.downcast::<graph::Graph>().ok())
        .collect();
    assert!(graphs.iter().all(|graph| graph.lines().is_empty()));
    page.bind_settings(&fresh_settings());
    let other = gio::Settings::with_backend(
        atomos_system_monitor::settings::SCHEMA.word(),
        &gio::memory_settings_backend_new(),
    );
    other
        .set_string(keys::MEMORY_COLOUR, "#000000")
        .unwrap_or_else(|error| panic!("{}", said(&error)));
    page.bind_settings(&other);
    page.show(&resources);
    assert_eq!(graphs[0].lines().len(), 4);
    assert_eq!(graph::written(&graphs[1].lines()[0].colour), "#e01b24");
}
