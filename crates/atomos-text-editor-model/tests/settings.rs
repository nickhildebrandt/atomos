// SPDX-License-Identifier: GPL-3.0-or-later

//! A page's settings resolved from its layers: src/editor-page-settings.c
//! (`editor_page_settings_update`, `UPDATE_SETTING`, and the order
//! `editor_page_settings_changed_discover_settings_cb` adds the providers
//! in), src/editor-page-gsettings.c and the schema
//! data/org.gnome.TextEditor.gschema.xml of GNOME Text Editor 51.0.
//! Upstream has no test of them; each test cites the lines it follows.

use atomos_text_editor_model::settings::{
    Font, IndentWidth, Layer, Layers, MarginPosition, Settings, Source, Sources, Width, resolve,
};
use proptest::prelude::*;

/// A width that is one, failing the test where it is not.
fn width(columns: u32) -> Width {
    Width::new(columns).unwrap_or_else(|| panic!("{columns} columns are a width"))
}

/// A margin position that is one, failing the test where it is not.
fn margin(column: u32) -> MarginPosition {
    MarginPosition::new(column).unwrap_or_else(|| panic!("column {column} is a margin position"))
}

#[test]
fn a_width_holds_one_to_thirty_two_columns() {
    // The range of GSettings' tab-width key and of GtkSourceView's
    // tab-width property (gschema.xml:43-48, editor-page-settings.c:596-601).
    assert_eq!(Width::new(0), None);
    assert_eq!(width(1).get(), 1);
    assert_eq!(width(32).get(), 32);
    assert_eq!(Width::new(33), None);
    assert_eq!(Width::new(u32::MAX), None);
    assert_eq!((Width::MINIMUM, Width::MAXIMUM), (1, 32));
}

#[test]
fn an_indent_width_of_minus_one_is_the_tab_width() {
    // gschema.xml:49-54: "The number of spaces to indent or -1 to use
    // tab-width"; GtkSourceView's own range is -1 to 32.
    assert_eq!(IndentWidth::new(-1), Some(IndentWidth::TabWidth));
    assert_eq!(IndentWidth::new(0), None);
    assert_eq!(IndentWidth::new(-2), None);
    assert_eq!(IndentWidth::new(4), Some(IndentWidth::Columns(width(4))));
    assert_eq!(IndentWidth::new(32), Some(IndentWidth::Columns(width(32))));
    assert_eq!(IndentWidth::new(33), None);
    assert_eq!(IndentWidth::TabWidth.get(), -1);
    assert_eq!(IndentWidth::Columns(width(4)).get(), 4);
}

#[test]
fn a_margin_position_holds_columns_one_to_a_thousand() {
    // gschema.xml:65-70 and editor-page-settings.c:561-566.
    assert_eq!(MarginPosition::new(0), None);
    assert_eq!(margin(1).get(), 1);
    assert_eq!(margin(1000).get(), 1000);
    assert_eq!(MarginPosition::new(1001), None);
    assert_eq!(MarginPosition::new(u32::MAX), None);
    assert_eq!(
        (MarginPosition::MINIMUM, MarginPosition::MAXIMUM),
        (1, 1000)
    );
}

#[test]
fn the_preferences_font_is_the_system_font_while_it_is_chosen() {
    // editor-page-gsettings.c:89-101: custom-font is NULL while
    // use-system-font is on.
    assert_eq!(Font::of_preferences(true, "Monospace 11"), Font::System);
    assert_eq!(
        Font::of_preferences(false, "Source Code Pro 12"),
        Font::Custom("Source Code Pro 12".to_owned())
    );
}

#[test]
fn the_default_preferences_are_the_schemas_defaults() {
    // gschema.xml's defaults; implicit-trailing-newline, which the schema
    // does not hold, as editor_page_settings_init sets it
    // (editor-page-settings.c:649).
    let preferences = Settings::default();
    assert_eq!(preferences.custom_font, Font::System);
    assert!(!preferences.insert_spaces_instead_of_tabs);
    assert_eq!(preferences.right_margin_position, margin(80));
    assert!(!preferences.show_line_numbers);
    assert!(!preferences.show_right_margin);
    assert!(preferences.use_system_font);
    assert!(preferences.wrap_text);
    assert_eq!(preferences.tab_width, width(8));
    assert!(!preferences.show_map);
    assert!(!preferences.highlight_current_line);
    assert!(preferences.auto_indent);
    assert_eq!(preferences.indent_width, IndentWidth::TabWidth);
    assert!(preferences.highlight_matching_brackets);
    assert!(preferences.implicit_trailing_newline);
    assert!(
        !preferences.trim_trailing_whitespace,
        "the port's trim on save is off: Markdown's hard line break is two trailing spaces (Q13)"
    );
}

#[test]
fn each_source_is_named_by_a_word_of_its_own() {
    let words = [
        Source::Page,
        Source::Modeline,
        Source::EditorConfig,
        Source::Language,
        Source::Preferences,
    ]
    .map(Source::word);
    assert_eq!(
        words,
        [
            "page",
            "modeline",
            "editorconfig",
            "language",
            "preferences"
        ]
    );
}

#[test]
fn with_no_layer_answering_every_setting_is_the_preferences() {
    let preferences = Settings {
        tab_width: width(3),
        ..Settings::default()
    };
    let resolution = resolve(&Layers::default(), true, &preferences);
    assert_eq!(resolution.settings, preferences);
    assert_eq!(resolution.sources, every_source(Source::Preferences));
}

#[test]
fn the_page_overrides_every_other_layer() {
    // UPDATE_SETTING (editor-page-settings.c:146-169): a setting the person
    // set for the page ignores every provider.
    let layers = Layers {
        page: Layer {
            tab_width: Some(width(2)),
            ..Layer::default()
        },
        modeline: Layer {
            tab_width: Some(width(4)),
            ..Layer::default()
        },
        editorconfig: Layer {
            tab_width: Some(width(6)),
            ..Layer::default()
        },
        language: Layer {
            tab_width: Some(width(8)),
            ..Layer::default()
        },
    };
    let resolution = resolve(&layers, true, &Settings::default());
    assert_eq!(resolution.settings.tab_width, width(2));
    assert_eq!(resolution.sources.tab_width, Source::Page);
}

#[test]
fn the_modeline_comes_before_editorconfig_and_editorconfig_before_the_language() {
    // editor-page-settings.c:233-237: modelines, then EditorConfig, then the
    // language's defaults.
    let layers = Layers {
        modeline: Layer {
            wrap_text: Some(false),
            ..Layer::default()
        },
        editorconfig: Layer {
            wrap_text: Some(true),
            indent_width: Some(IndentWidth::Columns(width(3))),
            ..Layer::default()
        },
        language: Layer {
            indent_width: Some(IndentWidth::Columns(width(2))),
            implicit_trailing_newline: Some(false),
            ..Layer::default()
        },
        ..Layers::default()
    };
    let resolution = resolve(&layers, true, &Settings::default());
    assert!(!resolution.settings.wrap_text);
    assert_eq!(resolution.sources.wrap_text, Source::Modeline);
    assert_eq!(
        resolution.settings.indent_width,
        IndentWidth::Columns(width(3))
    );
    assert_eq!(resolution.sources.indent_width, Source::EditorConfig);
    assert!(!resolution.settings.implicit_trailing_newline);
    assert_eq!(
        resolution.sources.implicit_trailing_newline,
        Source::Language
    );
}

#[test]
fn without_discovery_only_the_page_and_the_preferences_answer() {
    // editor-page-settings.c:231-240: the three discovering providers are
    // added only while discover-settings is on.
    let layers = Layers {
        page: Layer {
            show_map: Some(true),
            ..Layer::default()
        },
        modeline: Layer {
            tab_width: Some(width(4)),
            ..Layer::default()
        },
        editorconfig: Layer {
            insert_spaces_instead_of_tabs: Some(true),
            ..Layer::default()
        },
        language: Layer {
            implicit_trailing_newline: Some(false),
            ..Layer::default()
        },
    };
    let resolution = resolve(&layers, false, &Settings::default());
    assert!(resolution.settings.show_map);
    assert_eq!(resolution.sources.show_map, Source::Page);
    assert_eq!(resolution.settings.tab_width, width(8));
    assert_eq!(resolution.sources.tab_width, Source::Preferences);
    assert!(!resolution.settings.insert_spaces_instead_of_tabs);
    assert!(resolution.settings.implicit_trailing_newline);
    assert_eq!(
        resolution.sources.implicit_trailing_newline,
        Source::Preferences
    );
}

/// Requirement: M12.22 and Q13, trimming on save is off by default, an
/// `.editorconfig`'s `trim_trailing_whitespace` overrides the preference for
/// its files, and the page's choice overrides the `.editorconfig`, as every
/// setting's layers do. Technique: decision table over the three layers
/// that may answer, with discovery on and off. Oracle: the module's order
/// of precedence, written out row by row.
#[test]
fn trimming_on_save_is_decided_by_the_page_then_editorconfig_then_the_preference() {
    let answering = |trim: Option<bool>| Layer {
        trim_trailing_whitespace: trim,
        ..Layer::default()
    };
    // page, editorconfig, preference, discovery: the setting and its source.
    let rows = [
        (None, None, false, true, false, Source::Preferences),
        (None, None, true, true, true, Source::Preferences),
        (None, Some(true), false, true, true, Source::EditorConfig),
        (None, Some(false), true, true, false, Source::EditorConfig),
        (Some(false), Some(true), true, true, false, Source::Page),
        (Some(true), Some(false), false, true, true, Source::Page),
        (None, Some(true), false, false, false, Source::Preferences),
        (Some(true), Some(false), false, false, true, Source::Page),
    ];
    for (page, editorconfig, preference, discover, trimmed, source) in rows {
        let layers = Layers {
            page: answering(page),
            editorconfig: answering(editorconfig),
            ..Layers::default()
        };
        let preferences = Settings {
            trim_trailing_whitespace: preference,
            ..Settings::default()
        };
        let resolution = resolve(&layers, discover, &preferences);
        assert_eq!(
            (
                resolution.settings.trim_trailing_whitespace,
                resolution.sources.trim_trailing_whitespace
            ),
            (trimmed, source),
            "page {page:?}, editorconfig {editorconfig:?}, preference {preference}, discovery {discover}"
        );
    }
}

/// The same source for every setting.
fn every_source(source: Source) -> Sources {
    Sources {
        custom_font: source,
        insert_spaces_instead_of_tabs: source,
        right_margin_position: source,
        show_line_numbers: source,
        show_right_margin: source,
        use_system_font: source,
        wrap_text: source,
        tab_width: source,
        show_map: source,
        highlight_current_line: source,
        auto_indent: source,
        indent_width: source,
        highlight_matching_brackets: source,
        implicit_trailing_newline: source,
        trim_trailing_whitespace: source,
    }
}

/// The number of settings.
const SETTINGS: usize = 15;

/// A layer answering the settings whose bits `answered` sets, each with a
/// value made of `tag`.
fn layer_answering(answered: u32, tag: u32) -> Layer {
    let answers = |bit: usize| answered & (1 << bit) != 0;
    let flag = tag.is_multiple_of(2);
    let columns = tag % 32 + 1;
    Layer {
        custom_font: answers(0).then(|| Font::Custom(format!("Font {tag}"))),
        insert_spaces_instead_of_tabs: answers(1).then_some(flag),
        right_margin_position: answers(2).then(|| margin(tag % 1000 + 1)),
        show_line_numbers: answers(3).then_some(flag),
        show_right_margin: answers(4).then_some(!flag),
        use_system_font: answers(5).then_some(flag),
        wrap_text: answers(6).then_some(!flag),
        tab_width: answers(7).then(|| width(columns)),
        show_map: answers(8).then_some(flag),
        highlight_current_line: answers(9).then_some(flag),
        auto_indent: answers(10).then_some(!flag),
        indent_width: answers(11).then(|| IndentWidth::Columns(width(columns))),
        highlight_matching_brackets: answers(12).then_some(flag),
        implicit_trailing_newline: answers(13).then_some(!flag),
        trim_trailing_whitespace: answers(14).then_some(flag),
    }
}

/// Every setting of a layer, written, `None` where it does not answer.
fn layer_values(layer: &Layer) -> [Option<String>; SETTINGS] {
    [
        layer.custom_font.as_ref().map(|value| format!("{value:?}")),
        layer
            .insert_spaces_instead_of_tabs
            .map(|value| value.to_string()),
        layer
            .right_margin_position
            .map(|value| value.get().to_string()),
        layer.show_line_numbers.map(|value| value.to_string()),
        layer.show_right_margin.map(|value| value.to_string()),
        layer.use_system_font.map(|value| value.to_string()),
        layer.wrap_text.map(|value| value.to_string()),
        layer.tab_width.map(|value| value.get().to_string()),
        layer.show_map.map(|value| value.to_string()),
        layer.highlight_current_line.map(|value| value.to_string()),
        layer.auto_indent.map(|value| value.to_string()),
        layer.indent_width.map(|value| value.get().to_string()),
        layer
            .highlight_matching_brackets
            .map(|value| value.to_string()),
        layer
            .implicit_trailing_newline
            .map(|value| value.to_string()),
        layer
            .trim_trailing_whitespace
            .map(|value| value.to_string()),
    ]
}

/// Every setting of a resolution's settings, written as [`layer_values`]
/// writes them.
fn settings_values(settings: &Settings) -> [String; SETTINGS] {
    let layer = Layer {
        custom_font: Some(settings.custom_font.clone()),
        insert_spaces_instead_of_tabs: Some(settings.insert_spaces_instead_of_tabs),
        right_margin_position: Some(settings.right_margin_position),
        show_line_numbers: Some(settings.show_line_numbers),
        show_right_margin: Some(settings.show_right_margin),
        use_system_font: Some(settings.use_system_font),
        wrap_text: Some(settings.wrap_text),
        tab_width: Some(settings.tab_width),
        show_map: Some(settings.show_map),
        highlight_current_line: Some(settings.highlight_current_line),
        auto_indent: Some(settings.auto_indent),
        indent_width: Some(settings.indent_width),
        highlight_matching_brackets: Some(settings.highlight_matching_brackets),
        implicit_trailing_newline: Some(settings.implicit_trailing_newline),
        trim_trailing_whitespace: Some(settings.trim_trailing_whitespace),
    };
    layer_values(&layer).map(Option::unwrap_or_default)
}

/// Every source, in the order of [`layer_values`].
fn source_list(sources: &Sources) -> [Source; SETTINGS] {
    [
        sources.custom_font,
        sources.insert_spaces_instead_of_tabs,
        sources.right_margin_position,
        sources.show_line_numbers,
        sources.show_right_margin,
        sources.use_system_font,
        sources.wrap_text,
        sources.tab_width,
        sources.show_map,
        sources.highlight_current_line,
        sources.auto_indent,
        sources.indent_width,
        sources.highlight_matching_brackets,
        sources.implicit_trailing_newline,
        sources.trim_trailing_whitespace,
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Every setting is the first answer of the layers asked, in
    /// upstream's order, and the preferences' where none answers.
    #[test]
    fn every_setting_is_the_first_layers_answer_that_takes_part(
        answered in prop::array::uniform4(0_u32..1 << SETTINGS),
        discover_settings in any::<bool>(),
        tag in 0_u32..1000,
    ) {
        let layers = Layers {
            page: layer_answering(answered[0], tag),
            modeline: layer_answering(answered[1], tag + 1),
            editorconfig: layer_answering(answered[2], tag + 2),
            language: layer_answering(answered[3], tag + 3),
        };
        let preferences = Settings {
            custom_font: Font::Custom("Preferred 10".to_owned()),
            ..Settings::default()
        };
        let resolution = resolve(&layers, discover_settings, &preferences);
        let mut asked = vec![(Source::Page, &layers.page)];
        if discover_settings {
            asked.extend([
                (Source::Modeline, &layers.modeline),
                (Source::EditorConfig, &layers.editorconfig),
                (Source::Language, &layers.language),
            ]);
        }
        let values = settings_values(&resolution.settings);
        let sources = source_list(&resolution.sources);
        let preferred = settings_values(&preferences);
        for setting in 0..SETTINGS {
            let expected = asked
                .iter()
                .find_map(|(source, layer)| {
                    layer_values(layer)[setting].clone().map(|value| (value, *source))
                })
                .unwrap_or_else(|| (preferred[setting].clone(), Source::Preferences));
            prop_assert_eq!(
                (values[setting].clone(), sources[setting]),
                expected,
                "setting {} of {}",
                setting,
                SETTINGS
            );
        }
    }

    /// A width, an indent width and a margin position are made of a
    /// number exactly where it is within their range, and give it back.
    #[test]
    fn a_bounded_number_is_held_exactly_within_its_range(number in any::<i32>()) {
        let unsigned = u32::try_from(number).ok();
        let width = unsigned.and_then(Width::new);
        prop_assert_eq!(width.is_some(), (1..=32).contains(&number));
        prop_assert_eq!(width.map(Width::get), unsigned.filter(|_| width.is_some()));
        let indent = IndentWidth::new(number);
        prop_assert_eq!(indent.is_some(), number == -1 || (1..=32).contains(&number));
        prop_assert_eq!(indent.map(IndentWidth::get), indent.map(|_| number));
        let position = unsigned.and_then(MarginPosition::new);
        prop_assert_eq!(position.is_some(), (1..=1000).contains(&number));
        prop_assert_eq!(position.map(MarginPosition::get), unsigned.filter(|_| position.is_some()));
    }
}
