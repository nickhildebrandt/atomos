// SPDX-License-Identifier: GPL-3.0-or-later

//! The look held to libadwaita 1.7.6 (differential): every value of the
//! look's module against an extract of libadwaita's stylesheets and its
//! accent table as the measurement 0425 recorded them
//! (`tests/fixtures/libadwaita/`), and every one of libadwaita's 113 custom
//! properties and of the 19 style classes the apps use mapped to a token.
//!
//! libadwaita computes a standalone colour from its background in Oklab
//! (`--standalone-color-oklab`). The test computes it as libadwaita does
//! (`adw_accent_color_to_standalone_rgba`: Oklab's lightness held, back to
//! sRGB, a channel beyond the gamut clipped) and first holds that
//! computation to the 18 standalone accents libadwaita itself computed and
//! the record keeps; only then does it judge the standalone colours the
//! record has no computed value of (destructive, success, warning, error).
//! Those GTK's CSS engine computes, keeping a colour beyond sRGB's gamut
//! as it is and drawing it clipped, as libadwaita's function clips (the
//! desktop test kit's `colour::channels`, which holds the kit's label
//! colours to GTK's so); the record holds no drawn value of them.

use atomos_palette::{Accent, Swatch};
use atomos_style::{
    Appearance, Colour, Family, FocusRing, Layer, Length, Opacity, Radius, Resolver, Rounding,
    Scheme, Shadow, Spacing, Tone, TypeStyle, Variant,
};

/// libadwaita's custom properties, resolved in each scheme.
const VARIABLES: &str = include_str!("fixtures/libadwaita/variables.tsv");

/// libadwaita's accent colours as it computes them.
const ACCENTS: &str = include_str!("fixtures/libadwaita/accents.tsv");

/// libadwaita's values stated in widget rules, and the classes the apps
/// use.
const RULES: &str = include_str!("fixtures/libadwaita/rules.tsv");

/// A token of the look a property of libadwaita's is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token {
    Tone(Tone),
    Swatch(Swatch),
    Opacity(Opacity),
    Radius(Radius),
    Spacing(Spacing),
}

/// The fields of each line of a table, its comments skipped.
fn lines(table: &str) -> impl Iterator<Item = Vec<&str>> {
    table
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
}

/// The token libadwaita's custom property `property` is; none for a
/// property the look has no token for.
fn token(property: &str) -> Option<Token> {
    let name = property.strip_prefix("--")?;
    if let Some(swatch) = Swatch::ALL.into_iter().find(|swatch| swatch.word() == name) {
        return Some(Token::Swatch(swatch));
    }
    if let Some(accent) = name.strip_prefix("accent-").and_then(Accent::of_word) {
        return Some(Token::Tone(Tone::AccentBackgroundOf(accent)));
    }
    let tone = match name {
        "accent-bg-color" => Tone::AccentBackground,
        "accent-fg-color" => Tone::AccentForeground,
        // The rule every standalone colour follows: held through the
        // accent's, and each standalone colour's below.
        "accent-color" | "standalone-color-oklab" => Tone::Accent,
        "destructive-bg-color" => Tone::DestructiveBackground,
        "destructive-fg-color" => Tone::DestructiveForeground,
        "destructive-color" => Tone::Destructive,
        "success-bg-color" => Tone::SuccessBackground,
        "success-fg-color" => Tone::SuccessForeground,
        "success-color" => Tone::Success,
        "warning-bg-color" => Tone::WarningBackground,
        "warning-fg-color" => Tone::WarningForeground,
        "warning-color" => Tone::Warning,
        "error-bg-color" => Tone::ErrorBackground,
        "error-fg-color" => Tone::ErrorForeground,
        "error-color" => Tone::Error,
        "window-bg-color" => Tone::WindowBackground,
        "window-fg-color" => Tone::WindowForeground,
        "view-bg-color" => Tone::ViewBackground,
        "view-fg-color" => Tone::ViewForeground,
        "headerbar-bg-color" => Tone::HeaderBarBackground,
        "headerbar-fg-color" => Tone::HeaderBarForeground,
        "headerbar-border-color" => Tone::HeaderBarBorder,
        "headerbar-backdrop-color" => Tone::HeaderBarBackdrop,
        "headerbar-shade-color" => Tone::HeaderBarShade,
        "headerbar-darker-shade-color" => Tone::HeaderBarDarkerShade,
        "sidebar-bg-color" => Tone::SidebarBackground,
        "sidebar-fg-color" => Tone::SidebarForeground,
        "sidebar-backdrop-color" => Tone::SidebarBackdrop,
        "sidebar-border-color" => Tone::SidebarBorder,
        "sidebar-shade-color" => Tone::SidebarShade,
        "secondary-sidebar-bg-color" => Tone::SecondarySidebarBackground,
        "secondary-sidebar-fg-color" => Tone::SecondarySidebarForeground,
        "secondary-sidebar-backdrop-color" => Tone::SecondarySidebarBackdrop,
        "secondary-sidebar-border-color" => Tone::SecondarySidebarBorder,
        "secondary-sidebar-shade-color" => Tone::SecondarySidebarShade,
        "card-bg-color" => Tone::CardBackground,
        "card-fg-color" => Tone::CardForeground,
        "card-shade-color" => Tone::CardShade,
        "dialog-bg-color" => Tone::DialogBackground,
        "dialog-fg-color" => Tone::DialogForeground,
        "popover-bg-color" => Tone::PopoverBackground,
        "popover-fg-color" => Tone::PopoverForeground,
        "popover-shade-color" => Tone::PopoverShade,
        "thumbnail-bg-color" => Tone::ThumbnailBackground,
        "thumbnail-fg-color" => Tone::ThumbnailForeground,
        "shade-color" => Tone::Shade,
        "scrollbar-outline-color" => Tone::ScrollbarOutline,
        "active-toggle-bg-color" => Tone::ActiveToggleBackground,
        "active-toggle-fg-color" => Tone::ActiveToggleForeground,
        "overview-bg-color" => Tone::OverviewBackground,
        "overview-fg-color" => Tone::OverviewForeground,
        "banner-color" => Tone::Banner,
        "dim-opacity" => return Some(Token::Opacity(Opacity::Dim)),
        "disabled-opacity" => return Some(Token::Opacity(Opacity::Disabled)),
        // The border is an element's foreground at the border's opacity.
        "border-opacity" | "border-color" => return Some(Token::Opacity(Opacity::Border)),
        "window-radius" => return Some(Token::Radius(Radius::Window)),
        // A toggle group's padding around its toggles.
        "-group-padding" => return Some(Token::Spacing(Spacing::ExtraSmall)),
        _ => return None,
    };
    Some(Token::Tone(tone))
}

/// A colour as a table writes it, `#rrggbb` or `#rrggbb <n>%`: its
/// channels and its opacity in thousandths.
fn colour(written: &str) -> ([u8; 3], u16) {
    let (hex, opacity) = written.split_once(' ').unwrap_or((written, "100%"));
    let channel = |at: usize| u8::from_str_radix(&hex[at..at + 2], 16).expect(written);
    ([channel(1), channel(3), channel(5)], thousandths(opacity))
}

/// A share as a table writes it, `<n>%` or `<n>.<tenth>%`, in thousandths.
fn thousandths(written: &str) -> u16 {
    let percent = written.strip_suffix('%').expect(written);
    let (whole, tenth) = percent.split_once('.').unwrap_or((percent, "0"));
    whole.parse::<u16>().expect(written) * 10 + tenth.parse::<u16>().expect(written)
}

/// A length as a table writes it, `<n>px`.
fn pixels(written: &str) -> i16 {
    written
        .strip_suffix("px")
        .expect(written)
        .parse()
        .expect(written)
}

/// A colour of the look as a table writes it.
fn written(colour: Colour) -> ([u8; 3], u16) {
    (
        [colour.red(), colour.green(), colour.blue()],
        colour.opacity().thousandths(),
    )
}

/// sRGB's encoded value of a channel from 0 to 1, made linear.
fn linear(encoded: f64) -> f64 {
    if encoded <= 0.040_45 {
        encoded / 12.92
    } else {
        ((encoded + 0.055) / 1.055).powf(2.4)
    }
}

/// A linear channel encoded as sRGB, clipped to the gamut and made a
/// byte, the nearest.
fn encoded(linear: f64) -> u8 {
    let encoded = if linear <= 0.003_130_8 {
        12.92 * linear
    } else {
        1.055 * linear.powf(1.0 / 2.4) - 0.055
    };
    let byte = (encoded.clamp(0.0, 1.0) * 255.0).round();
    (0..=u8::MAX)
        .find(|candidate| f64::from(*candidate) >= byte)
        .unwrap_or(u8::MAX)
}

/// The Oklab of an sRGB colour (Ottosson, "A perceptual color space for
/// image processing", 2020), as libadwaita's `adw_rgb_to_oklab`.
fn oklab(colour: [u8; 3]) -> [f64; 3] {
    let [red, green, blue] = colour.map(|channel| linear(f64::from(channel) / 255.0));
    let long = (0.412_221_470_8 * red + 0.536_332_536_3 * green + 0.051_445_992_9 * blue).cbrt();
    let middle = (0.211_903_498_2 * red + 0.680_699_545_1 * green + 0.107_396_956_6 * blue).cbrt();
    let short = (0.088_302_461_9 * red + 0.281_718_837_6 * green + 0.629_978_700_5 * blue).cbrt();
    [
        0.210_454_255_3 * long + 0.793_617_785_0 * middle - 0.004_072_046_8 * short,
        1.977_998_495_1 * long - 2.428_592_205_0 * middle + 0.450_593_709_9 * short,
        0.025_904_037_1 * long + 0.782_771_766_2 * middle - 0.808_675_766_0 * short,
    ]
}

/// An Oklab colour in sRGB bytes, a channel beyond the gamut clipped, as
/// libadwaita's `adw_oklab_to_rgb` and the clip GTK draws it with.
fn srgb([lightness, a, b]: [f64; 3]) -> [u8; 3] {
    let long = (lightness + 0.396_337_777_4 * a + 0.215_803_757_3 * b).powi(3);
    let middle = (lightness - 0.105_561_345_8 * a - 0.063_854_172_8 * b).powi(3);
    let short = (lightness - 0.089_484_177_5 * a - 1.291_485_548_0 * b).powi(3);
    [
        4.076_741_662_1 * long - 3.307_711_591_3 * middle + 0.230_969_929_2 * short,
        -1.268_438_004_6 * long + 2.609_757_401_1 * middle - 0.341_319_396_5 * short,
        -0.004_196_086_3 * long - 0.703_418_614_7 * middle + 1.707_614_701_0 * short,
    ]
    .map(encoded)
}

/// A rule of `--standalone-color-oklab`: Oklab's lightness held to at
/// most or at least a bound.
#[derive(Debug, Clone, Copy)]
enum Held {
    AtMost(f64),
    AtLeast(f64),
}

impl Held {
    /// The rule as libadwaita writes it, `min(l, 0.5)` or `max(l, 0.85)`.
    fn read(written: &str) -> Self {
        let bound = |prefix: &str| {
            written
                .strip_prefix(prefix)
                .and_then(|rest| rest.strip_suffix(')'))
                .and_then(|bound| bound.parse().ok())
        };
        bound("min(l, ").map_or_else(
            || Self::AtLeast(bound("max(l, ").expect(written)),
            Self::AtMost,
        )
    }

    /// `background`'s standalone colour by this rule.
    fn standalone(self, background: [u8; 3]) -> [u8; 3] {
        let [lightness, a, b] = oklab(background);
        let lightness = match self {
            Self::AtMost(bound) => lightness.min(bound),
            Self::AtLeast(bound) => lightness.max(bound),
        };
        srgb([lightness, a, b])
    }
}

/// The value of `property` in the light scheme and the dark one.
fn property(property: &str) -> [&'static str; 2] {
    lines(VARIABLES)
        .find(|fields| fields[0] == property)
        .map(|fields| [fields[1], fields[2]])
        .expect(property)
}

/// The colour of a tone in each scheme.
fn tones(tone: Tone) -> [Colour; 2] {
    [Scheme::Light, Scheme::Dark].map(|scheme| {
        Resolver::new(Appearance {
            scheme,
            ..Appearance::DEFAULT
        })
        .tone(tone)
    })
}

/// `rgb(<r>,<g>,<b>)`, as the accent table writes a colour.
fn accent_colour(written: &str) -> [u8; 3] {
    let channels: Vec<u8> = written
        .strip_prefix("rgb(")
        .and_then(|rest| rest.strip_suffix(')'))
        .expect(written)
        .split(',')
        .map(|channel| channel.parse().expect(written))
        .collect();
    channels.try_into().expect(written)
}

/// Verifies: R23.16. Technique: differential. Oracle: reference
/// (libadwaita 1.7.6's own computation of each accent's background and
/// standalone colour in both schemes, recorded; and the test's Oklab
/// computation of the standalone colour, which equals libadwaita's on all
/// 18).
#[test]
fn every_accent_and_its_standalone_colours_are_libadwaita_s() {
    let rules = property("--standalone-color-oklab").map(Held::read);
    let mut accents = 0;
    for fields in lines(ACCENTS) {
        let accent = Accent::of_word(&fields[0].to_lowercase()).expect(fields[0]);
        let background = accent_colour(fields[1]);
        let standalone = [accent_colour(fields[2]), accent_colour(fields[3])];
        assert_eq!(accent.srgb(), background, "{accent:?}");
        assert_eq!(
            tones(Tone::AccentBackgroundOf(accent)).map(written),
            [(background, 1000); 2],
            "{accent:?}"
        );
        assert_eq!(
            rules.map(|rule| rule.standalone(background)),
            standalone,
            "the test's Oklab computation, {accent:?}"
        );
        assert_eq!(
            tones(Tone::AccentOf(accent)).map(written),
            standalone.map(|colour| (colour, 1000)),
            "{accent:?}"
        );
        accents += 1;
    }
    assert_eq!(accents, Accent::ALL.len());
}

/// Verifies: M22.505. Technique: differential. Oracle: reference
/// (libadwaita 1.7.6's custom properties in both schemes, as recorded;
/// each standalone colour computed from its background as libadwaita
/// does).
#[test]
fn every_custom_property_of_libadwaita_is_its_token_s_value() {
    let rules = property("--standalone-color-oklab").map(Held::read);
    let mut judged = 0;
    for fields in lines(VARIABLES) {
        let (name, values) = (fields[0], [fields[1], fields[2]]);
        let Some(token) = token(name) else { continue };
        match token {
            Token::Tone(tone) if values[0].starts_with("standalone ") => {
                let background = values.map(|value| {
                    let source = value.strip_prefix("standalone ").expect(name);
                    property(source)
                });
                let expected = [0, 1].map(|scheme| {
                    let (channels, _) = colour(background[scheme][scheme]);
                    (rules[scheme].standalone(channels), 1000)
                });
                assert_eq!(tones(tone).map(written), expected, "{name}");
            }
            Token::Tone(tone) if name == "--standalone-color-oklab" => {
                assert_eq!(tone, Tone::Accent, "{name}");
            }
            Token::Tone(tone) => {
                assert_eq!(tones(tone).map(written), values.map(colour), "{name}");
            }
            Token::Swatch(swatch) => {
                assert_eq!([(swatch.srgb(), 1000); 2], values.map(colour), "{name}");
            }
            Token::Opacity(opacity) if name == "--border-color" => {
                assert_eq!(values, ["currentColor --border-opacity"; 2], "{name}");
                assert_eq!(opacity, Opacity::Border, "{name}");
            }
            Token::Opacity(opacity) => {
                assert_eq!(
                    [opacity.share().thousandths(); 2],
                    values.map(thousandths),
                    "{name}"
                );
            }
            Token::Radius(radius) => {
                let rounding = radius.rounding();
                assert!(
                    matches!(rounding, Rounding::Radius(length)
                        if [length.pixels(); 2] == values.map(pixels)),
                    "{name}: {rounding:?}"
                );
            }
            Token::Spacing(spacing) => {
                assert_eq!([spacing.length().pixels(); 2], values.map(pixels), "{name}");
            }
        }
        judged += 1;
    }
    assert_eq!(judged, 113);
}

/// Verifies: M22.505. Technique: exhaustive. Oracle: reference (every custom
/// property libadwaita 1.7.6 declares maps to a token: none unmapped).
#[test]
fn every_custom_property_of_libadwaita_maps_to_a_token() {
    let properties: Vec<&str> = lines(VARIABLES).map(|fields| fields[0]).collect();
    let unmapped: Vec<&str> = properties
        .iter()
        .copied()
        .filter(|property| token(property).is_none())
        .collect();
    assert_eq!(unmapped, Vec::<&str>::new());
    assert_eq!(properties.len(), 113);
    assert_eq!(token("--no-such-color"), None);
    assert_eq!(token("no-dashes"), None);
}

/// The text style of libadwaita's class `class`.
fn type_style(class: &str) -> TypeStyle {
    [
        TypeStyle::Title1,
        TypeStyle::Title2,
        TypeStyle::Title3,
        TypeStyle::Title4,
        TypeStyle::Heading,
        TypeStyle::CaptionHeading,
        TypeStyle::Caption,
        TypeStyle::Body,
        TypeStyle::Monospace,
        TypeStyle::Numeric,
    ]
    .into_iter()
    .find(|style| Variant::Type(*style).class() == class)
    .expect(class)
}

/// The variant of libadwaita's class `class`: `dim-label` is libadwaita
/// 1.7's former name of `dimmed`, which it keeps.
fn variant(class: &str) -> Variant {
    let class = if class == "dim-label" {
        "dimmed"
    } else {
        class
    };
    VARIANTS
        .into_iter()
        .find(|variant| variant.class() == class)
        .unwrap_or_else(|| Variant::Type(type_style(class)))
}

/// The variants other than a text style.
const VARIANTS: [Variant; 11] = [
    Variant::Flat,
    Variant::Suggested,
    Variant::Destructive,
    Variant::Circular,
    Variant::Pill,
    Variant::Card,
    Variant::BoxedList,
    Variant::Osd,
    Variant::Dim,
    Variant::NavigationSidebar,
    Variant::Accent,
];

/// Whether `variant` is one of [`VARIANTS`] rather than a text style: the
/// match names every variant, so one added and not listed is no build.
const fn listed(variant: Variant) -> bool {
    match variant {
        Variant::Flat
        | Variant::Suggested
        | Variant::Destructive
        | Variant::Circular
        | Variant::Pill
        | Variant::Card
        | Variant::BoxedList
        | Variant::Osd
        | Variant::Dim
        | Variant::NavigationSidebar
        | Variant::Accent => true,
        Variant::Type(_) => false,
    }
}

/// Verifies: M22.505, R10.2. Technique: exhaustive. Oracle: reference (each
/// variant other than a text style is one of the style classes the apps
/// use, as the record's classes.tsv names them: no variant beyond them).
#[test]
fn every_variant_is_a_class_the_apps_use() {
    let classes: Vec<&str> = lines(RULES)
        .filter(|fields| fields[0] == "class")
        .map(|fields| fields[1])
        .collect();
    assert_eq!(classes.len(), 19);
    for variant in VARIANTS {
        assert!(listed(variant), "{variant:?}");
        assert!(classes.contains(&variant.class()), "{variant:?}");
    }
    assert!(!listed(Variant::Type(TypeStyle::Body)));
}

/// A token of the rules' table by its kind and name.
fn rule_token(kind: &str, name: &str) -> RuleToken {
    match (kind, name) {
        ("radius", "small") => RuleToken::Radius(Radius::Small),
        ("radius", "control") => RuleToken::Radius(Radius::Control),
        ("radius", "card") => RuleToken::Radius(Radius::Card),
        ("radius", "window") => RuleToken::Radius(Radius::Window),
        ("radius", "alert") => RuleToken::Radius(Radius::Alert),
        ("radius", "pill") => RuleToken::Radius(Radius::Pill),
        ("layer", "control-hovered") => RuleToken::Layer(Layer::ControlHovered),
        ("layer", "control-pressed") => RuleToken::Layer(Layer::ControlPressed),
        ("layer", "control-checked") => RuleToken::Layer(Layer::ControlChecked),
        ("layer", "control-checked-hovered") => RuleToken::Layer(Layer::ControlCheckedHovered),
        ("layer", "control-checked-pressed") => RuleToken::Layer(Layer::ControlCheckedPressed),
        ("layer", "row-hovered") => RuleToken::Layer(Layer::RowHovered),
        ("layer", "row-pressed") => RuleToken::Layer(Layer::RowPressed),
        ("layer", "selected") => RuleToken::Layer(Layer::Selected),
        ("layer", "selected-hovered") => RuleToken::Layer(Layer::SelectedHovered),
        ("layer", "selected-pressed") => RuleToken::Layer(Layer::SelectedPressed),
        ("shadow", "card") => RuleToken::Shadow(Shadow::Card),
        ("shadow", "popover") => RuleToken::Shadow(Shadow::Popover),
        ("shadow", "window") => RuleToken::Shadow(Shadow::Window),
        ("shadow", "toast") => RuleToken::Shadow(Shadow::Toast),
        ("type", class) => RuleToken::Type(type_style(class)),
        ("class", class) => RuleToken::Class(variant(class)),
        ("focus-ring", aspect) => RuleToken::FocusRing(aspect.to_owned()),
        (kind, name) => panic!("a rule the test does not know: {kind} {name}"),
    }
}

/// A token a rule of libadwaita's states the value of.
#[derive(Debug)]
enum RuleToken {
    Radius(Radius),
    Layer(Layer),
    Shadow(Shadow),
    Type(TypeStyle),
    Class(Variant),
    FocusRing(String),
}

/// A font as the rules' table writes it, `<weight> <size>%`, `-` for what
/// the style keeps.
fn font(written: &str) -> (Option<u16>, Option<u16>) {
    let (weight, size) = written.split_once(' ').expect(written);
    let read = |field: &str, suffix: &str| {
        (field != "-").then(|| {
            field
                .strip_suffix(suffix)
                .expect(written)
                .parse()
                .expect(written)
        })
    };
    (read(weight, ""), read(size, "%"))
}

/// A shadow's layer as a table writes it: its offsets, blur and spread,
/// and its colour.
type Measured = ([i16; 4], ([u8; 3], u16));

/// A shadow as the rules' table writes it: its layers, each
/// `<x> <y> <blur> <spread> <colour>`.
fn shadow(written: &str) -> Vec<Measured> {
    written
        .split(", ")
        .map(|layer| {
            let fields: Vec<&str> = layer.splitn(5, ' ').collect();
            let measure = |at: usize| fields[at].parse::<i16>().expect(layer);
            (
                [measure(0), measure(1), measure(2), measure(3)],
                colour(fields[4]),
            )
        })
        .collect()
}

/// Verifies: M22.505, R10.2. Technique: differential. Oracle: reference
/// (libadwaita 1.7.6's widget rules as recorded: its type scale, radii,
/// state layers, focus ring and shadows; and every style class the apps
/// use, a variant each. No spacing grid: libadwaita states none).
#[test]
fn every_value_libadwaita_s_rules_state_is_its_token_s() {
    let mut judged = 0;
    for fields in lines(RULES) {
        let (kind, name, value) = (fields[0], fields[1], fields[2]);
        match rule_token(kind, name) {
            RuleToken::Radius(radius) => {
                let rounding = radius.rounding();
                assert!(
                    matches!(rounding, Rounding::Full if value == "9999px")
                        || matches!(rounding, Rounding::Radius(length)
                            if length.pixels() == pixels(value)),
                    "{name}: {rounding:?}"
                );
            }
            RuleToken::Layer(layer) => {
                assert_eq!(layer.share().thousandths(), thousandths(value), "{name}");
                let over_accent = fields[3].contains("--accent-bg-color");
                assert_eq!(layer.tone().is_some(), over_accent, "{name}");
            }
            RuleToken::Shadow(cast) => {
                let layers: Vec<Measured> = cast
                    .layers()
                    .iter()
                    .map(|layer| {
                        (
                            [layer.x(), layer.y(), layer.blur(), layer.spread()]
                                .map(Length::pixels),
                            written(layer.colour()),
                        )
                    })
                    .collect();
                assert_eq!(layers, shadow(value), "{name}");
            }
            RuleToken::Type(style) => {
                let font = style.font();
                assert_eq!((font.weight(), font.size()), self::font(value), "{name}");
                assert_eq!(font.tabular(), name == "numeric", "{name}");
                assert_eq!(font.family() == Family::Monospace, name == "monospace");
            }
            RuleToken::Class(variant) => {
                assert!(
                    variant.class() == name || name == "dim-label",
                    "{name}: {variant:?}"
                );
            }
            RuleToken::FocusRing(aspect) => {
                let measured = match aspect.as_str() {
                    "width" => FocusRing::width().pixels() == pixels(value),
                    "offset" => FocusRing::offset().pixels() == pixels(value),
                    "colour" => {
                        FocusRing::share().thousandths() == thousandths(value)
                            && FocusRing::tone() == Tone::Accent
                    }
                    aspect => panic!("a focus ring's aspect the test does not know: {aspect}"),
                };
                assert!(measured, "{aspect}");
            }
        }
        judged += 1;
    }
    assert_eq!(judged, 52);
}
