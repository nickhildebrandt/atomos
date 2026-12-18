// SPDX-License-Identifier: GPL-3.0-or-later

//! The window's colours taken from the style scheme of the text (GNOME Text
//! Editor 51.0's `src/editor-recoloring.c`): libadwaita's named colours
//! defined anew, so that the header bar, the sidebar and the popovers wear
//! the scheme's colours around its text.
//!
//! A scheme answers through [`Scheme`]: its identifier, its metadata, and
//! the colours of its styles, which the program reads of GtkSourceView and
//! hands in. Upstream read a scheme's text colours uninitialised where the
//! scheme left them unset; here a scheme without a text background is not
//! recoloured at all. Upstream told libadwaita's own schemes by their
//! translated names; here by their identifiers.

use std::fmt::Write as _;

/// The colour names every recolouring sets from the window's colours.
const SHARED: &str = "@define-color card_fg_color @window_fg_color;\n\
@define-color headerbar_border_color @window_fg_color;\n\
@define-color popover_fg_color @window_fg_color;\n\
@define-color dialog_fg_color @window_fg_color;\n\
@define-color dark_fill_bg_color @headerbar_bg_color;\n\
@define-color sidebar_backdrop_color @window_bg_color;\n\
@define-color sidebar_fg_color @window_fg_color;\n\
@define-color view_fg_color @window_fg_color;\n";

/// The cards of a light scheme.
const LIGHT_SUFFIX: &str = "@define-color card_bg_color alpha(white, .8);\n";

/// The cards of a dark scheme.
const DARK_SUFFIX: &str = "@define-color card_bg_color alpha(white, .08);\n";

/// A colour with its opacity, each channel from 0 to 1.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Rgba {
    /// The red channel.
    pub red: f32,
    /// The green channel.
    pub green: f32,
    /// The blue channel.
    pub blue: f32,
    /// The opacity.
    pub alpha: f32,
}

/// Opaque white.
pub const WHITE: Rgba = Rgba {
    red: 1.0,
    green: 1.0,
    blue: 1.0,
    alpha: 1.0,
};

/// Opaque black.
pub const BLACK: Rgba = Rgba {
    red: 0.0,
    green: 0.0,
    blue: 0.0,
    alpha: 1.0,
};

impl Rgba {
    /// The colour opaque.
    #[must_use]
    pub const fn opaque(self) -> Self {
        Self { alpha: 1.0, ..self }
    }

    /// Whether the colour is visible enough to count: an opacity of at
    /// least a tenth (upstream's test).
    #[must_use]
    pub fn visible(self) -> bool {
        self.alpha >= 0.1
    }

    /// The colour as CSS writes it, as GDK's `gdk_rgba_to_string` does:
    /// `rgb(r,g,b)` where opaque, else `rgba(r,g,b,a)`.
    #[must_use]
    pub fn css(self) -> String {
        let channel = |value: f32| (value.clamp(0.0, 1.0) * 255.0).round();
        if (self.alpha - 1.0).abs() < f32::EPSILON {
            format!(
                "rgb({},{},{})",
                channel(self.red),
                channel(self.green),
                channel(self.blue)
            )
        } else {
            format!(
                "rgba({},{},{},{})",
                channel(self.red),
                channel(self.green),
                channel(self.blue),
                self.alpha.clamp(0.0, 1.0)
            )
        }
    }
}

/// What the recolouring asks of a style scheme.
pub trait Scheme {
    /// The scheme's identifier, such as `Adwaita-dark`.
    fn identifier(&self) -> &str;
    /// The scheme's metadata `key`, such as `variant`.
    fn metadata(&self, key: &str) -> Option<String>;
    /// The scheme's metadata `key` read as a colour.
    fn metadata_colour(&self, key: &str) -> Option<Rgba>;
    /// The foreground of the scheme's style `style`, where set.
    fn foreground(&self, style: &str) -> Option<Rgba>;
    /// The background of the scheme's style `style`, where set.
    fn background(&self, style: &str) -> Option<Rgba>;
}

/// A style's foreground, where set and visible.
fn foreground(scheme: &dyn Scheme, style: &str) -> Option<Rgba> {
    scheme.foreground(style).filter(|colour| colour.visible())
}

/// A style's background, where set and visible.
fn background(scheme: &dyn Scheme, style: &str) -> Option<Rgba> {
    scheme.background(style).filter(|colour| colour.visible())
}

/// Whether `scheme` is dark: as its `variant` metadata says, else as its
/// identifier's `-dark` says, else by the perceived brightness of its text
/// background (HSP, at most half bright).
#[must_use]
pub fn is_dark(scheme: &dyn Scheme) -> bool {
    match scheme.metadata("variant").as_deref() {
        Some("light") => return false,
        Some("dark") => return true,
        _ => {}
    }
    if scheme.identifier().contains("-dark") {
        return true;
    }
    background(scheme, "text").is_some_and(|colour| {
        let red = f64::from(colour.red) * 255.0;
        let green = f64::from(colour.green) * 255.0;
        let blue = f64::from(colour.blue) * 255.0;
        (0.299 * red * red + 0.587 * green * green + 0.114 * blue * blue).sqrt() <= 127.5
    })
}

/// Defines the colour `name` as `colour`, made opaque.
fn define(css: &mut String, name: &str, colour: Rgba) {
    let _ = writeln!(css, "@define-color {name} {};", colour.opaque().css());
}

/// Defines the colour `name` as the mix of `a` and `b` at `level`.
fn mixed(css: &mut String, name: &str, a: Rgba, b: Rgba, level: f64) {
    let _ = writeln!(
        css,
        "@define-color {name} mix({},{},{level});",
        a.css(),
        b.css()
    );
}

/// The stylesheet that recolours the window after `scheme`, or `None` for
/// libadwaita's own schemes, whose colours the window already wears, and
/// for a scheme that gives its text no background.
#[must_use]
pub fn css(scheme: &dyn Scheme) -> Option<String> {
    if scheme.identifier().starts_with("Adwaita") {
        return None;
    }
    let text_background = background(scheme, "text")?;
    let text_foreground = foreground(scheme, "text");
    let dark = is_dark(scheme);
    let alternative = if dark { WHITE } else { BLACK };
    let mut css = String::from(SHARED);
    let _ = writeln!(css, "/* {} */", scheme.identifier().replace("*/", ""));

    match (scheme.metadata_colour("window_bg_color"), text_foreground) {
        (Some(colour), _) => define(&mut css, "window_bg_color", colour),
        (None, Some(_)) if dark => define(&mut css, "window_bg_color", text_background),
        (None, Some(text)) => mixed(&mut css, "window_bg_color", text_background, text, 0.03),
        (None, None) if dark => mixed(&mut css, "window_bg_color", text_background, WHITE, 0.025),
        (None, None) => mixed(&mut css, "window_bg_color", text_background, WHITE, 0.1),
    }
    for name in ["window_fg_color", "headerbar_fg_color"] {
        match (scheme.metadata_colour(name), text_foreground) {
            (Some(colour), _) => define(&mut css, name, colour),
            (None, Some(text)) => define(&mut css, name, text),
            (None, None) => mixed(
                &mut css,
                name,
                text_background,
                alternative,
                if dark { 0.05 } else { 0.025 },
            ),
        }
    }
    let text = text_foreground.unwrap_or(alternative);
    let sidebar_foreground = scheme
        .metadata_colour("sidebar_fg_color")
        .or_else(|| foreground(scheme, "line-numbers"))
        .unwrap_or(text);
    define(&mut css, "sidebar_fg_color", sidebar_foreground);
    let sidebar_background = scheme
        .metadata_colour("sidebar_bg_color")
        .or_else(|| background(scheme, "line-numbers"))
        .unwrap_or(text_background);
    define(&mut css, "sidebar_bg_color", sidebar_background);
    match scheme.metadata_colour("headerbar_bg_color") {
        Some(colour) => define(&mut css, "headerbar_bg_color", colour),
        None => mixed(
            &mut css,
            "headerbar_bg_color",
            text_background,
            WHITE,
            if dark { 0.07 } else { 0.25 },
        ),
    }
    match scheme.metadata_colour("popover_bg_color") {
        Some(colour) => define(&mut css, "popover_bg_color", colour),
        None => mixed(
            &mut css,
            "popover_bg_color",
            text_background,
            WHITE,
            if dark { 0.07 } else { 0.25 },
        ),
    }
    if let Some(colour) = scheme.metadata_colour("popover_fg_color") {
        define(&mut css, "popover_fg_color", colour);
    }
    if dark {
        mixed(&mut css, "dialog_bg_color", text_background, WHITE, 0.07);
        mixed(&mut css, "view_bg_color", text_background, BLACK, 0.1);
    } else {
        define(&mut css, "dialog_bg_color", text_background);
        mixed(&mut css, "view_bg_color", text_background, WHITE, 0.3);
    }
    define(&mut css, "view_fg_color", text);
    let selection = scheme
        .metadata_colour("accent_bg_color")
        .or_else(|| background(scheme, "selection"));
    if let Some(colour) = selection {
        define(&mut css, "accent_bg_color", colour);
    }
    if let Some(colour) = scheme
        .metadata_colour("accent_fg_color")
        .or_else(|| foreground(scheme, "selection"))
    {
        define(&mut css, "accent_fg_color", colour);
    }
    match (scheme.metadata_colour("accent_color"), selection) {
        (Some(colour), _) => define(&mut css, "accent_color", colour),
        (None, Some(colour)) => mixed(&mut css, "accent_color", colour.opaque(), alternative, 0.1),
        (None, None) => {}
    }
    css.push_str(if dark { DARK_SUFFIX } else { LIGHT_SUFFIX });
    Some(css)
}

/// The identifiers to look for, in order, for the `dark` or light variant
/// of the scheme `identifier` whose metadata names `mapped` as that
/// variant: the mapped one, then the identifier with its `-light` or
/// `-dark` replaced, then without it (upstream's
/// `_editor_source_style_scheme_get_variant`); the scheme itself where none
/// is installed.
#[must_use]
pub fn variant_candidates(identifier: &str, mapped: Option<&str>, dark: bool) -> Vec<String> {
    let variant = if dark { "dark" } else { "light" };
    let base = identifier
        .strip_suffix("-light")
        .or_else(|| identifier.strip_suffix("-dark"))
        .unwrap_or(identifier);
    let mut candidates = Vec::with_capacity(3);
    if let Some(mapped) = mapped {
        candidates.push(mapped.to_owned());
    }
    candidates.push(format!("{base}-{variant}"));
    candidates.push(base.to_owned());
    candidates
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::{
        BLACK, DARK_SUFFIX, LIGHT_SUFFIX, Rgba, SHARED, Scheme, WHITE, css, is_dark,
        variant_candidates,
    };

    /// A scheme of fixed answers.
    #[derive(Default)]
    struct Fixed {
        identifier: String,
        metadata: HashMap<String, String>,
        colours: HashMap<String, Rgba>,
        foregrounds: HashMap<String, Rgba>,
        backgrounds: HashMap<String, Rgba>,
    }

    impl Scheme for Fixed {
        fn identifier(&self) -> &str {
            &self.identifier
        }
        fn metadata(&self, key: &str) -> Option<String> {
            self.metadata.get(key).cloned()
        }
        fn metadata_colour(&self, key: &str) -> Option<Rgba> {
            self.colours.get(key).copied()
        }
        fn foreground(&self, style: &str) -> Option<Rgba> {
            self.foregrounds.get(style).copied()
        }
        fn background(&self, style: &str) -> Option<Rgba> {
            self.backgrounds.get(style).copied()
        }
    }

    const GREY: Rgba = Rgba {
        red: 0.5,
        green: 0.5,
        blue: 0.5,
        alpha: 1.0,
    };

    fn scheme(
        identifier: &str,
        text_background: Option<Rgba>,
        text_foreground: Option<Rgba>,
    ) -> Fixed {
        let mut scheme = Fixed {
            identifier: identifier.to_owned(),
            ..Fixed::default()
        };
        if let Some(colour) = text_background {
            scheme.backgrounds.insert("text".to_owned(), colour);
        }
        if let Some(colour) = text_foreground {
            scheme.foregrounds.insert("text".to_owned(), colour);
        }
        scheme
    }

    #[test]
    fn colours_are_written_as_gdk_writes_them() {
        assert_eq!(WHITE.css(), "rgb(255,255,255)");
        assert_eq!(
            Rgba {
                alpha: 0.5,
                ..BLACK
            }
            .css(),
            "rgba(0,0,0,0.5)"
        );
        assert_eq!(GREY.css(), "rgb(128,128,128)");
    }

    #[test]
    fn darkness_follows_metadata_then_identifier_then_brightness() {
        let mut light = scheme("x-dark", Some(BLACK), None);
        light
            .metadata
            .insert("variant".to_owned(), "light".to_owned());
        assert!(!is_dark(&light));
        let mut dark = scheme("x", Some(WHITE), None);
        dark.metadata
            .insert("variant".to_owned(), "dark".to_owned());
        assert!(is_dark(&dark));
        assert!(is_dark(&scheme("solarized-dark", None, None)));
        assert!(is_dark(&scheme("x", Some(BLACK), None)));
        assert!(!is_dark(&scheme("x", Some(WHITE), None)));
        assert!(!is_dark(&scheme("x", None, None)));
        let mut other = scheme("x", Some(WHITE), None);
        other
            .metadata
            .insert("variant".to_owned(), "other".to_owned());
        assert!(!is_dark(&other));
    }

    #[test]
    fn adwaita_and_schemes_without_text_are_not_recoloured() {
        assert_eq!(css(&scheme("Adwaita-dark", Some(BLACK), Some(WHITE))), None);
        assert_eq!(css(&scheme("classic", None, Some(BLACK))), None);
        let faint = Rgba {
            alpha: 0.05,
            ..WHITE
        };
        assert_eq!(css(&scheme("classic", Some(faint), Some(BLACK))), None);
    }

    #[test]
    fn a_light_scheme_mixes_its_text_colours() {
        let css = css(&scheme("classic", Some(WHITE), Some(BLACK))).unwrap_or_default();
        assert!(css.starts_with(SHARED));
        assert!(
            css.contains("@define-color window_bg_color mix(rgb(255,255,255),rgb(0,0,0),0.03);")
        );
        assert!(css.contains("@define-color window_fg_color rgb(0,0,0);"));
        assert!(css.contains(
            "@define-color headerbar_bg_color mix(rgb(255,255,255),rgb(255,255,255),0.25);"
        ));
        assert!(css.contains("@define-color dialog_bg_color rgb(255,255,255);"));
        assert!(
            css.contains("@define-color view_bg_color mix(rgb(255,255,255),rgb(255,255,255),0.3);")
        );
        assert!(css.contains("@define-color sidebar_bg_color rgb(255,255,255);"));
        assert!(!css.contains("accent"));
        assert!(css.ends_with(LIGHT_SUFFIX));
    }

    #[test]
    fn a_dark_scheme_takes_its_text_background() {
        let css = css(&scheme("cobalt-dark", Some(BLACK), Some(WHITE))).unwrap_or_default();
        assert!(css.contains("@define-color window_bg_color rgb(0,0,0);"));
        assert!(
            css.contains("@define-color dialog_bg_color mix(rgb(0,0,0),rgb(255,255,255),0.07);")
        );
        assert!(css.contains("@define-color view_bg_color mix(rgb(0,0,0),rgb(0,0,0),0.1);"));
        assert!(css.ends_with(DARK_SUFFIX));
    }

    #[test]
    fn a_scheme_without_text_foreground_mixes_with_the_alternative() {
        let light = css(&scheme("plain", Some(WHITE), None)).unwrap_or_default();
        assert!(
            light.contains(
                "@define-color window_bg_color mix(rgb(255,255,255),rgb(255,255,255),0.1);"
            )
        );
        assert!(
            light.contains("@define-color window_fg_color mix(rgb(255,255,255),rgb(0,0,0),0.025);")
        );
        assert!(light.contains("@define-color view_fg_color rgb(0,0,0);"));
        let dark = css(&scheme("plain-dark", Some(BLACK), None)).unwrap_or_default();
        assert!(
            dark.contains("@define-color window_bg_color mix(rgb(0,0,0),rgb(255,255,255),0.025);")
        );
        assert!(
            dark.contains(
                "@define-color headerbar_fg_color mix(rgb(0,0,0),rgb(255,255,255),0.05);"
            )
        );
    }

    #[test]
    fn metadata_and_styles_win_over_mixing() {
        let mut fixed = scheme("styled", Some(WHITE), Some(BLACK));
        for name in [
            "window_bg_color",
            "window_fg_color",
            "headerbar_bg_color",
            "headerbar_fg_color",
            "popover_bg_color",
            "popover_fg_color",
            "sidebar_bg_color",
            "sidebar_fg_color",
            "accent_bg_color",
            "accent_fg_color",
            "accent_color",
        ] {
            fixed.colours.insert(name.to_owned(), GREY);
        }
        let css = css(&fixed).unwrap_or_default();
        for name in [
            "window_bg_color",
            "headerbar_bg_color",
            "popover_fg_color",
            "accent_color",
        ] {
            assert!(
                css.contains(&format!("@define-color {name} rgb(128,128,128);")),
                "{name}"
            );
        }
        assert!(!css.contains("mix(rgb(255,255,255),rgb(0,0,0),0.03)"));
    }

    #[test]
    fn selection_and_line_numbers_colour_accent_and_sidebar() {
        let mut fixed = scheme("styled", Some(WHITE), Some(BLACK));
        fixed.backgrounds.insert("selection".to_owned(), GREY);
        fixed.foregrounds.insert("selection".to_owned(), WHITE);
        fixed.backgrounds.insert("line-numbers".to_owned(), BLACK);
        fixed.foregrounds.insert("line-numbers".to_owned(), GREY);
        let css = css(&fixed).unwrap_or_default();
        assert!(css.contains("@define-color accent_bg_color rgb(128,128,128);"));
        assert!(css.contains("@define-color accent_fg_color rgb(255,255,255);"));
        assert!(css.contains("@define-color accent_color mix(rgb(128,128,128),rgb(0,0,0),0.1);"));
        assert!(css.contains("@define-color sidebar_bg_color rgb(0,0,0);"));
        assert!(css.contains("@define-color sidebar_fg_color rgb(128,128,128);"));
    }

    #[test]
    fn a_comment_cannot_end_early() {
        let css = css(&scheme("evil*/x", Some(WHITE), Some(BLACK))).unwrap_or_default();
        assert!(css.contains("/* evilx */"));
    }

    #[test]
    fn variants_are_looked_for_in_upstreams_order() {
        assert_eq!(
            variant_candidates("solarized-light", Some("solarized-night"), true),
            ["solarized-night", "solarized-dark", "solarized"]
        );
        assert_eq!(
            variant_candidates("oblivion-dark", None, false),
            ["oblivion-light", "oblivion"]
        );
        assert_eq!(
            variant_candidates("classic", None, true),
            ["classic-dark", "classic"]
        );
    }
}
