// SPDX-License-Identifier: GPL-3.0-or-later

//! A settings layer written in the words of the fixture rows of the
//! modeline, defaults and `EditorConfig` tests.

use atomos_text_editor_model::settings::{Font, IndentWidth, Layer};

/// Every setting a layer answers, `name=value` divided by blanks, in one
/// order -- the indentation, the wrapping, the margin and the final
/// newline first, which those layers answer, then the rest -- or `-` for
/// none.
pub(crate) fn answered(layer: &Layer) -> String {
    let flag = |name: &str, value: Option<bool>| value.map(|value| format!("{name}={value}"));
    let words = [
        flag("spaces", layer.insert_spaces_instead_of_tabs),
        layer.tab_width.map(|width| format!("tab={}", width.get())),
        layer.indent_width.map(|width| match width {
            IndentWidth::TabWidth => "indent=tab".to_owned(),
            IndentWidth::Columns(width) => format!("indent={}", width.get()),
        }),
        flag("wrap", layer.wrap_text),
        layer
            .right_margin_position
            .map(|position| format!("margin={}", position.get())),
        flag("shown", layer.show_right_margin),
        flag("newline", layer.implicit_trailing_newline),
        layer.custom_font.as_ref().map(|font| match font {
            Font::System => "custom_font=system".to_owned(),
            Font::Custom(name) => format!("custom_font={name}"),
        }),
        layer
            .style_scheme
            .as_ref()
            .map(|scheme| format!("style_scheme={scheme}")),
        layer
            .style_variant
            .map(|variant| format!("style_variant={}", variant.word())),
        flag("show_line_numbers", layer.show_line_numbers),
        flag("use_system_font", layer.use_system_font),
        flag("show_map", layer.show_map),
        flag("show_grid", layer.show_grid),
        flag("highlight_current_line", layer.highlight_current_line),
        flag("auto_indent", layer.auto_indent),
        flag(
            "highlight_matching_brackets",
            layer.highlight_matching_brackets,
        ),
    ];
    let words: Vec<String> = words.into_iter().flatten().collect();
    if words.is_empty() {
        "-".to_owned()
    } else {
        words.join(" ")
    }
}
