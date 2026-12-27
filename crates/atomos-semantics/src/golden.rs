// SPDX-License-Identifier: Apache-2.0

//! The tree as a golden's text: one element a line, nested by indentation,
//! in reading order.

use crate::Source;

/// The tree below `root`, `root` itself among it, as a golden's text: one
/// line for each element, as [`crate::Semantics`] writes it (`role "name"
/// [states] value`), indented by two spaces for each element it lies
/// within, in reading order, and each line ended by a line feed.
///
/// A node only of layout writes no line: its children stand at its place.
/// Nothing of the renderer, the fonts, the machine or where an element
/// lies on the screen is in the text, so that one tree is written alike
/// everywhere.
#[must_use]
pub fn golden<S: Source>(root: S) -> String {
    let mut text = String::new();
    write(root, 0, &mut text);
    text
}

/// `node` and the elements below it written to `text`, `node`'s line at
/// `depth`.
fn write<S: Source>(node: S, depth: usize, text: &mut String) {
    let depth = match node.semantics() {
        Some(semantics) => {
            text.push_str(&"  ".repeat(depth));
            text.push_str(&semantics.to_string());
            text.push('\n');
            depth + 1
        }
        None => depth,
    };
    for child in node.children() {
        write(child, depth, text);
    }
}
