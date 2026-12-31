// SPDX-License-Identifier: Apache-2.0

//! A recipe's text with one of its blocks taken out, with its profile put
//! in the place of its own, or the line's util-linux written as a recipe
//! of another build: what the recipe tests vary a recipe by.

use std::fmt::Write as _;

/// `text` without the block that opens at the line `key` (`profile:`,
/// `  release:`): that line and every line after it indented deeper.
pub(super) fn without_block(text: &str, key: &str) -> String {
    let depth = key.len() - key.trim_start().len();
    let mut kept = String::new();
    let mut inside = false;
    for line in text.lines() {
        let indent = line.len() - line.trim_start().len();
        if line == key {
            inside = true;
            continue;
        }
        if inside && (line.trim().is_empty() || indent > depth) {
            continue;
        }
        inside = false;
        kept.push_str(line);
        kept.push('\n');
    }
    kept
}

/// `text`, a recipe, with `profile` -- the lines under `profile:` -- in
/// the place of its own profile.
pub(super) fn reprofiled(text: &str, profile: &str) -> String {
    format!("{}profile:\n{profile}", without_block(text, "profile:"))
}

/// The line's util-linux recipe as a recipe of `kind`: its `with` and
/// `without` switches, which only autotools spells, its directories set by
/// `set`, and what of `config.log` each switch is held to, which only an
/// autotools switch names, taken out -- and for the kernel each switch's
/// `-` written `_`, as a Kconfig symbol is; its inputs, which no test of
/// another kind lays; and its release flags, which only an autotools, a
/// make or a Makefile's build names.
pub(super) fn util_linux_as(kind: &str) -> String {
    let mut text = String::new();
    let mut without = false;
    let recipe = without_block(
        include_str!("../../data/recipes/util-linux.yaml"),
        "inputs:",
    );
    for line in recipe.lines() {
        if line.starts_with("      - ") {
            without = ["      - with: ", "      - without: ", "      - set: "]
                .iter()
                .any(|kind| line.starts_with(kind));
        }
        let symbol = [
            "conditional: ",
            "define: ",
            "summary: ",
            "output: ",
            "checked: ",
            "records: ",
        ]
        .iter()
        .any(|key| line.trim_start().starts_with(key));
        if !without && !symbol {
            match line.split_once(": ") {
                Some((toggle, name)) if kind == "kernel" && toggle.starts_with("      - ") => {
                    let _ = writeln!(text, "{toggle}: {}", name.replace('-', "_"));
                }
                _ => {
                    text.push_str(line);
                    text.push('\n');
                }
            }
        }
    }
    let header = if kind == "kernel" {
        format!(
            "  kernel:\n    configuration:\n      file: a.config\n      sha256: {}\n      from: a\n",
            "0".repeat(64)
        )
    } else {
        format!("  {kind}:\n")
    };
    let text = text.replace("  autotools:\n", &header);
    if matches!(kind, "autotools" | "make" | "makefile") {
        text
    } else {
        without_block(&text, "  release:")
    }
}

/// The line's util-linux recipe with `build` as its build: its release and
/// outputs, another build system's section, and none of its inputs.
pub(super) fn util_linux_built_by(build: &str) -> String {
    let text = &without_block(
        include_str!("../../data/recipes/util-linux.yaml"),
        "inputs:",
    );
    let start = text.find("\nbuild:\n").expect("its build") + 1;
    // Its tuning row stays: every build these tests give it names its
    // release by flags, as util-linux's autotools build does.
    let end = text.find("\nprofile:\n").expect("its tuning row") + 1;
    format!("{}build:\n{build}{}", &text[..start], &text[end..])
}
