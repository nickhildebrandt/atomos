// SPDX-License-Identifier: Apache-2.0

//! A `compile_fail` example held to its compiling twin.
//!
//! On stable, rustdoc passes a `compile_fail` example that fails to
//! compile for any reason -- a slip in a path among them -- and checks no
//! error code. So an example that shows what a type refuses -- no `Debug`,
//! a field no caller reaches -- proves it only beside a twin: the same
//! text, but for the one name the refusal is about, which compiles in the
//! crate's own tests, between a `// twin: begin` and a `// twin: end`
//! line. [`held`] finds both in the crate's source and holds them equal,
//! so that the example fails for its one reason, and no other.

/// The line before a twin.
const BEGIN: &str = "// twin: begin";

/// The line after a twin.
const END: &str = "// twin: end";

/// The `compile_fail` example of `source` -- a file's text, `include_str!`
/// of itself -- that names `refused`, with `refused` written `allowed`,
/// held equal to the twin in it, line for line, each trimmed.
///
/// # Panics
///
/// Where `source` holds no such example or no twin, or where they differ:
/// the test that asks fails, saying both.
pub fn held(source: &str, refused: &str, allowed: &str) {
    let example = examples(source)
        .into_iter()
        .find(|example| example.iter().any(|line| line.contains(refused)))
        .unwrap_or_else(|| panic!("no compile_fail example names {refused}"));
    let example: Vec<String> = example
        .iter()
        .map(|line| line.replace(refused, allowed))
        .collect();
    let twin = twin(source);
    assert_eq!(
        example, twin,
        "the compile_fail example naming {refused}, with {allowed} for it, is its twin"
    );
}

/// Every `compile_fail` example of the documentation in `source`: the
/// lines between its fences, the comment's marks taken off, trimmed.
fn examples(source: &str) -> Vec<Vec<String>> {
    let mut found = Vec::new();
    let mut open: Option<Vec<String>> = None;
    for line in source.lines() {
        let Some(text) = documentation(line) else {
            continue;
        };
        match open.as_mut() {
            None if text.starts_with("```compile_fail") => open = Some(Vec::new()),
            None => {}
            Some(_) if text == "```" => found.extend(open.take()),
            Some(lines) => lines.push(text.to_owned()),
        }
    }
    found
}

/// A documentation comment's text, its mark (`///` or `//!`) taken off and
/// trimmed; nothing for any other line.
fn documentation(line: &str) -> Option<&str> {
    let line = line.trim_start();
    line.strip_prefix("///")
        .or_else(|| line.strip_prefix("//!"))
        .map(str::trim)
}

/// The lines between the twin's marks in `source`, trimmed.
///
/// # Panics
///
/// Where `source` holds no twin.
fn twin(source: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().map(str::trim).collect();
    let begin = lines
        .iter()
        .position(|line| *line == BEGIN)
        .unwrap_or_else(|| panic!("no line {BEGIN:?}"));
    let end = lines[begin..]
        .iter()
        .position(|line| *line == END)
        .unwrap_or_else(|| panic!("no line {END:?} after {BEGIN:?}"));
    lines[begin + 1..begin + end]
        .iter()
        .map(|line| (*line).to_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::held;

    /// An example and its twin, as a crate holds them.
    const SOURCE: &str = "/// A type no caller formats:\n///\n/// ```compile_fail\n\
                          /// fn said<T: std::fmt::Debug>() {}\n\
                          /// said::<my_crate::Sealed>();\n/// ```\npub struct Sealed;\n\
                          fn tested() {\n    // twin: begin\n    fn said<T: std::fmt::Debug>() {}\n\
                          \x20   said::<crate::Open>();\n    // twin: end\n}\n";

    /// Verifies: REQ-TEST-885. Technique: partition. Oracle: specification.
    /// A `compile_fail` example is proven to fail for its one reason by a twin
    /// equal but for the name refused: the twin equal; a slip in the example;
    /// no example of the name; no twin, or a twin begun and never ended; `held`
    /// passes, and panics.
    #[test]
    fn an_example_is_held_to_its_twin_and_a_slip_in_it_is_found() {
        held(SOURCE, "my_crate::Sealed", "crate::Open");
        let slipped = SOURCE.replace(
            "std::fmt::Debug>() {}\n/// said",
            "std::fmt::Debg>() {}\n/// said",
        );
        assert!(
            std::panic::catch_unwind(|| held(&slipped, "my_crate::Sealed", "crate::Open")).is_err(),
            "a slip in the example is no twin"
        );
        assert!(
            std::panic::catch_unwind(|| held(SOURCE, "my_crate::Other", "crate::Open")).is_err(),
            "no example names it"
        );
        for (mark, why) in [
            ("    // twin: begin\n", "no twin"),
            ("    // twin: end\n", "a twin never ended"),
        ] {
            let marked = SOURCE.replace(mark, "");
            assert!(
                std::panic::catch_unwind(|| held(&marked, "my_crate::Sealed", "crate::Open"))
                    .is_err(),
                "{why}"
            );
        }
    }
}
