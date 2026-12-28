// SPDX-License-Identifier: Apache-2.0

//! The lines of the generated C++ as clang-format lays them out in
//! Chromium's style (`BasedOnStyle: Chromium`, 80 columns), so that the
//! files `cpp` writes are the ones Chromium's own clang-format leaves as
//! they are, and C-GENERATED-3's byte comparison holds after a format check
//! of the engine's tree.
//!
//! The generator writes few forms that can outgrow a line, each laid out
//! here as clang-format lays it: a list of parameters or of template
//! arguments, one to a line aligned after its bracket where the whole does
//! not fit (`BinPackParameters: false`); and a call's arguments, packed as
//! many to a line as fit and aligned after its parenthesis
//! (`AlignAfterOpenBracket: Align`). Every other line the generator writes
//! fits. The build VM's run of Chromium's clang-format over the generated
//! files checks the layout (CONTRIBUTING §7, the differential's row).

/// The columns a line of Chromium's style takes at most.
pub const COLUMNS: usize = 80;

/// `head` followed by `items` in `open` and `close`, then `tail`, at
/// `indent`: on one line where it fits; else the first item after the
/// bracket and each further one on a line of its own, aligned under the
/// first; else, where even the first does not fit after the bracket, each
/// on a line of its own four columns in.
#[must_use]
pub fn listed(
    indent: &str,
    head: &str,
    (open, close): (char, char),
    items: &[String],
    tail: &str,
) -> String {
    let one = format!("{indent}{head}{open}{}{close}{tail}", items.join(", "));
    if one.len() <= COLUMNS || items.is_empty() {
        return one;
    }
    let first = format!("{indent}{head}{open}");
    let aligned = first.len();
    let fits_aligned = items.iter().enumerate().all(|(index, item)| {
        let end = if index + 1 == items.len() {
            format!("{close}{tail}")
        } else {
            ",".to_owned()
        };
        aligned + item.len() + end.len() <= COLUMNS
    });
    let (start, column) = if fits_aligned {
        (first, aligned)
    } else {
        (format!("{first}\n"), indent.len() + 4)
    };
    let pad = " ".repeat(column);
    let mut out = start;
    for (index, item) in items.iter().enumerate() {
        if index > 0 || !fits_aligned {
            out.push_str(&pad);
        }
        out.push_str(item);
        if index + 1 == items.len() {
            out.push(close);
            out.push_str(tail);
        } else {
            out.push_str(",\n");
        }
    }
    out
}

/// A member `name` of the template type `head<items>` at `indent`: on one
/// line where it fits; else the arguments one to a line aligned after the
/// bracket, and the member's name on a line of its own four columns in.
#[must_use]
pub fn declared(indent: &str, head: &str, items: &[String], name: &str) -> String {
    let one = format!("{indent}{head}<{}> {name};", items.join(", "));
    if one.len() <= COLUMNS {
        return one;
    }
    format!(
        "{}\n{indent}    {name};",
        listed(indent, head, ('<', '>'), items, "")
    )
}

/// `head` followed by the call `function(arguments)`, then `tail`, at
/// `indent`: on one line where it fits; else the arguments packed as many
/// to a line as fit, each further line aligned after the parenthesis.
#[must_use]
pub fn called(
    indent: &str,
    head: &str,
    function: &str,
    arguments: &[String],
    tail: &str,
) -> String {
    let one = format!("{indent}{head}{function}({}){tail}", arguments.join(", "));
    if one.len() <= COLUMNS || arguments.is_empty() {
        return one;
    }
    let mut out = format!("{indent}{head}{function}(");
    let column = out.len();
    let pad = " ".repeat(column);
    let mut line = column;
    for (index, argument) in arguments.iter().enumerate() {
        let end = if index + 1 == arguments.len() {
            format!("){tail}")
        } else {
            ",".to_owned()
        };
        if index > 0 {
            if line + 1 + argument.len() + end.len() <= COLUMNS {
                out.push(' ');
                line += 1;
            } else {
                out.push('\n');
                out.push_str(&pad);
                line = column;
            }
        }
        out.push_str(argument);
        out.push_str(&end);
        line += argument.len() + end.len();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{COLUMNS, called, declared, listed};

    /// `items` as owned strings.
    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    /// Verifies: REQ-WEBPROTOCOL-1. Technique: boundary. Oracle: specification.
    /// A list that fits stays on its line, one a column longer goes one to
    /// a line aligned after its bracket, and one whose items do not fit
    /// after the bracket goes four columns in.
    #[test]
    fn a_list_is_laid_out_as_clang_format_lays_it_out() {
        let parameters = owned(&["const cbor::Value& value", "Reading& reading", "Load& out"]);
        assert_eq!(
            listed("", "bool Read", ('(', ')'), &parameters, ";"),
            "bool Read(const cbor::Value& value, Reading& reading, Load& out);"
        );
        let long = owned(&[
            "const cbor::Value& value",
            "Reading& reading",
            "NavigationRedirected& out",
        ]);
        assert_eq!(
            listed("", "bool Read", ('(', ')'), &long, ";"),
            "bool Read(const cbor::Value& value,\n          Reading& reading,\n          NavigationRedirected& out);"
        );
        let exact = "x".repeat(COLUMNS - "f();".len());
        let fitting = listed("", "f", ('(', ')'), &[exact.clone(), String::new()], ";");
        assert!(fitting.contains('\n'), "{fitting}");
        assert_eq!(listed("", "f", ('(', ')'), &[exact], ";").len(), COLUMNS);
        let wide = owned(&[&"a".repeat(70), "b"]);
        assert_eq!(
            listed("  ", &"h".repeat(20), ('<', '>'), &wide, " x;"),
            format!(
                "  {}<\n      {},\n      b> x;",
                "h".repeat(20),
                "a".repeat(70)
            )
        );
        assert_eq!(listed("", "f", ('(', ')'), &[], ";"), "f();");
    }

    /// Verifies: REQ-WEBPROTOCOL-1. Technique: boundary. Oracle: specification.
    /// A member of a template type that fits stays on its line; one that
    /// does not has its arguments one to a line and its name on a line of
    /// its own.
    #[test]
    fn a_member_of_a_long_template_type_is_named_on_a_line_of_its_own() {
        assert_eq!(
            declared(
                "  ",
                "std::variant",
                &owned(&["Ping", "Pong"]),
                "alternative"
            ),
            "  std::variant<Ping, Pong> alternative;"
        );
        let many = owned(&[&"A".repeat(30), &"B".repeat(30), "C"]);
        assert_eq!(
            declared("  ", "std::variant", &many, "alternative"),
            format!(
                "  std::variant<{},\n               {},\n               C>\n      alternative;",
                "A".repeat(30),
                "B".repeat(30)
            )
        );
    }

    /// Verifies: REQ-WEBPROTOCOL-1. Technique: boundary. Oracle: specification.
    /// A call that fits stays on its line; one that does not packs as many
    /// arguments to a line as fit, aligned after its parenthesis.
    #[test]
    fn a_call_is_packed_as_clang_format_packs_it() {
        let arguments = owned(&["array", "item.tab", "int64_t{1}", "int64_t{4'294'967'295}"]);
        assert_eq!(
            called("  ", "if (!", "WriteInteger", &arguments, ") {"),
            "  if (!WriteInteger(array, item.tab, int64_t{1}, int64_t{4'294'967'295})) {"
        );
        let long = owned(&[
            "array",
            "item.navigation_entry",
            "int64_t{1}",
            "int64_t{4'294'967'295}",
        ]);
        assert_eq!(
            called("  ", "if (!", "WriteInteger", &long, ") {"),
            "  if (!WriteInteger(array, item.navigation_entry, int64_t{1},\n                    int64_t{4'294'967'295})) {"
        );
        assert_eq!(called("", "", "f", &[], ";"), "f();");
    }
}
