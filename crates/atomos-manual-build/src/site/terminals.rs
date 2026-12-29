// SPDX-License-Identifier: Apache-2.0

//! The start page's terminals: transcripts cut from the page `site.yaml`
//! names for each -- `site/terminals.md`, whose `atomos validate`
//! transcripts `atomos-cli`'s tests run and hold to what the program says,
//! whose `atomos build` transcript a QEMU test writes of what a build
//! printed, and whose others, which boot or reach a machine, wait for
//! stage 3's runs (the page says so). A transcript is shown as it is
//! written, but for three things: what the tests leave open (`[..]`) is
//! shown as left out; a step's time is left out, said or left open, as a
//! transcript's times are one run's on one machine, which no test holds --
//! the site's times are its measured figures, each with its source; and
//! the boxes and the steps' `cached`, `no answer` and `failed` the program
//! pads to a wide terminal are drawn as wide as what they hold.

use atomos_jinja::Value;

use super::pages::object;

/// The lines of `text`, a page of the documentation, from the line that is
/// `command` to the one before the first line after it that starts with
/// `until`, then `…` for the rest, or to the end of its block: each as a
/// terminal shows it, the time a step took taken out, whether the
/// transcript says it or leaves it open -- as `[..] s`, or as `[..]` at the
/// end of a step's line, where a whole duration is one field --, and
/// anything else it leaves open shown as `…`.
pub(super) fn cut(text: &str, command: &str, until: Option<&str>) -> Option<Vec<String>> {
    let mut lines = text.lines().skip_while(|line| *line != command);
    let first = lines.next()?;
    let mut shown = vec![first.to_owned()];
    for line in lines {
        if until.is_some_and(|until| line.starts_with(until)) {
            shown.push("…".to_owned());
            return Some(shown);
        }
        if line.starts_with("```") {
            return until.is_none().then_some(shown);
        }
        let line = line
            .replace("failed after [..] s", "failed")
            .replace("no answer after [..] s", "no answer")
            .replace("failed after [..]", "failed")
            .replace("no answer after [..]", "no answer")
            .replace(" [..] s", "");
        let line = time_left_open(&line).replace("[..]", "…");
        shown.push(untimed(&line).trim_end().to_owned());
    }
    None
}

/// `line` without the `[..]` at its end where it is a step's line -- its
/// place on the route, `[ 8/67]`, after its mark, if any --: the time the
/// step took, which a page a test writes leaves open as one field.
fn time_left_open(line: &str) -> &str {
    let (_, _, _, rest) = kind(line);
    if !rest.starts_with('[') {
        return line;
    }
    line.trim_end()
        .strip_suffix("[..]")
        .map_or(line, str::trim_end)
}

/// `line` without the time a step took, where it is a step's line that
/// ends in one, padded off from its words: `1.5 s`, `3 min 40 s`.
fn untimed(line: &str) -> &str {
    let Some((words, time)) = line.rsplit_once("  ") else {
        return line;
    };
    let seconds = time.trim().strip_suffix(" s").is_some_and(|time| {
        time.split(' ').all(|part| {
            part == "min"
                || !part.is_empty() && part.chars().all(|c| c.is_ascii_digit() || c == '.')
        })
    });
    if seconds && !words.trim().is_empty() {
        words
    } else {
        line
    }
}

/// The corners and sides a box is drawn with: its first line's, a line of
/// its own, a rule within it, and its last line's.
const SIDES: [(char, char); 4] = [('┌', '┐'), ('│', '│'), ('├', '┤'), ('└', '┘')];

/// `line` split where the program pads it: a box's line into its side,
/// what it holds and its other side; a step's line into its words and the
/// word the program pads beside it, `cached`, `no answer` or `failed`
/// (`atomos_output::StepOutcome`). A line of
/// neither is `None`.
fn padded(line: &str) -> Option<Padded<'_>> {
    let first = line.chars().next()?;
    let last = line.chars().next_back()?;
    if SIDES.contains(&(first, last)) && line.chars().count() > 1 {
        let inner = &line[first.len_utf8()..line.len() - last.len_utf8()];
        let rule = first != '│';
        let held = if rule {
            inner.trim_end_matches('─')
        } else {
            inner.trim_end()
        };
        return Some(Padded::Box {
            sides: (first, last),
            held,
            rule,
        });
    }
    let (words, said) = line.rsplit_once("  ")?;
    let said = said.trim_start();
    (matches!(said, "cached" | "no answer" | "failed") && !words.trim().is_empty()).then(|| {
        Padded::Step {
            words: words.trim_end(),
            said,
        }
    })
}

/// A line the program pads, split.
enum Padded<'a> {
    /// A line of a box.
    Box {
        /// Its two sides.
        sides: (char, char),
        /// What it holds, its padding taken off.
        held: &'a str,
        /// Whether it is drawn of `─`, a box's first or last line or a rule.
        rule: bool,
    },
    /// A step, and what the program pads beside it.
    Step {
        /// The step.
        words: &'a str,
        /// `cached`, `no answer` or `failed`.
        said: &'a str,
    },
}

/// `lines` with every box and every step's `cached`, `no answer` or
/// `failed` drawn as
/// wide as the widest of them needs, rather than as the program pads them to its
/// terminal; and that width, in characters -- where nothing is padded, the
/// widest line's.
pub(super) fn narrowed(lines: &[String]) -> (Vec<String>, usize) {
    let width = |text: &str| text.chars().count();
    let columns = lines
        .iter()
        .filter_map(|line| match padded(line)? {
            Padded::Box { held, rule, .. } => Some(width(held) + 2 + usize::from(!rule)),
            Padded::Step { words, said } => Some(width(words) + 2 + width(said)),
        })
        .max()
        .or_else(|| lines.iter().map(|line| width(line)).max())
        .unwrap_or(0);
    let drawn = lines
        .iter()
        .map(|line| match padded(line) {
            Some(Padded::Box {
                sides: (first, last),
                held,
                rule,
            }) => {
                let fill = if rule { '─' } else { ' ' };
                let room = columns - 2 - width(held);
                format!("{first}{held}{}{last}", fill.to_string().repeat(room))
            }
            Some(Padded::Step { words, said }) => {
                format!(
                    "{words}{}{said}",
                    " ".repeat(columns - width(words) - width(said))
                )
            }
            None => line.clone(),
        })
        .collect();
    (drawn, columns)
}

/// What a line of a terminal is, for its colour: its kind, the spaces it
/// is indented by, the mark it starts with, and the rest of it.
fn kind(line: &str) -> (&'static str, &str, &str, &str) {
    let rest = line.trim_start();
    let lead = &line[..line.len() - rest.len()];
    for (mark, kind) in [
        ("$", "command"),
        ("✓", "held"),
        ("✗", "failed"),
        ("-", "skipped"),
    ] {
        if let Some(after) = rest
            .strip_prefix(mark)
            .and_then(|after| after.strip_prefix(' '))
        {
            return (kind, lead, mark, after);
        }
    }
    let kind = if rest.starts_with("error") || rest.starts_with("? ") {
        "error"
    } else if rest.starts_with("warning") {
        "warning"
    } else if rest.starts_with("note:") {
        "note"
    } else if rest.starts_with(SIDES.map(|(first, _)| first)) {
        "box"
    } else {
        "plain"
    };
    (kind, lead, "", rest)
}

/// A terminal as its template shows it: its lines, each its kind -- a
/// command typed, a claim held, failed or skipped, an error, a warning, a
/// note, a box's line, or anything else the program said -- and its
/// parts, and how many characters wide it is drawn.
pub(super) fn shown(lines: &[String]) -> Value {
    let (drawn, columns) = narrowed(lines);
    let lines: Vec<Value> = drawn
        .iter()
        .map(|line| {
            let (kind, lead, mark, rest) = kind(line);
            object([
                ("text", Value::from(line.as_str())),
                ("kind", Value::from(kind)),
                ("lead", Value::from(lead)),
                ("mark", Value::from(mark)),
                ("rest", Value::from(rest)),
            ])
        })
        .collect();
    object([
        ("lines", Value::from(lines)),
        ("columns", Value::from(columns)),
    ])
}

#[cfg(test)]
mod tests {
    use atomos_jinja::Value;

    use super::{cut, narrowed, shown};

    #[test]
    fn a_transcript_is_cut_from_its_command_to_the_line_it_stops_before_or_its_blocks_end() {
        let page = "Text.\n\n```\n$ atomos validate x\n ✓ [1/2] Read [..] s\n\
                    note: it was not reached: [..]\n   [2/2] Check   failed after [..] s\n\
                    \x20  [2/2] Ask   no answer after [..] s\n\
                    \x20✓ [3/4] Sign it                0.0 s\n ✓ [4/4] Lay it      3 min 40 s\n\
                    \x20✓ [5/4] Took  a while\n ✓ [6/4] Wait  ages s\n\
                    \x20✓ [ 7/10] Open build cache in [..] [..]\n\
                    \x20  [ 8/10] Check   failed after [..]\n\
                    \x20- [ 9/10] Lay it in [..]  [..]  \n\
                    \x20  [10/10] Ask   no answer after [..]\n\
                    note: the vault in [..]\n│ threats  │\n```\n";
        // A step's time is taken out, said or left open as `[..] s` or as
        // one field at its end; what is no time stays, and what a line
        // that is no step leaves open is shown left out.
        assert_eq!(
            cut(page, "$ atomos validate x", Some("│ threats")).expect("found"),
            [
                "$ atomos validate x",
                " ✓ [1/2] Read",
                "note: it was not reached: …",
                "   [2/2] Check   failed",
                "   [2/2] Ask   no answer",
                " ✓ [3/4] Sign it",
                " ✓ [4/4] Lay it",
                " ✓ [5/4] Took  a while",
                " ✓ [6/4] Wait  ages s",
                " ✓ [ 7/10] Open build cache in …",
                "   [ 8/10] Check   failed",
                " - [ 9/10] Lay it in …",
                "   [10/10] Ask   no answer",
                "note: the vault in …",
                "…"
            ]
        );
        assert_eq!(
            cut(page, "$ atomos validate x", None).expect("found")[14],
            "│ threats  │"
        );
        assert_eq!(super::untimed("  1.5 s"), "  1.5 s");
        assert_eq!(cut(page, "$ atomos test", Some("│ threats")), None);
        assert_eq!(cut(page, "$ atomos validate x", Some("│ nothing")), None);
        assert_eq!(cut("$ a\nb", "$ a", Some("c")), None);
        assert_eq!(cut("$ a\nb", "$ a", None), None);
    }

    #[test]
    fn boxes_and_steps_are_drawn_as_wide_as_the_widest_of_them_needs() {
        let lines: Vec<String> = [
            "$ atomos build",
            " ✓ [2/2] Sign it                                     failed",
            " ✓ [3/4] Lay it                                        cached",
            "   [4/4] Check                                         failed",
            "   [4/4] Ask                                        no answer",
            "note: a line the program does not pad stays as it is, however long",
            "┌─ Built ───────────────────────────────────────────────────┐",
            "│ Image  gw.efi                                             │",
            "├─ Next ────────────────────────────────────────────────────┤",
            "└───────────────────────────────────────────────────────────┘",
            "│",
            "Took  a while",
        ]
        .map(str::to_owned)
        .to_vec();
        let (drawn, columns) = narrowed(&lines);
        // The first step is the widest: 16 characters, two spaces and its
        // 6 of `failed`.
        assert_eq!(columns, 24);
        assert_eq!(
            drawn,
            [
                "$ atomos build".to_owned(),
                " ✓ [2/2] Sign it  failed".to_owned(),
                format!(" ✓ [3/4] Lay it{}cached", " ".repeat(3)),
                format!("   [4/4] Check{}failed", " ".repeat(4)),
                format!("   [4/4] Ask{}no answer", " ".repeat(3)),
                "note: a line the program does not pad stays as it is, however long".to_owned(),
                format!("┌─ Built {}┐", "─".repeat(14)),
                format!("│ Image  gw.efi{}│", " ".repeat(8)),
                format!("├─ Next {}┤", "─".repeat(15)),
                format!("└{}┘", "─".repeat(22)),
                "│".to_owned(),
                "Took  a while".to_owned(),
            ]
        );
        let shown = shown(&lines);
        let item = |value: &Value, key: Value| value.get_item(&key).expect("there");
        assert_eq!(item(&shown, Value::from("columns")), Value::from(24));
        let first = item(&item(&shown, Value::from("lines")), Value::from(0));
        assert_eq!(item(&first, Value::from("kind")), Value::from("command"));
        assert_eq!(item(&first, Value::from("mark")), Value::from("$"));
        assert_eq!(
            item(&first, Value::from("rest")),
            Value::from("atomos build")
        );
    }

    #[test]
    fn each_line_is_told_by_what_it_starts_with() {
        for (line, told) in [
            ("$ atomos test", ("command", "", "$", "atomos test")),
            (
                "     ✓ ssh:reachable 1 of 9",
                ("held", "     ", "✓", "ssh:reachable 1 of 9"),
            ),
            (
                "     ✗ hardening:x 2 of 9: held",
                ("failed", "     ", "✗", "hardening:x 2 of 9: held"),
            ),
            (
                "     - hardening:kexec: a latch",
                ("skipped", "     ", "-", "hardening:kexec: a latch"),
            ),
            (
                "error: x.yaml:3:1: unknown field",
                ("error", "", "", "error: x.yaml:3:1: unknown field"),
            ),
            ("? failed", ("error", "", "", "? failed")),
            (
                "warning[unbuilt]: not built",
                ("warning", "", "", "warning[unbuilt]: not built"),
            ),
            ("note: 136 claims", ("note", "", "", "note: 136 claims")),
            ("├─ Next ─┤", ("box", "", "", "├─ Next ─┤")),
            (
                "Test gw.efi · 4 steps",
                ("plain", "", "", "Test gw.efi · 4 steps"),
            ),
            ("   [2/6] Check", ("plain", "   ", "", "[2/6] Check")),
            ("-x", ("plain", "", "", "-x")),
        ] {
            assert_eq!(super::kind(line), told, "{line}");
        }
        assert_eq!(narrowed(&[]), (Vec::new(), 0));
        let plain = ["$ atomos".to_owned(), "a b".to_owned()];
        assert_eq!(narrowed(&plain), (plain.to_vec(), 8));
    }
}
