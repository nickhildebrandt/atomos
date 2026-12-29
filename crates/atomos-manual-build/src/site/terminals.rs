// SPDX-License-Identifier: Apache-2.0

//! The start page's terminals: transcripts cut from the page `site.yaml`
//! names for each -- `site/terminals.md`, whose `atomos validate`
//! transcripts `atomos-cli`'s tests run and hold to what the program says,
//! whose `atomos build` transcript a QEMU test writes of what a build
//! printed, and whose others, which boot or reach a machine, wait for
//! stage 3's runs (the page says so). The cut is the site's own: from a
//! command to a line it names, or to its block's end. What it holds is shown
//! as every page built for a person shows a transcript, by the one
//! rendering, `atomos_terminal_text::transcript::rendered` (CONTRIBUTING
//! §8): what the tests leave open shown as left out, and a step's time left
//! out, said or left open, as a transcript's times are one run's on one
//! machine, which no test holds -- the site's times are its measured
//! figures, each with its source. And the boxes and the steps' `cached`,
//! `no answer` and `failed` the program pads to a wide terminal are drawn
//! as wide as what they hold.

use atomos_jinja::Value;
use atomos_output::StepOutcome;
use atomos_terminal_text::transcript::{self, LINES_LEFT_OUT};

use super::pages::object;

/// The lines of `text`, a page of the documentation, from the line that is
/// `command` to the one before the first line after it that starts with
/// `until`, the rest then left out ([`LINES_LEFT_OUT`]), or to the end of
/// its block: as their reader is shown them ([`transcript::rendered`]) --
/// so that a command cut right after itself, whose whole output is left
/// out, is shown alone, as any such command is.
pub(super) fn cut(text: &str, command: &str, until: Option<&str>) -> Option<Vec<String>> {
    let mut lines = text.lines().skip_while(|line| *line != command);
    let mut held = vec![lines.next()?];
    for line in lines {
        if until.is_some_and(|until| line.starts_with(until)) {
            held.push(LINES_LEFT_OUT);
            return Some(shown_as_rendered(&held));
        }
        if line.starts_with("```") {
            return until.is_none().then(|| shown_as_rendered(&held));
        }
        held.push(line);
    }
    None
}

/// The lines of a transcript, `held`, as their reader is shown them.
fn shown_as_rendered(held: &[&str]) -> Vec<String> {
    transcript::rendered(&held.join("\n"))
        .lines()
        .map(str::to_owned)
        .collect()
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
    let ended = StepOutcome::ALL
        .into_iter()
        .any(|outcome| outcome != StepOutcome::Done && outcome.to_string() == said);
    (ended && !words.trim().is_empty()).then(|| Padded::Step {
        words: words.trim_end(),
        said,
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
    let kind = if rest.starts_with("error") || transcript::is_status_said(rest) {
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

    /// Verifies: REQ-DOCS-205, REQ-DOCS-271. Technique: partition (a cut
    /// to a line it names, before an error and after it, and to its
    /// block's end; a command, a line or a block not there). Oracle:
    /// specification (`site.yaml`'s terminals, CONTRIBUTING §8 and §8b):
    /// the lines from the command on, the rest said as left out, each
    /// shown as the one rendering shows it
    /// (`atomos_terminal_text::transcript::rendered`).
    #[test]
    fn a_transcript_is_cut_from_its_command_to_the_line_it_stops_before_or_its_blocks_end() {
        let page = "Text.\n\n```\n$ atomos build x\n? failed\n \u{2713} [1/2] Read      [..] s\n\
                    \x20  [2/2] Check   failed after [..]\nnote: the vault in [..]\n\
                    error: refused\n\u{2502} threats  \u{2502}\n...\n```\n\n```\n$ atomos test\n```\n";
        let rendered = [
            "$ atomos build x",
            " \u{2713} [1/2] Read",
            "   [2/2] Check   failed",
            "note: the vault in \u{2026}",
            "error: refused",
        ];
        // Cut before the box: the rest left out, and the error shown says
        // that the run failed.
        assert_eq!(
            cut(page, "$ atomos build x", Some("\u{2502} threats")).expect("found"),
            [&rendered[..], &["\u{2026}"]].concat()
        );
        // Cut before the error: the status is said at the end, as nothing
        // shown says that the run failed.
        assert_eq!(
            cut(page, "$ atomos build x", Some("error")).expect("found"),
            [&rendered[..4], &["\u{2026}", "(failed)"]].concat()
        );
        assert_eq!(
            cut(page, "$ atomos build x", None).expect("found"),
            [&rendered[..], &["\u{2502} threats  \u{2502}", "\u{2026}"]].concat()
        );
        assert_eq!(
            cut(page, "$ atomos test", None).expect("found"),
            ["$ atomos test"]
        );
        assert_eq!(cut(page, "$ atomos test", Some("\u{2502} threats")), None);
        assert_eq!(cut(page, "$ atomos validate x", None), None);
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

    /// Verifies: REQ-DOCS-205. Technique: partition (each kind of line a
    /// terminal colours, by what it starts with, the status the rendering
    /// says among them; a line of none). Oracle: specification (the kinds
    /// `site/templates/terminal.html` draws).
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
            ("(failed)", ("error", "", "", "(failed)")),
            ("(exit status 141)", ("error", "", "", "(exit status 141)")),
            ("(exit status)", ("plain", "", "", "(exit status)")),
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
