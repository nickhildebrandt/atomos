// SPDX-License-Identifier: Apache-2.0

//! The text pages of `atomos status`: the first page, a category's page and
//! an item's page, in English, as the command line shows them.
//!
//! Colour is the terminal layer's and never the only carrier of meaning: a
//! mark before each line says its verdict in a character, and the words
//! say it again. Every text from the machine -- a name, a reason a source
//! gave -- is escaped before it is laid out ([`crate::Value::text`]), and
//! every line is measured by the one width table. Nothing is cut (decision
//! 0028): a line that does not fit says fewer facts, each whole, and a long
//! text is wrapped at its spaces.

use std::fmt::Write as _;

use atomos_catalogue::status::{Category, Verdict};
use atomos_terminal_text::{Foreign, Margins, width, wrap};

use crate::item::{Dependents, Item, Tier};
use crate::reading::{Assessment, Cause, Unreadable};
use crate::status::{Agent, Status, Summary, Via};
use crate::table::ItemId;
use crate::value::{Fact, moment_text};

/// How wide a headline's short form may be: the study statusview's bound
/// for what the first page shows of a category beside its mark and
/// heading, so that a line fits 80 columns with room to spare.
pub const SHORT_FORM: usize = 62;

/// From how many columns a first page's problem line names the command
/// that says it whole, beside it.
const WIDE: usize = 100;

/// How many lines a first page holds at most (decision 0302: it fits 24
/// lines at 80 columns).
const LINES: usize = 24;

/// The columns before a first page's text: its mark, a space, the
/// heading's twelve and a space.
const MARGIN: usize = 15;

/// What a page says of an item: who it is about, where the line needs it,
/// and the whole parts it says, the most telling first.
struct Statement {
    lead: Option<String>,
    parts: Vec<String>,
}

impl Statement {
    /// Every part, after its lead.
    fn whole(&self) -> String {
        self.within(self.parts.len())
    }

    /// The lead and the first `count` parts.
    fn within(&self, count: usize) -> String {
        let parts = self.parts[..count].join(", ");
        match &self.lead {
            Some(lead) if parts.is_empty() => lead.clone(),
            Some(lead) => format!("{lead}: {parts}"),
            None => parts,
        }
    }

    /// As many whole parts as fit `columns`, at least one; where not even
    /// the first fits, where to read it whole.
    fn short(&self, columns: usize, elsewhere: &str) -> String {
        (1..=self.parts.len().max(1))
            .rev()
            .map(|count| self.within(count.min(self.parts.len())))
            .find(|said| width(said) <= columns)
            .unwrap_or_else(|| elsewhere.to_owned())
    }
}

/// The character a line's verdict is marked with: ASCII, read without
/// colour.
fn mark(verdict: Option<Verdict>) -> char {
    match verdict {
        None => '-',
        Some(Verdict::Fine) => ' ',
        Some(Verdict::Notice) => 'i',
        Some(Verdict::Warning) => '!',
        Some(Verdict::Unknown) => '?',
        Some(Verdict::Fault) => 'x',
    }
}

/// A category's heading.
fn heading(category: Category) -> &'static str {
    match category {
        Category::Machine => "Machine",
        Category::Image => "Image",
        Category::Update => "Update",
        Category::Project => "Project",
        Category::Health => "Health",
        Category::Services => "Services",
        Category::Network => "Network",
        Category::Time => "Time",
        Category::Security => "Security",
        Category::Storage => "Storage",
        Category::Backup => "Backup",
        Category::Applications => "Applications",
        Category::People => "People",
        Category::Hardware => "Hardware",
        Category::Messages => "Messages",
        Category::Build => "Build",
    }
}

/// An item's name as a tier may read it: its title, and its subject's name
/// where the tier sees its value.
fn name(item: &Item, tier: Tier) -> String {
    match item.id().subject() {
        Some(subject) if item.seen_by(tier) => {
            format!(
                "{} {}",
                item.id().spec().title,
                Foreign::from(subject).escaped()
            )
        }
        _ => item.id().spec().title.to_owned(),
    }
}

/// An item's identifier as a tier may read it: without its subject's
/// name where the tier does not see its value. As written to a program:
/// a page says it through [`escaped_identifier`].
pub(crate) fn identifier(id: &ItemId, tier: Tier) -> String {
    if tier >= id.spec().tier {
        id.to_string()
    } else {
        id.withheld()
    }
}

/// An item's identifier as a page shows it to a tier: its subject's name,
/// where the tier sees it, escaped as every text from the machine is.
fn escaped_identifier(id: &ItemId, tier: Tier) -> String {
    match id.subject() {
        Some(subject) if tier >= id.spec().tier => {
            format!("{}.{}", id.withheld(), Foreign::from(subject).escaped())
        }
        _ => identifier(id, tier),
    }
}

/// Why an item is unknown, as a person reads it.
fn cause_text(cause: &Cause) -> String {
    match cause {
        Cause::Unreadable(Unreadable::Source { why }) => {
            format!("because {}", Foreign::from(why.as_str()).escaped())
        }
        Cause::Unreadable(Unreadable::Agent) => "atomos-node is not answering".to_owned(),
        Cause::Stale { at } => format!("last read {}", moment_text(*at)),
        Cause::Expired { as_of } => format!("told as of {}", moment_text(*as_of)),
        Cause::Undated => "told as of no moment".to_owned(),
        Cause::Ahead { at } => format!("said to be read at {}, later than now", moment_text(*at)),
    }
}

/// What a tier reads of an item: every verdict, and the value only where
/// the tier sees it.
fn statement(item: &Item, tier: Tier, lead: bool) -> Statement {
    let lead = lead.then(|| name(item, tier));
    let parts = match (item.seen_by(tier), item.judged().assessment()) {
        (true, Assessment::Judged { facts, .. }) => facts.iter().map(Fact::text).collect(),
        (true, Assessment::Unknown(cause)) => vec!["unknown".to_owned(), cause_text(cause)],
        (true, Assessment::Absent(absence)) => vec![
            "not known here".to_owned(),
            Foreign::from(absence.because.as_ref()).escaped(),
            format!("see {}", Foreign::from(absence.look.as_str()).escaped()),
        ],
        // Above the caller's tier, or only its verdict told.
        _ => {
            let said = match item.verdict() {
                None => "not known here",
                Some(Verdict::Fine | Verdict::Notice) => "well",
                Some(Verdict::Warning) => "a warning",
                Some(Verdict::Unknown) => "unknown",
                Some(Verdict::Fault) => "a fault",
            };
            vec![format!("{said}; details for {}", item.tier().word())]
        }
    };
    Statement { lead, parts }
}

/// A line of `left` and `right` across `width` columns; where both do not
/// fit, `left` wrapped and `right` on a line of its own.
fn spread(left: &str, right: &str, columns: usize) -> String {
    let used = width(left) + width(right);
    if used < columns {
        format!("{left}{}{right}", " ".repeat(columns - used))
    } else {
        format!("{}{right}", wrapped(left, 0, columns))
    }
}

/// A text wrapped by the one wrap to `columns`, every line of it `indent`
/// in and ended: a word wider than a line stands whole on its own.
fn wrapped(text: &str, indent: usize, columns: usize) -> String {
    let margins = Margins {
        first: indent,
        indent,
        hang: 0,
    };
    let mut out = " ".repeat(indent);
    for line in wrap(text, columns, margins) {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// What to do about `item`, a problem the tier sees, under its heading:
/// the text wrapped, and the command it names, a line to copy -- a step in
/// under the text, never wrapped, a line wider than the terminal past its
/// edge whole (decision 0028, 2026-12-28). Where the command names the item
/// by its check's pattern -- `storage.pool.<pool>` -- it names this one, `id`:
/// a placeholder pasted into a shell is a redirection. Nothing where the
/// catalogue says nothing to do.
fn what_to_do(item: &Item, id: &ItemId, tier: Tier, columns: usize) -> String {
    let Some(remedy) = item.judged().remedy() else {
        return String::new();
    };
    let mut out = String::from("\nWhat to do:\n");
    out.push_str(&wrapped(remedy.text, 4, columns));
    if let Some(command) = remedy.run {
        let pattern = item
            .judged()
            .entry()
            .and_then(|entry| entry.check)
            .map(|check| check.item);
        let command = match pattern {
            Some(pattern) if command.contains(pattern) => {
                command.replace(pattern, &escaped_identifier(id, tier))
            }
            _ => command.to_owned(),
        };
        let _ = writeln!(out, "      {command}");
    }
    out
}

/// The summary's words: "All well." or what is wrong, counted.
fn summary_words(summary: Summary) -> String {
    if summary.all_well() {
        return "All well.".to_owned();
    }
    let counted = |count: usize, one: &str, many: &str| match count {
        0 => None,
        1 => Some(format!("1 {one}")),
        _ => Some(format!("{count} {many}")),
    };
    let parts: Vec<String> = [
        counted(summary.faults, "fault", "faults"),
        counted(summary.warnings, "warning", "warnings"),
        counted(summary.unknown, "item unknown", "items unknown"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if parts.is_empty() {
        "No verdict without atomos-node.".to_owned()
    } else {
        parts.join(", ")
    }
}

/// The header every page begins with: the machine and its version; the
/// summary, and when and as whom it was read; the agent, where it did not
/// answer.
fn header(status: &Status, columns: usize) -> String {
    let name = Foreign::from(status.machine.as_str()).escaped();
    let machine = match &status.via {
        Via::Here => format!("{name}, answering here"),
        Via::Report { on } => format!(
            "{name}, by its report to {}",
            Foreign::from(on.as_str()).escaped()
        ),
    };
    let version = format!(
        "atomos {}",
        Foreign::from(status.version.as_str()).escaped()
    );
    let read = format!("read {} as {}", moment_text(status.at), status.tier.word());
    let mut out = spread(&machine, &version, columns);
    out.push('\n');
    out.push_str(&spread(&summary_words(Summary::of(status)), &read, columns));
    out.push('\n');
    if let Agent::Silent { since } = status.agent {
        let since = since.map_or_else(String::new, |since| {
            format!(" since {}", moment_text(since))
        });
        let waiting = match Summary::of(status).unknown_for_the_agent {
            0 => String::new(),
            1 => ": 1 item waits for it".to_owned(),
            count => format!(": {count} items wait for it"),
        };
        out.push_str(&wrapped(
            &format!("atomos-node is not answering{since}{waiting}"),
            0,
            columns,
        ));
    }
    out
}

/// The first page: one line per category, what is wrong first, the worst
/// first, then the rest in their order, each with its headline's facts.
#[must_use]
pub fn first_page(status: &Status, columns: usize) -> String {
    let mut lines: Vec<(Option<Verdict>, Category, String)> = Vec::new();
    for category in Category::ALL {
        let items: Vec<&Item> = status
            .items
            .iter()
            .filter(|item| item.category() == category)
            .collect();
        let mut problems: Vec<&Item> = items
            .iter()
            .copied()
            .filter(|item| item.verdict().is_some_and(Verdict::is_problem))
            .collect();
        problems.sort_by_key(|item| std::cmp::Reverse(item.verdict()));
        let elsewhere = format!("see atomos status {}", category.word());
        let (item, more) = match (
            problems.first(),
            items.iter().find(|item| item.id().spec().headline),
        ) {
            (Some(worst), _) => (*worst, problems.len() - 1),
            (None, Some(headline)) => (*headline, 0),
            (None, None) => match items.first() {
                Some(first) => (*first, 0),
                None => continue,
            },
        };
        let more = match more {
            0 => String::new(),
            more => format!(" (+{more} more)"),
        };
        let room = SHORT_FORM.min(columns.saturating_sub(MARGIN + width(&more)));
        let said = statement(item, status.tier, !item.id().spec().headline).short(room, &elsewhere);
        let mut text = format!("{said}{more}");
        if item.verdict().is_some_and(Verdict::is_problem) {
            let command = if item.seen_by(status.tier) {
                format!(
                    "atomos status {}",
                    escaped_identifier(item.id(), status.tier)
                )
            } else {
                format!("run0 atomos status {}", category.word())
            };
            if MARGIN + width(&text) + 2 + width(&command) <= columns && columns >= WIDE {
                text = spread(&text, &command, columns - MARGIN);
            }
        }
        lines.push((item.verdict(), category, text));
    }
    lines.sort_by_key(|(verdict, category, _)| {
        (
            std::cmp::Reverse(verdict.filter(|verdict| verdict.is_problem())),
            *category,
        )
    });
    let header = header(status, columns);
    let more = wrapped(
        "More: atomos status <category>, atomos status <item>, --find <words>",
        0,
        columns,
    );
    // What is said in fewer lines where all would not fit: the pointer to
    // more first, then the blank between what is wrong and the rest.
    let problems = lines
        .iter()
        .filter(|(verdict, ..)| verdict.is_some_and(Verdict::is_problem))
        .count();
    let apart = problems > 0 && problems < lines.len();
    let count = |text: &str| text.lines().count();
    let body = 1 + lines.len();
    let with_more = count(&header) + body + usize::from(apart) + 1 + count(&more) <= LINES;
    let apart = apart && (with_more || count(&header) + body < LINES);
    let mut out = header;
    out.push('\n');
    for (number, (verdict, category, text)) in lines.iter().enumerate() {
        if apart && number == problems {
            out.push('\n');
        }
        let _ = writeln!(out, "{} {:<12} {text}", mark(*verdict), heading(*category));
    }
    if with_more {
        out.push('\n');
        out.push_str(&more);
    }
    out
}

/// A category's page: every item of it, one line each; and how many of
/// them hold values for root alone.
#[must_use]
pub fn category_page(status: &Status, category: Category, columns: usize) -> String {
    let mut out = header(status, columns);
    let _ = writeln!(out, "\n{}", heading(category));
    let mut withheld = 0;
    for item in status
        .items
        .iter()
        .filter(|item| item.category() == category)
    {
        if item.withholds_from(status.tier) {
            withheld += 1;
        }
        let elsewhere = format!(
            "see atomos status {}",
            escaped_identifier(item.id(), status.tier)
        );
        let said = statement(item, status.tier, true).short(columns.saturating_sub(2), &elsewhere);
        let _ = writeln!(out, "{} {said}", mark(item.verdict()));
    }
    if withheld > 0 {
        let _ = writeln!(
            out,
            "\n{withheld} with details for root: run0 atomos status {}",
            category.word()
        );
    }
    out
}

/// One item's page: everything the tier sees of it -- its details, how old
/// its reading is, as of when it holds, what to do and what depends on it.
/// A caller below the tier of a row of many subjects is answered the same
/// whether the one they name exists or not; otherwise None where the
/// status holds no such item.
#[must_use]
pub fn item_page(status: &Status, id: &ItemId, columns: usize) -> Option<String> {
    let tier = status.tier;
    if let (Some(subject), true) = (id.subject(), tier < id.spec().tier) {
        // Which subjects there are is a value of the row's tier: a caller
        // below it reads the same whether this one exists or not.
        let mut out = header(status, columns);
        out.push('\n');
        let said = format!(
            "{} {}: details for {}: run0 atomos status {}",
            id.spec().title,
            Foreign::from(subject).escaped(),
            id.spec().tier.word(),
            escaped_identifier(id, id.spec().tier)
        );
        out.push_str(&wrapped(&said, 0, columns));
        return Some(out);
    }
    let item = status.items.iter().find(|item| item.id() == id)?;
    let mut out = header(status, columns);
    out.push('\n');
    let first = format!(
        "{} {}",
        mark(item.verdict()),
        statement(item, tier, true).whole()
    );
    out.push_str(&wrapped(&first, 0, columns));
    let (details, withheld) = item.details_for(tier).unwrap_or_default();
    let mut rows: Vec<(String, String)> = details
        .iter()
        .map(|detail| (detail.fact.term_text(), detail.fact.value.text()))
        .collect();
    if let (true, Assessment::Judged { at, as_of, .. }) =
        (item.seen_by(tier), item.judged().assessment())
    {
        // The state its source said, in what it means, escaped as every
        // text from the machine.
        if let Some(stated) = item.judged().stated() {
            rows.push((
                "state".to_owned(),
                Foreign::from(stated.to_string().as_str()).escaped(),
            ));
        }
        let age = status.at.duration_since(*at).unsigned_abs();
        rows.push((
            "read".to_owned(),
            format!("{} ago", atomos_output::span(age)),
        ));
        if let Some(as_of) = as_of {
            rows.push(("as of".to_owned(), moment_text(*as_of)));
        }
    }
    let key = rows.iter().map(|(term, _)| width(term)).max().unwrap_or(0);
    for (term, value) in &rows {
        // The value beside its term, its later lines under its first.
        let term = format!("    {term:<key$}  ");
        let under = Margins {
            first: width(&term),
            indent: width(&term),
            hang: 0,
        };
        out.push_str(&term);
        for line in wrap(value, columns, under) {
            let _ = writeln!(out, "{line}");
        }
    }
    if withheld > 0 {
        let _ = writeln!(
            out,
            "    {withheld} more for root: run0 atomos status {}",
            escaped_identifier(id, tier)
        );
    }
    if item.verdict().is_some_and(Verdict::is_problem) && item.seen_by(tier) {
        out.push_str(&what_to_do(item, id, tier, columns));
    }
    match item.dependents_for(tier) {
        Some(Dependents::Named(named)) if !named.is_empty() => {
            let dependents: Vec<String> = named
                .iter()
                .map(|dependent| escaped_identifier(dependent, tier))
                .collect();
            out.push_str("\nDepends on it:\n");
            out.push_str(&wrapped(&dependents.join(", "), 4, columns));
        }
        Some(Dependents::Counted(count)) if count > 0 => {
            out.push('\n');
            out.push_str(&wrapped(
                &format!(
                    "Depends on it: {count}, for root: run0 atomos status {}",
                    escaped_identifier(id, tier)
                ),
                0,
                columns,
            ));
        }
        _ => {}
    }
    Some(out)
}
