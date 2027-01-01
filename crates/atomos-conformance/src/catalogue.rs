// SPDX-License-Identifier: Apache-2.0

//! §13: the program behaviour catalogue is of the archive state the lock
//! pins and of its generator's measurement, and its controls are held to
//! its attempts both ways.
//!
//! Class P, positive: two declarations of one state held equal, and a
//! hand-written table held to the measured one. Rule ids: roadmap M3.165
//! point 5 (draft), roadmap M3.165; the procedure is
//! `docs/build/program-behaviour.md`.
//!
//! `crates/atomos-config/data/program-behaviour.tab` is what
//! `program-behaviour.py` measured the programs of the packages atomos's
//! example images install taking when they ran: a fact a row, each with
//! the run that measured it. Its header names the
//! archive's state in the lock list's own lines -- `archive`, then each
//! `release` with its `index` lines -- and those lines are the lines
//! `ci/oracles/packages.lock` holds, or the table is of another archive and
//! is generated again after the lock's raise. Every row names a run of the
//! table's, and a run of another state with no row left is gone from it.
//! Every run is of the measurement the generator beside the table says
//! (`MEASUREMENT = <n>` in `program-behaviour.py`): rows kept from an older
//! measurement are measured again, so that what the generator learned to
//! record is recorded of every package.
//!
//! `crates/atomos-config/data/program-controls.tab` is written by hand: a
//! row a package, program and control of roadmap M3.165, and its evidence --
//! `observed`, or `unobservable: ` with why no namespace shows the attempt
//! and where the control is written down. It is held to the table both
//! ways -- beyond roadmap M3.165 point 5, which asks the first --, never
//! derived from capabilities: an attempt the table holds has its row;
//! a row said observed has its attempt; a row said unobservable has none;
//! every row names a program the table holds. An attempt of a kind this
//! rule does not know is refused, so a kind the generator learns is mapped
//! here before a table holds it.
//!
//! The table is read as the generator writes it: a header of comments, the
//! state's lines and the run lines, the columns line, and the rows, every
//! field unescaped as the generator's `unescaped` reads it, so that a
//! program is named in the control table as its unit is named. A
//! malformed line is one finding, and what it would make of the lines after
//! it -- every row of a run whose line is malformed -- is not found again.
//!
//! What it cannot see, said: whether the rows are what the archive holds --
//! only the generator, run again, measures that -- and whether the lock's
//! own `archive` line is the digest of its release lines, which the engine
//! holds where it reads the lock.

use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

use atomos_tsv::{Fields, Form, Refused};

use crate::{Breaker, Case, Cases, Class, Expected, Finding, Reach, Reads, Rule, Set, Tree};

/// The rule's id (decision 0279).
const ID: &str = "C-BEHAVIOUR-1";

/// The table of facts.
const TABLE: &str = "crates/atomos-config/data/program-behaviour.tab";

/// The table of controls.
const CONTROLS: &str = "crates/atomos-config/data/program-controls.tab";

/// The lock list.
const LOCK: &str = "ci/oracles/packages.lock";

/// The generator, whose measurement every run of the table is of.
const GENERATOR: &str = "crates/atomos-config/data/program-behaviour.py";

/// What begins the generator's line of its measurement.
const MEASUREMENT: &str = "MEASUREMENT = ";

/// The places the rule reads.
const PLACES: &[&str] = &[CONTROLS, GENERATOR, TABLE, LOCK];

/// What a run line holds.
const RUN_FIELDS: &str = "a run line has 7 fields: run, id, date, archive state, settle seconds, \
                          measurement, generator";

/// What a field's backslash begins.
const ESCAPES: &str = "a field holds a backslash that begins no escape the table writes: `\\\\`, \
                       `\\t`, `\\n` or `\\xNN`, its digits lowercase";

/// What to do where the states differ.
const GENERATE: &str = "generate it again on a build VM after the lock's raise \
                        (docs/build/program-behaviour.md)";

/// Each kind of attempt the generator writes that takes a control of
/// roadmap M3.165 point 1, and the control. A control ending in `@` takes
/// its instance, an interface, from the program's configuration.
const CONTROLS_OF_ATTEMPTS: &[(&str, &str)] = &[
    ("clock", "clock"),
    ("journal", "journal"),
    ("link", "link@"),
    ("netfilter", "netfilter"),
    ("resolver", "resolver-configuration"),
    ("rfkill", "device@rfkill"),
    ("rtnetlink", "link@"),
    ("tpm", "device@tpm"),
    ("watchdog", "device@watchdog"),
];

/// The kinds of attempt that take no control: a write under `/proc/sys`
/// is an ownership key of its own (`sysctl:`, decision 0275).
const UNCONTROLLED: &[&str] = &["sysctl"];

/// The controls no attempt shows, written by hand only: a wireless
/// supplicant's nl80211 commands are generic netlink strace does not
/// decode, a wired supplicant's EAPOL (IEEE 802.1X) begins only when an
/// authenticator answers, which no namespace has, and power and the screen
/// have no namespace.
const WRITTEN_ONLY: &[&str] = &[
    "power",
    "screen",
    "wired-supplicant@",
    "wireless-supplicant@",
];

/// What the evidence of a control not observed begins with.
const UNOBSERVABLE: &str = "unobservable: ";

/// The archive state's lines of a file, with their line numbers.
type State<'a> = Vec<(usize, &'a str)>;

/// A field of the table, unescaped: the text it stands for.
type Field<'a> = Cow<'a, str>;

/// A row of the table: its line, and the fields the rule reads, unescaped.
struct Row<'a> {
    /// Its line.
    line: usize,
    /// The package.
    package: Field<'a>,
    /// The program.
    program: Field<'a>,
    /// The kind of fact.
    fact: Field<'a>,
    /// The fact's value.
    value: Field<'a>,
    /// The run that measured it.
    run: Field<'a>,
}

/// A run of the table: its line, and -- where the line reads -- the
/// archive state and the generator's measurement it is of.
struct Run<'a> {
    /// Its line.
    line: usize,
    /// Its archive state and measurement; none where the line is malformed.
    read: Option<(Field<'a>, Field<'a>)>,
}

/// The line that ends the table's header and names its rows' columns.
const COLUMNS: &str = "# package\tversion\tprogram\tfact\tvalue\trun";

/// The form of the table's rows: the columns its columns line names.
const ROW: Form<6> = Form::new(["package", "version", "program", "fact", "value", "run"]);

/// The form of the table's run lines: the word `run`, and the run's id,
/// date, archive state, settle seconds, the generator's measurement and the
/// generator that measured it.
const RUN: Form<7> = Form::new([
    "run",
    "id",
    "date",
    "archive",
    "settle",
    "measurement",
    "generator",
]);

/// The form of the control table's rows.
const CONTROL: Form<4> = Form::new(["package", "program", "control", "evidence"]);

/// What the table holds.
struct Table<'a> {
    /// Its state lines.
    state: State<'a>,
    /// Its runs, by their ids.
    runs: BTreeMap<Field<'a>, Run<'a>>,
    /// Its rows.
    rows: Vec<Row<'a>>,
}

/// A control row's key: package, program and control.
type Key<'a> = (&'a str, &'a str, &'a str);

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    statement: "the program behaviour catalogue is of the lock's archive state and of its \
            generator's measurement, and its controls are held to its attempts both ways",
    verifies: &[],
    // Positive (decision 0279): the catalogue matched to the lock and to its
    // controls, both ways.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: Cases::of(BREAKERS),
    passers: Cases::of(PASSERS),
};

/// A finding of the rule.
fn finding(path: &str, line: usize, message: String) -> Finding {
    Finding {
        path: path.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    }
}

/// The text of the file at `path`, where the tree holds it.
fn text<'a>(tree: &'a Tree, path: &'a str, found: &mut Vec<Finding>) -> Option<&'a str> {
    let (_, bytes) = tree.under(PLACES).find(|(held, _)| *held == path)?;
    let text = std::str::from_utf8(bytes);
    if text.is_err() {
        found.push(finding(path, 0, "is no UTF-8 text".to_owned()));
    }
    text.ok()
}

/// Every place the tree breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let mut found = Vec::new();
    let table = text(tree, TABLE, &mut found);
    let controls = text(tree, CONTROLS, &mut found);
    let lock = text(tree, LOCK, &mut found);
    let generator = text(tree, GENERATOR, &mut found);
    // A file that is no text is said, and nothing read of the others.
    if !found.is_empty() {
        return found;
    }
    match (table, controls) {
        (Some(table), Some(controls)) => {
            // A table of no columns line is no table to read further.
            let Some(table) = read_table(table, &mut found) else {
                return found;
            };
            if let Some(lock) = lock {
                same_state(&table, &state_of(lock.lines()), &mut found);
            } else {
                found.push(finding(
                    TABLE,
                    0,
                    format!("names an archive state, and {LOCK} is gone"),
                ));
            }
            let measurement = generator.and_then(measurement_of);
            if generator.is_none() {
                found.push(finding(TABLE, 0, format!("has no {GENERATOR} beside it")));
            } else if measurement.is_none() {
                found.push(finding(
                    GENERATOR,
                    0,
                    format!(
                        "says no `{MEASUREMENT}<n>` line, its digits, of which the table's runs \
                         are: the generator beside the table says what it measures"
                    ),
                ));
            }
            runs_held(&table, measurement, &mut found);
            let controls = read_controls(controls, &mut found);
            both_ways(&table, &controls, &mut found);
        }
        (Some(_), None) => found.push(finding(TABLE, 0, format!("has no {CONTROLS} beside it"))),
        (None, Some(_)) => found.push(finding(CONTROLS, 0, format!("has no {TABLE} beside it"))),
        (None, None) => {}
    }
    found
}

/// Whether `line` says the archive's state.
fn is_state(line: &str) -> bool {
    ["archive ", "release ", "index "]
        .iter()
        .any(|kind| line.starts_with(kind))
}

/// The lines of `lines` that say the archive's state, with their numbers.
fn state_of<'a>(lines: impl Iterator<Item = &'a str>) -> State<'a> {
    lines
        .enumerate()
        .map(|(number, line)| (number + 1, line))
        .filter(|(_, line)| is_state(line))
        .collect()
}

/// The measurement the generator's `text` says: the digits after
/// `MEASUREMENT = `, a comment after them as Python reads it.
fn measurement_of(text: &str) -> Option<&str> {
    let rest = text
        .lines()
        .find_map(|line| line.strip_prefix(MEASUREMENT))?;
    let digits = rest
        .split_once(|char: char| !char.is_ascii_digit())
        .map_or(rest, |(digits, _)| digits);
    Some(digits).filter(|digits| !digits.is_empty())
}

/// The value of a lowercase hexadecimal digit.
fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    }
}

/// The text the field `field` of the table's line `line` stands for, as
/// the generator's `unescaped` reads it: printable ASCII as itself, and
/// `\\`, `\t`, `\n` and `\xNN` for the bytes of its UTF-8. A field no
/// generator writes is a finding, and none.
fn unescaped<'a>(field: &'a str, line: usize, found: &mut Vec<Finding>) -> Option<Field<'a>> {
    let mut bytes = Vec::with_capacity(field.len());
    let mut rest = field.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        if byte != b'\\' {
            if !(0x20..0x7f).contains(&byte) {
                found.push(finding(
                    TABLE,
                    line,
                    format!("a field holds a raw byte {byte:#04x} where the table escapes it"),
                ));
                return None;
            }
            bytes.push(byte);
            rest = after;
            continue;
        }
        let decoded = match after {
            [b'\\', tail @ ..] => Some((b'\\', tail)),
            [b't', tail @ ..] => Some((b'\t', tail)),
            [b'n', tail @ ..] => Some((b'\n', tail)),
            [b'x', high, low, tail @ ..] => hex(*high)
                .zip(hex(*low))
                .map(|(high, low)| ((high << 4) | low, tail)),
            _ => None,
        };
        let Some((decoded, tail)) = decoded else {
            found.push(finding(TABLE, line, ESCAPES.to_owned()));
            return None;
        };
        bytes.push(decoded);
        rest = tail;
    }
    if bytes == field.as_bytes() {
        return Some(Cow::Borrowed(field));
    }
    let text = String::from_utf8(bytes).ok();
    if text.is_none() {
        found.push(finding(
            TABLE,
            line,
            "a field holds escapes that make no UTF-8".to_owned(),
        ));
    }
    text.map(Cow::Owned)
}

/// The row of the fields `raw` on the line `line`, each unescaped; a row
/// with a field that does not read is its first such field's finding.
fn row_of<'a>(
    line: usize,
    [package, version, program, fact, value, run]: [&'a str; 6],
    found: &mut Vec<Finding>,
) -> Option<Row<'a>> {
    unescaped(version, line, found)?;
    Some(Row {
        line,
        package: unescaped(package, line, found)?,
        program: unescaped(program, line, found)?,
        fact: unescaped(fact, line, found)?,
        value: unescaped(value, line, found)?,
        run: unescaped(run, line, found)?,
    })
}

/// The id, archive state and measurement of the run line `line`, each
/// unescaped; a field that does not read is its finding.
fn run_of<'a>(
    line: usize,
    [id, archive, measurement]: [&'a str; 3],
    found: &mut Vec<Finding>,
) -> Option<(Field<'a>, Field<'a>, Field<'a>)> {
    Some((
        unescaped(id, line, found)?,
        unescaped(archive, line, found)?,
        unescaped(measurement, line, found)?,
    ))
}

/// The table, each line it cannot read a finding: its header -- comments,
/// the state's lines and the run lines -- up to the columns line, and its
/// rows after it.
fn read_table<'a>(text: &'a str, found: &mut Vec<Finding>) -> Option<Table<'a>> {
    let lines: Vec<&str> = text.lines().collect();
    let Some(columns) = lines.iter().position(|line| *line == COLUMNS) else {
        found.push(finding(
            TABLE,
            0,
            format!("has no columns line, `{COLUMNS}`, between its header and its rows"),
        ));
        return None;
    };
    let mut table = Table {
        state: state_of(lines[..columns].iter().copied()),
        runs: BTreeMap::new(),
        rows: Vec::new(),
    };
    for (number, line) in lines[..columns].iter().enumerate() {
        if let Some(named) = line.strip_prefix("run\t") {
            read_run(&mut table, number + 1, line, named, found);
        } else if !line.is_empty() && !line.starts_with('#') && !is_state(line) {
            found.push(finding(
                TABLE,
                number + 1,
                "in the header, a line is a comment, a state line or a run line".to_owned(),
            ));
        }
    }
    for (number, line) in lines.iter().enumerate().skip(columns + 1) {
        let Ok(raw) = ROW.row(line) else {
            found.push(finding(
                TABLE,
                number + 1,
                "a row has 6 fields: package, version, program, fact, value, run".to_owned(),
            ));
            continue;
        };
        table.rows.extend(row_of(number + 1, raw, found));
    }
    Some(table)
}

/// The run line `line`, the `number`th, read into `table`; `named` is what
/// follows its first field, `run`.
fn read_run<'a>(
    table: &mut Table<'a>,
    number: usize,
    line: &'a str,
    named: &'a str,
    found: &mut Vec<Finding>,
) {
    let read = if let Ok([_, id, _, archive, _, measurement, _]) = RUN.row(line) {
        run_of(number, [id, archive, measurement], found)
    } else {
        found.push(finding(TABLE, number, RUN_FIELDS.to_owned()));
        None
    };
    let (id, read) = match read {
        Some((id, archive, measurement)) => (id, Some((archive, measurement))),
        // Its id, so that its rows are not found again for this line's
        // fault; its state is not read, so that the run is not judged gone
        // or of another measurement for it either: one malformed line, one
        // finding.
        None => (
            Cow::Borrowed(named.split_once('\t').map_or(named, |(id, _)| id)),
            None,
        ),
    };
    // The first line of an id is its run, whichever of them is malformed.
    match table.runs.entry(id) {
        Entry::Occupied(taken) => found.push(finding(
            TABLE,
            number,
            format!("names the run {} twice", taken.key()),
        )),
        Entry::Vacant(free) => {
            free.insert(Run { line: number, read });
        }
    }
}

/// The archive state a state's `archive` line names.
fn archive_of<'a>(state: &State<'a>) -> Option<&'a str> {
    state
        .iter()
        .find_map(|(_, line)| line.strip_prefix("archive "))
}

/// The table's archive state, which is the lock's, line for line.
fn same_state(table: &Table<'_>, lock: &State<'_>, found: &mut Vec<Finding>) {
    let ours = table.state.iter().map(|(_, line)| line);
    if ours.eq(lock.iter().map(|(_, line)| line)) {
        return;
    }
    let line = table
        .state
        .iter()
        .zip(lock)
        .find(|((_, ours), (_, locked))| ours != locked)
        .or_else(|| table.state.get(lock.len()).zip(lock.first()))
        .map_or(0, |((number, _), _)| *number);
    let (named, pinned) = (archive_of(&table.state), archive_of(lock));
    let message = if named == pinned {
        format!("names {LOCK}'s archive state in other lines than the lock's from here: {GENERATE}")
    } else {
        format!(
            "is of the archive state {}, and {LOCK} pins {}: {GENERATE}",
            named.unwrap_or("none"),
            pinned.unwrap_or("none")
        )
    };
    found.push(finding(TABLE, line, message));
}

/// Every row's run is one of the table's, every run of another state
/// still measures a row, and every run is of the generator's
/// `measurement`.
fn runs_held(table: &Table<'_>, measurement: Option<&str>, found: &mut Vec<Finding>) {
    let own = archive_of(&table.state);
    let measured: BTreeSet<&str> = table.rows.iter().map(|row| row.run.as_ref()).collect();
    // A run no line names, once, at its first row: one cause, one finding.
    let mut unnamed: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for row in &table.rows {
        if !table.runs.contains_key(row.run.as_ref()) {
            unnamed.entry(row.run.as_ref()).or_insert((row.line, 0)).1 += 1;
        }
    }
    for (id, (number, rows)) in unnamed {
        found.push(finding(
            TABLE,
            number,
            format!(
                "{rows} row(s) from here name the run {id}, which no run line of the table names"
            ),
        ));
    }
    // The runs of another measurement than the generator's: one cause,
    // one finding, at the first of them.
    let mut older: Vec<(usize, &str, &str)> = Vec::new();
    for (id, run) in &table.runs {
        let Some((archive, of)) = &run.read else {
            continue;
        };
        if Some(archive.as_ref()) != own && !measured.contains(id.as_ref()) {
            found.push(finding(
                TABLE,
                run.line,
                format!("the run {id} measured no row and is not of the table's archive state"),
            ));
        } else if measurement.is_some_and(|measurement| measurement != of) {
            older.push((run.line, id.as_ref(), of.as_ref()));
        }
    }
    older.sort_unstable();
    if let Some((line, id, of)) = older.first() {
        found.push(finding(
            TABLE,
            *line,
            format!(
                "{} run(s) from here are of another measurement than the {} {GENERATOR} \
                 measures, the first, {id}, of {of}: their rows are measured again by a \
                 generation on a build VM (docs/build/program-behaviour.md)",
                older.len(),
                measurement.unwrap_or_default()
            ),
        ));
    }
}

/// The control rows, by their keys, each with its line and evidence.
fn read_controls<'a>(
    text: &'a str,
    found: &mut Vec<Finding>,
) -> BTreeMap<Key<'a>, (usize, &'a str)> {
    let mut controls = BTreeMap::new();
    for read in CONTROL.rows(text) {
        let Fields {
            line: number,
            values: [package, program, control, evidence],
        } = match read {
            Ok(fields) => fields,
            Err(Refused { line, .. }) => {
                found.push(finding(
                    CONTROLS,
                    line,
                    "a control row has 4 fields: package, program, control, evidence".to_owned(),
                ));
                continue;
            }
        };
        if !CONTROLS_OF_ATTEMPTS
            .iter()
            .any(|(_, known)| *known == control)
            && !WRITTEN_ONLY.contains(&control)
        {
            found.push(finding(
                CONTROLS,
                number,
                format!("`{control}` is no control of the catalogue (roadmap M3.165)"),
            ));
        }
        let reason = evidence.strip_prefix(UNOBSERVABLE).map(str::trim);
        if evidence != "observed" && reason.is_none_or(str::is_empty) {
            found.push(finding(
                CONTROLS,
                number,
                format!(
                    "the evidence is `observed`, or `{UNOBSERVABLE}` with why no namespace shows the \
                     attempt and where the control is written down"
                ),
            ));
        }
        if controls
            .insert((package, program, control), (number, evidence))
            .is_some()
        {
            found.push(finding(
                CONTROLS,
                number,
                format!("{package} {program} {control} has a row already"),
            ));
        }
    }
    controls
}

/// The attempts of the table's rows, by the control each takes, at its
/// first row; an attempt of a kind the rule does not know, a finding a
/// kind, at its first row.
fn attempts<'t>(table: &'t Table<'_>, found: &mut Vec<Finding>) -> BTreeMap<Key<'t>, usize> {
    let mut attempted: BTreeMap<Key<'_>, usize> = BTreeMap::new();
    let mut unknown: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for row in &table.rows {
        if row.fact != "attempt" {
            continue;
        }
        let kind = row.value.split(' ').next().unwrap_or_default();
        if let Some((_, control)) = CONTROLS_OF_ATTEMPTS
            .iter()
            .find(|(known, _)| *known == kind)
        {
            attempted
                .entry((row.package.as_ref(), row.program.as_ref(), *control))
                .or_insert(row.line);
        } else if !UNCONTROLLED.contains(&kind) {
            unknown.entry(kind).or_insert((row.line, 0)).1 += 1;
        }
    }
    for (kind, (number, rows)) in unknown {
        found.push(finding(
            TABLE,
            number,
            format!(
                "{rows} attempt(s) from here of the kind `{kind}`, which the rule does not know: \
                 name the control it takes in atomos-conformance's catalogue rule, or that it \
                 takes none"
            ),
        ));
    }
    attempted
}

/// The control rows held to the table's attempts both ways: an attempt
/// has its row, and a row said observed has its attempt.
fn both_ways(
    table: &Table<'_>,
    controls: &BTreeMap<Key<'_>, (usize, &str)>,
    found: &mut Vec<Finding>,
) {
    let attempted = attempts(table, found);
    for ((package, program, control), number) in &attempted {
        match controls.get(&(*package, *program, *control)) {
            None => found.push(finding(
                TABLE,
                *number,
                format!(
                    "{package} {program} attempted what takes control:{control}, and {CONTROLS} has no \
                     row for it: after review, write `{package} {program} {control} observed`, \
                     tab-separated"
                ),
            )),
            Some((line, evidence)) if *evidence != "observed" => found.push(finding(
                CONTROLS,
                *line,
                format!(
                    "says {package} {program} takes control:{control} unobservably, and the table \
                     holds its attempt: say `observed`"
                ),
            )),
            Some(_) => {}
        }
    }
    let programs: BTreeSet<(&str, &str)> = table
        .rows
        .iter()
        .map(|row| (row.package.as_ref(), row.program.as_ref()))
        .collect();
    for ((package, program, control), (line, evidence)) in controls {
        if !programs.contains(&(*package, *program)) {
            found.push(finding(
                CONTROLS,
                *line,
                format!(
                    "names {package} {program}, of which the table holds no row: a name mistyped, \
                     or a program no longer selected"
                ),
            ));
        } else if *evidence == "observed"
            && !attempted.contains_key(&(*package, *program, *control))
        {
            found.push(finding(
                CONTROLS,
                *line,
                format!(
                    "says {package} {program} takes control:{control} as observed, and the table \
                     holds no such attempt"
                ),
            ));
        }
    }
}

/// A generator of the first measurement.
const MEASURER: &str = "MEASUREMENT = 1\n";

/// A lock of one release file.
const LOCKED: &str = "# The lock.\n\
                      archive aaaa\n\
                      release debian/dists/trixie/InRelease 1\n\
                      index main/binary-amd64/Packages bbbb 1\n\
                      package base-files 13.8 cccc\n";

/// A table of the lock's state, one run, its programs without an attempt.
const QUIET: &str = "# The table.\n\
                     archive aaaa\n\
                     release debian/dists/trixie/InRelease 1\n\
                     index main/binary-amd64/Packages bbbb 1\n\
                     run\tr1\t2026-12-22T00:00:00Z\taaaa\t6.0\t1\tdddd\n\
                     # package\tversion\tprogram\tfact\tvalue\trun\n\
                     chrony\t4.6\tchrony.service\toutcome\trunning\tr1\n\
                     iwd\t3.6\tiwd.service\toutcome\trunning\tr1\n";

/// A table of the lock's state, one run, an attempt that takes a control
/// and one that takes none.
const MEASURED: &str = "# The table.\n\
                        archive aaaa\n\
                        release debian/dists/trixie/InRelease 1\n\
                        index main/binary-amd64/Packages bbbb 1\n\
                        run\tr1\t2026-12-22T00:00:00Z\taaaa\t6.0\t1\tdddd\n\
                        # package\tversion\tprogram\tfact\tvalue\trun\n\
                        chrony\t4.6\tchrony.service\tattempt\tclock clock_adjtime EPERM\tr1\n\
                        chrony\t4.6\tchrony.service\tattempt\tsysctl kernel.hostname\tr1\n\
                        chrony\t4.6\tchrony.service\toutcome\trunning\tr1\n\
                        iwd\t3.6\tiwd.service\toutcome\trunning\tr1\n";

/// The control rows that table's attempts need, and one unobservable.
const WRITTEN: &str = "# package\tprogram\tcontrol\tevidence\n\
                       chrony\tchrony.service\tclock\tobserved\n\
                       iwd\tiwd.service\twireless-supplicant@\tunobservable: nl80211 is not decoded\n";

/// The rule's breakers.
const BREAKERS: &[Breaker] = &[
    Breaker {
        name: "a table of another archive state than the lock's",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive ffff\nrun\tr1\t-\tffff\t6.0\t1\t-\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n\
                 chrony\t4.6\t-\toutcome\trunning\tr1\n",
            ),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 1,
            says: "is of the archive state ffff, and ci/oracles/packages.lock pins aaaa",
        }]),
    },
    Breaker {
        name: "a table of the lock's archive with a release file more",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive aaaa\n\
                 release debian/dists/trixie/InRelease 1\n\
                 index main/binary-amd64/Packages bbbb 1\n\
                 release debian/dists/trixie-updates/InRelease 2\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n",
            ),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 4,
            says: "archive state in other lines than the lock's from here",
        }]),
    },
    Breaker {
        name: "a table with no lock",
        files: &[(GENERATOR, MEASURER), (TABLE, QUIET), (CONTROLS, "")],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 0,
            says: "names an archive state, and ci/oracles/packages.lock is gone",
        }]),
    },
    Breaker {
        name: "a table with no control table",
        files: &[(GENERATOR, MEASURER), (TABLE, QUIET), (LOCK, LOCKED)],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 0,
            says: "has no crates/atomos-config/data/program-controls.tab beside it",
        }]),
    },
    Breaker {
        name: "a control table with no table",
        files: &[(GENERATOR, MEASURER), (CONTROLS, WRITTEN), (LOCK, LOCKED)],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-controls.tab",
            line: 0,
            says: "has no crates/atomos-config/data/program-behaviour.tab beside it",
        }]),
    },
    Breaker {
        name: "an attempt with no control row",
        files: &[
            (GENERATOR, MEASURER),
            (TABLE, MEASURED),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 7,
            says: "chrony chrony.service attempted what takes control:clock",
        }]),
    },
    Breaker {
        name: "a control row said observed whose attempt the table does not hold",
        files: &[
            (GENERATOR, MEASURER),
            (TABLE, QUIET),
            (CONTROLS, WRITTEN),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-controls.tab",
            line: 2,
            says: "takes control:clock as observed, and the table holds no such attempt",
        }]),
    },
    Breaker {
        name: "a control row said unobservable whose attempt the table holds",
        files: &[
            (GENERATOR, MEASURER),
            (TABLE, MEASURED),
            (
                CONTROLS,
                "chrony\tchrony.service\tclock\tunobservable: it waits for a server\n",
            ),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-controls.tab",
            line: 1,
            says: "takes control:clock unobservably, and the table holds its attempt",
        }]),
    },
    Breaker {
        name: "a control row of a program the table does not hold",
        files: &[
            (GENERATOR, MEASURER),
            (TABLE, MEASURED),
            (
                CONTROLS,
                "chrony\tchrony.service\tclock\tobserved\n\
                 chrony\tchronyd.service\tclock\tunobservable: a name mistyped\n",
            ),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-controls.tab",
            line: 2,
            says: "names chrony chronyd.service, of which the table holds no row",
        }]),
    },
    Breaker {
        name: "a control row of no control, of no reason, of four fields and twice",
        files: &[
            (GENERATOR, MEASURER),
            (TABLE, MEASURED),
            (
                CONTROLS,
                "chrony\tchrony.service\tclock\tobserved\n\
                 chrony\tchrony.service\tclock\tobserved\n\
                 chrony\tchrony.service\tclocks\tunobservable: a control of no name\n\
                 chrony\tchrony.service\tjournal\tunobservable: \n\
                 chrony\tchrony.service\tclock\n",
            ),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-config/data/program-controls.tab",
                line: 2,
                says: "chrony chrony.service clock has a row already",
            },
            Expected {
                path: "crates/atomos-config/data/program-controls.tab",
                line: 3,
                says: "`clocks` is no control of the catalogue",
            },
            Expected {
                path: "crates/atomos-config/data/program-controls.tab",
                line: 4,
                says: "the evidence is `observed`, or `unobservable: ` with why",
            },
            Expected {
                path: "crates/atomos-config/data/program-controls.tab",
                line: 5,
                says: "a control row has 4 fields",
            },
        ]),
    },
    Breaker {
        name: "attempts of a kind the rule does not know",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive aaaa\n\
                 release debian/dists/trixie/InRelease 1\n\
                 index main/binary-amd64/Packages bbbb 1\n\
                 run\tr1\t-\taaaa\t6.0\t1\t-\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n\
                 lvm2\t2.03\tlvm2.service\tattempt\tmapper DM_DEV_CREATE\tr1\n\
                 lvm2\t2.03\tlvm2-monitor.service\tattempt\tmapper DM_DEV_CREATE\tr1\n",
            ),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 6,
            says: "2 attempt(s) from here of the kind `mapper`, which the rule does not know",
        }]),
    },
    Breaker {
        name: "a header of a stray line, rows of no run and of five fields, run lines of four \
               fields and of an id alone, a run named twice with either line malformed, and a \
               run gone",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive aaaa\n\
                 release debian/dists/trixie/InRelease 1\n\
                 index main/binary-amd64/Packages bbbb 1\n\
                 run\tr1\t-\taaaa\t6.0\t1\t-\n\
                 run\tr1\t-\taaaa\t6.0\t1\t-\n\
                 run\tr0\t-\teeee\t6.0\t1\t-\n\
                 run\tr2\t-\taaaa\n\
                 run\tr3\n\
                 run\tr4\t-\teeee\n\
                 run\tr5\t-\n\
                 run\tr5\t-\taaaa\t6.0\t1\t-\n\
                 chrony\t4.6\tchrony.service\toutcome\trunning\tr1\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n\
                 chrony\t4.6\tchrony.service\toutcome\trunning\tr9\n\
                 chrony\t4.6\tchrony.service\toutcome\trunning\n\
                 chrony\t4.6\tchrony.service\toutcome\tstopped\tr9\n\
                 chrony\t4.6\tchrony.service\toutcome\tstopped\tr2\n\
                 chrony\t4.6\tchrony.service\toutcome\tstopped\tr3\n",
            ),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 5,
                says: "names the run r1 twice",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 7,
                says: "a run line has 7 fields",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 8,
                says: "a run line has 7 fields",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 9,
                says: "a run line has 7 fields",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 10,
                says: "a run line has 7 fields",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 11,
                says: "names the run r5 twice",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 12,
                says: "in the header, a line is a comment, a state line or a run line",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 15,
                says: "a row has 6 fields",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 14,
                says: "2 row(s) from here name the run r9, which no run line of the table names",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 6,
                says: "the run r0 measured no row and is not of the table's archive state",
            },
        ]),
    },
    Breaker {
        name: "runs of an older measurement than their generator's",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive aaaa\n\
                 release debian/dists/trixie/InRelease 1\n\
                 index main/binary-amd64/Packages bbbb 1\n\
                 run\tr1\t-\taaaa\t6.0\t1\t-\n\
                 run\tr9\t-\taaaa\t6.0\t0\t-\n\
                 run\tr0\t-\taaaa\t6.0\t0\t-\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n\
                 chrony\t4.6\tchrony.service\toutcome\trunning\tr0\n\
                 iwd\t3.6\tiwd.service\toutcome\trunning\tr1\n\
                 nsd\t4.12\tnsd.service\toutcome\trunning\tr9\n",
            ),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 5,
            says: "2 run(s) from here are of another measurement than the 1",
        }]),
    },
    Breaker {
        name: "a table beside a generator that says no measurement",
        files: &[
            (GENERATOR, "SETTLE = 6.0\n"),
            (TABLE, QUIET),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.py",
            line: 0,
            says: "says no `MEASUREMENT = <n>` line",
        }]),
    },
    Breaker {
        name: "a table beside a generator whose measurement is no number",
        files: &[
            (GENERATOR, "MEASUREMENT = one\n"),
            (TABLE, QUIET),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.py",
            line: 0,
            says: "says no `MEASUREMENT = <n>` line",
        }]),
    },
    Breaker {
        name: "a table with no generator beside it",
        files: &[(TABLE, QUIET), (CONTROLS, ""), (LOCK, LOCKED)],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 0,
            says: "has no crates/atomos-config/data/program-behaviour.py beside it",
        }]),
    },
    Breaker {
        name: "fields of a run line and of rows that no generator writes",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive aaaa\n\
                 release debian/dists/trixie/InRelease 1\n\
                 index main/binary-amd64/Packages bbbb 1\n\
                 run\tr1\t-\taaaa\t6.0\t1\t-\n\
                 run\tr\\x4\t-\taaaa\t6.0\t1\t-\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n\
                 chrony\t4.6\tchrony.service\toutcome\trunning\tr1\n\
                 chrony\t4.6\tchr\\qony.service\toutcome\trunning\tr1\n\
                 chrony\t4.6\tchrony.service\toutcome\tl\u{e4}uft\tr1\n\
                 chrony\t4.\\xff\tchrony.service\toutcome\trunning\tr1\n",
            ),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 5,
                says: "a field holds a backslash that begins no escape the table writes",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 8,
                says: "a field holds a backslash that begins no escape the table writes",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 9,
                says: "a field holds a raw byte 0xc3 where the table escapes it",
            },
            Expected {
                path: "crates/atomos-config/data/program-behaviour.tab",
                line: 10,
                says: "a field holds escapes that make no UTF-8",
            },
        ]),
    },
    Breaker {
        name: "a table without its columns line",
        files: &[
            (GENERATOR, MEASURER),
            (TABLE, "archive aaaa\n"),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
        expects: Cases::of(&[Expected {
            path: "crates/atomos-config/data/program-behaviour.tab",
            line: 0,
            says: "has no columns line",
        }]),
    },
];

/// The rule's passers.
const PASSERS: &[Case] = &[
    Case {
        name: "the lock's state, every attempt with its row, an unobservable row without one",
        files: &[
            (GENERATOR, MEASURER),
            (TABLE, MEASURED),
            (CONTROLS, WRITTEN),
            (LOCK, LOCKED),
        ],
        links: &[],
    },
    Case {
        name: "an older run that still measures a row",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive aaaa\n\
                 release debian/dists/trixie/InRelease 1\n\
                 index main/binary-amd64/Packages bbbb 1\n\
                 run\tr0\t-\teeee\t6.0\t1\t-\n\
                 run\tr1\t-\taaaa\t6.0\t1\t-\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n\
                 chrony\t4.6\tchrony.service\toutcome\trunning\tr0\n",
            ),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
    },
    Case {
        name: "a control of a program whose name the table escapes",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive aaaa\n\
                 release debian/dists/trixie/InRelease 1\n\
                 index main/binary-amd64/Packages bbbb 1\n\
                 run\tr1\t-\taaaa\t6.0\t1\t-\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n\
                 fixture\t1.0\tfixture@a\\\\x2db.service\tattempt\tclock clock_adjtime EPERM\tr1\n",
            ),
            (
                CONTROLS,
                "fixture\tfixture@a\\x2db.service\tclock\tobserved\n",
            ),
            (LOCK, LOCKED),
        ],
        links: &[],
    },
    Case {
        name: "a supplicant's control on a wired and on a wireless interface, each written by hand",
        files: &[
            (GENERATOR, MEASURER),
            (
                TABLE,
                "archive aaaa\n\
                 release debian/dists/trixie/InRelease 1\n\
                 index main/binary-amd64/Packages bbbb 1\n\
                 run\tr1\t-\taaaa\t6.0\t1\t-\n\
                 # package\tversion\tprogram\tfact\tvalue\trun\n\
                 wpasupplicant\t2.10\twpa_supplicant-wired@.service\toutcome\tnot-started\tr1\n\
                 wpasupplicant\t2.10\twpa_supplicant@.service\toutcome\tnot-started\tr1\n",
            ),
            (
                CONTROLS,
                "wpasupplicant\twpa_supplicant-wired@.service\twired-supplicant@\tunobservable: 802.1X \
                 on a wired port\n\
                 wpasupplicant\twpa_supplicant@.service\twireless-supplicant@\tunobservable: nl80211\n",
            ),
            (LOCK, LOCKED),
        ],
        links: &[],
    },
    Case {
        name: "a generator whose measurement a comment follows",
        files: &[
            (
                GENERATOR,
                "MEASUREMENT = 1  # raised for the clock's attempts\n",
            ),
            (TABLE, QUIET),
            (CONTROLS, ""),
            (LOCK, LOCKED),
        ],
        links: &[],
    },
    Case {
        name: "a lock and no catalogue",
        files: &[(GENERATOR, MEASURER), (LOCK, LOCKED)],
        links: &[],
    },
];

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use proptest::prelude::*;

    use super::{BREAKERS, CONTROLS, ESCAPES, GENERATOR, LOCK, RULE, TABLE, unescaped};
    use crate::Tree;

    /// What the rule says of the breaker named `name`, a line a finding.
    fn said(name: &str) -> Vec<String> {
        let case = BREAKERS
            .iter()
            .find(|case| case.name == name)
            .expect("a breaker of that name");
        let mut said: Vec<String> = (RULE.check)(&case.tree())
            .iter()
            .map(ToString::to_string)
            .collect();
        said.sort();
        said
    }

    // Requirement (roadmap M3.165 point 5): the table and
    // the lock name one archive state, line for line. Technique:
    // equivalence partitioning -- another archive line, the same archive
    // line with a release file more. Oracle: the finding's place and
    // words, written out.
    #[test]
    fn a_table_of_another_state_is_found_where_it_departs() {
        assert_eq!(
            said("a table of another archive state than the lock's"),
            [format!(
                "{TABLE}:1:0: is of the archive state ffff, and {LOCK} pins aaaa: generate it again \
                 on a build VM after the lock's raise (docs/build/program-behaviour.md) (C-BEHAVIOUR-1)"
            )]
        );
        assert_eq!(
            said("a table of the lock's archive with a release file more"),
            [format!(
                "{TABLE}:4:0: names {LOCK}'s archive state in other lines than the lock's from \
                 here: generate it again on a build VM after the lock's raise \
                 (docs/build/program-behaviour.md) (C-BEHAVIOUR-1)"
            )]
        );
    }

    // Requirement (roadmap M3.165 point 5, held both ways as roadmap M3.165
    // says beyond the decision): an attempt with no row fails, a row said
    // observed with no attempt fails, a row said unobservable with its
    // attempt observed fails, a row of a program the table does not hold
    // fails. Technique: decision table over the four. Oracle: the findings,
    // written out.
    #[test]
    fn the_controls_are_held_both_ways() {
        assert_eq!(
            said("an attempt with no control row"),
            [format!(
                "{TABLE}:7:0: chrony chrony.service attempted what takes control:clock, and {CONTROLS} \
                 has no row for it: after review, write `chrony chrony.service clock observed`, \
                 tab-separated (C-BEHAVIOUR-1)"
            )]
        );
        assert_eq!(
            said("a control row said observed whose attempt the table does not hold"),
            [format!(
                "{CONTROLS}:2:0: says chrony chrony.service takes control:clock as observed, and the \
                 table holds no such attempt (C-BEHAVIOUR-1)"
            )]
        );
        assert_eq!(
            said("a control row said unobservable whose attempt the table holds"),
            [format!(
                "{CONTROLS}:1:0: says chrony chrony.service takes control:clock unobservably, and the \
                 table holds its attempt: say `observed` (C-BEHAVIOUR-1)"
            )]
        );
        assert_eq!(
            said("a control row of a program the table does not hold"),
            [format!(
                "{CONTROLS}:2:0: names chrony chronyd.service, of which the table holds no row: a \
                 name mistyped, or a program no longer selected (C-BEHAVIOUR-1)"
            )]
        );
    }

    // Requirement (the coordinator's decision on the review of 2026-12-22,
    // finding 2): every run of the table is of the measurement its
    // generator says, so that rows kept from an older generator do not pass
    // for what it measures now. Technique: equivalence partitioning -- a
    // run of an older measurement beside one of the generator's, and a
    // generator that says none. Oracle: the findings, written out; the run
    // of the generator's measurement is none of them.
    #[test]
    fn every_run_is_of_its_generator_s_measurement() {
        // Two runs of an older one are one cause, said once, at the first.
        assert_eq!(
            said("runs of an older measurement than their generator's"),
            [format!(
                "{TABLE}:5:0: 2 run(s) from here are of another measurement than the 1 \
                 {GENERATOR} measures, the first, r9, of 0: their rows are measured again by a \
                 generation on a build VM (docs/build/program-behaviour.md) (C-BEHAVIOUR-1)"
            )]
        );
        for name in [
            "a table beside a generator that says no measurement",
            "a table beside a generator whose measurement is no number",
        ] {
            assert_eq!(
                said(name),
                [format!(
                    "{GENERATOR}:0:0: says no `MEASUREMENT = <n>` line, its digits, of which the \
                     table's runs are: the generator beside the table says what it measures (C-BEHAVIOUR-1)"
                )],
                "{name}"
            );
        }
        assert_eq!(
            said("a table with no generator beside it"),
            [format!(
                "{TABLE}:0:0: has no {GENERATOR} beside it (C-BEHAVIOUR-1)"
            )]
        );
    }

    // Requirement (review of 2026-12-22, finding 4): the rule reads the
    // table's fields as the generator's `unescaped` defines them, and
    // refuses what no generator writes. Technique: equivalence
    // partitioning over each escape and each fault, with the boundaries of
    // printable ASCII. Oracle: the generator's `escaped` and `unescaped`
    // (program-behaviour.py), written out.
    #[test]
    fn a_field_is_read_as_the_generator_escapes_it() {
        let raw =
            |byte: &str| format!("a field holds a raw byte {byte} where the table escapes it");
        // What the rule makes of a field on the line 7: its text, and its
        // findings.
        let read = |field: &str| -> (Option<String>, Vec<String>) {
            let mut found = Vec::new();
            let text = unescaped(field, 7, &mut found).map(Cow::into_owned);
            (text, found.iter().map(ToString::to_string).collect())
        };
        for (field, expected) in [
            ("chrony.service", Ok("chrony.service")),
            (" ~", Ok(" ~")),
            ("a\\\\x2db", Ok("a\\x2db")),
            ("a\\tb\\n", Ok("a\tb\n")),
            ("\\x2d\\xc3\\xa4", Ok("-\u{e4}")),
            (
                "\\xff",
                Err("a field holds escapes that make no UTF-8".to_owned()),
            ),
            ("\\xAB", Err(ESCAPES.to_owned())),
            ("\\xg0", Err(ESCAPES.to_owned())),
            ("\\x4", Err(ESCAPES.to_owned())),
            ("\\q", Err(ESCAPES.to_owned())),
            ("a\\", Err(ESCAPES.to_owned())),
            ("\u{e4}", Err(raw("0xc3"))),
            ("\u{7f}", Err(raw("0x7f"))),
            ("\u{1f}", Err(raw("0x1f"))),
        ] {
            let said = match expected {
                Ok(text) => (Some(text.to_owned()), Vec::new()),
                Err(why) => (None, vec![format!("{TABLE}:7:0: {why} (C-BEHAVIOUR-1)")]),
            };
            assert_eq!(read(field), said, "{field:?}");
        }
        assert!(matches!(
            unescaped("chrony.service", 7, &mut Vec::new()),
            Some(Cow::Borrowed(_))
        ));
    }

    // Requirement (roadmap M3.165 point 5, and one finding a cause): a
    // malformed file is reported, at its line, and what a malformed line
    // would make of the lines after it is not reported again. Technique:
    // error guessing over each malformation. Oracle: one finding a
    // malformation, at its line.
    #[test]
    fn each_malformed_line_is_a_finding_of_its_own() {
        let lines = |name: &str| -> Vec<String> {
            said(name)
                .iter()
                .map(|finding| finding.split(": ").next().unwrap_or_default().to_owned())
                .collect()
        };
        assert_eq!(
            lines("a control row of no control, of no reason, of four fields and twice"),
            [2, 3, 4, 5].map(|line| format!("{CONTROLS}:{line}:0"))
        );
        let stray = "a header of a stray line, rows of no run and of five fields, run lines of \
                     four fields and of an id alone, a run named twice with either line \
                     malformed, and a run gone";
        // One finding a line: a malformed run line of no rows (line 9) is
        // not judged gone as well, for its state is not read.
        assert_eq!(
            lines(stray),
            [10, 11, 12, 14, 15, 5, 6, 7, 8, 9].map(|line| format!("{TABLE}:{line}:0"))
        );
        // The run no line names is one finding for its two rows, and the
        // rows of the runs whose lines are malformed -- of four fields, and
        // of the run's id alone -- are none.
        assert!(said(stray).contains(&format!(
            "{TABLE}:14:0: 2 row(s) from here name the run r9, which no run line of the table \
             names (C-BEHAVIOUR-1)"
        )));
        let malformed = "a run line has 7 fields: run, id, date, archive state, settle seconds, \
                         measurement, generator (C-BEHAVIOUR-1)";
        for line in [7, 8, 9, 10] {
            assert!(said(stray).contains(&format!("{TABLE}:{line}:0: {malformed}")));
        }
        // An id named twice is said at its second line, whichever of the
        // two is malformed; the gone run at its own.
        for (line, id) in [(5, "r1"), (11, "r5")] {
            assert!(said(stray).contains(&format!(
                "{TABLE}:{line}:0: names the run {id} twice (C-BEHAVIOUR-1)"
            )));
        }
        assert!(said(stray).contains(&format!(
            "{TABLE}:6:0: the run r0 measured no row and is not of the table's archive state (C-BEHAVIOUR-1)"
        )));
        assert_eq!(
            said("attempts of a kind the rule does not know"),
            [format!(
                "{TABLE}:6:0: 2 attempt(s) from here of the kind `mapper`, which the rule does not \
                 know: name the control it takes in atomos-conformance's catalogue rule, or that \
                 it takes none (C-BEHAVIOUR-1)"
            )]
        );
        assert_eq!(
            said("a table without its columns line"),
            [format!(
                "{TABLE}:0:0: has no columns line, `# package\tversion\tprogram\tfact\tvalue\trun`, \
                 between its header and its rows (C-BEHAVIOUR-1)"
            )]
        );
        assert_eq!(
            said("fields of a run line and of rows that no generator writes"),
            [
                format!("{TABLE}:10:0: a field holds escapes that make no UTF-8 (C-BEHAVIOUR-1)"),
                format!("{TABLE}:5:0: {ESCAPES} (C-BEHAVIOUR-1)"),
                format!("{TABLE}:8:0: {ESCAPES} (C-BEHAVIOUR-1)"),
                format!(
                    "{TABLE}:9:0: a field holds a raw byte 0xc3 where the table escapes it (C-BEHAVIOUR-1)"
                ),
            ]
        );
        let mut tree = Tree::new();
        tree.insert(TABLE, b"archive \xff\n".as_slice());
        tree.insert(CONTROLS, "");
        tree.insert(LOCK, b"\xfe".as_slice());
        assert_eq!(
            (RULE.check)(&tree)
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                format!("{TABLE}:0:0: is no UTF-8 text (C-BEHAVIOUR-1)"),
                format!("{LOCK}:0:0: is no UTF-8 text (C-BEHAVIOUR-1)"),
            ]
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // Requirement (decision 0200): a rule answers any tree with
        // findings, never a panic. Technique: property-based testing over
        // arbitrary text in the four files. Oracle: every finding is in
        // one of them.
        #[test]
        fn any_catalogue_is_read_without_a_panic(
            header in "((archive a|release r 1|index i a 1|run\t[a-z\t]{0,12}|[a-z\t ]{0,24}|#.*)\n){0,6}",
            columns in proptest::bool::ANY,
            rows in "([a-z\t ]{0,30}\n){0,6}",
            controls in "([a-z@:\t ]{0,30}\n){0,4}",
            lock in "(archive a\n)?(release r 1\n)?(index i a 1\n)?",
            generator in "(MEASUREMENT = [0-9]\n)?",
        ) {
            let columns = if columns { "# package\tversion\tprogram\tfact\tvalue\trun\n" } else { "" };
            let mut tree = Tree::new();
            tree.insert(TABLE, format!("{header}{columns}{rows}"));
            tree.insert(CONTROLS, controls);
            tree.insert(LOCK, lock);
            tree.insert(GENERATOR, generator);
            for finding in (RULE.check)(&tree) {
                prop_assert!([TABLE, CONTROLS, LOCK, GENERATOR].contains(&finding.path.as_str()));
            }
        }
    }
}
