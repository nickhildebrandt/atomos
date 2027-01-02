// SPDX-License-Identifier: Apache-2.0

//! A machine held by more than one finding of its file, acknowledged by the
//! one block its refusal prints, pasted as printed -- the refusal held to
//! its golden copy under tests/golden/acknowledging -- and two machines
//! held at one line of the project's file, answered by the one block the
//! run says of that file: a seam of its own.

use super::{as_golden, atomos, directory, one};

/// A server the internet reaches: its pages an ordinary public service, and
/// its web console, on 9090, an administration interface wherever it
/// listens -- the case of clarity round 29 (A29-12), whose three findings
/// were each printed a block of their own, and pasted as printed wrote
/// `acknowledge:` three times.
const WEB: &str = "networks:\n  - network: wan\n    socket: pci-0000:00:10.0\n    tagged: \
                   false\nservices:\n  - name: pages\n    package: nginx\n    command: \
                   [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: [http, https, http3]\n    \
                   reachable_from: [wan]\n  - name: console\n    command: [/usr/bin/console, \
                   --listen, \"0.0.0.0:9090\"]\n    speaks: [administration/9090]\n    \
                   reachable_from: [wan]\n";

/// The reason each item of the block is pasted with.
const BECAUSE: &str = "the console is a honeypot nobody administers";

/// The block `said` prints to copy, its lines as written: from its
/// `acknowledge:` to the last line indented as far as it is.
fn block_to_copy(said: &str) -> String {
    let lines: Vec<&str> = said.lines().collect();
    let starts: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.trim() == "acknowledge:")
        .map(|(index, _)| index)
        .collect();
    let [start] = starts.as_slice() else {
        panic!("one block to copy:\n{said}");
    };
    let indent = lines[*start].len() - "acknowledge:".len();
    let pad = " ".repeat(indent);
    std::iter::once(lines[*start])
        .chain(
            lines[start + 1..]
                .iter()
                .copied()
                .take_while(|line| line.starts_with(&format!("{pad}  "))),
        )
        .flat_map(|line| [&line[indent..], "\n"])
        .collect()
}

/// Verifies: S-ACK-7 and decision 0154 as amended 2027-01-01 -- a run
/// prints one block for each file that holds findings, one item for each
/// finding, and the block pasted as printed, its reasons written, gives a
/// file `validate` accepts. Technique: state transition, end to end --
/// held, acknowledged. Oracle: the golden copy of the refusal, read when
/// blessed, and the exit and the acknowledged findings of the run after
/// the paste.
pub(super) fn a_file_held_by_three_findings_is_acknowledged_by_the_one_block_it_prints() {
    let goldens =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/acknowledging");
    let temporary = directory("acknowledging");
    let at = temporary.path();
    let file = one(at, "web", WEB);
    let held = atomos()
        .args(["validate", "web.atomos.yaml"])
        .current_dir(at)
        .output()
        .expect("it runs");
    atomos_testkit::golden::held(goldens.join("held.txt"), as_golden(at, &held));
    assert!(!held.status.success());
    let said = String::from_utf8_lossy(&held.stderr).into_owned();
    let copied = block_to_copy(&said);
    assert_eq!(
        copied.matches("- warning: ").count(),
        3,
        "an item for each of its three findings:\n{said}"
    );
    let written = std::fs::read_to_string(&file).expect("the machine's file");
    std::fs::write(
        &file,
        format!(
            "{written}{}",
            copied.replace(atomos_config::warnings::BECAUSE_PROPOSED, BECAUSE)
        ),
    )
    .expect("pasted");
    let acknowledged = atomos()
        .args(["validate", "web.atomos.yaml"])
        .current_dir(at)
        .output()
        .expect("it runs");
    let said = String::from_utf8_lossy(&acknowledged.stderr);
    assert!(acknowledged.status.success(), "{said}");
    assert_eq!(
        said.matches(&format!("] acknowledged: {BECAUSE}\n"))
            .count(),
        3,
        "each of the three acknowledged for the reason pasted:\n{said}"
    );
}

/// One block a refusal tells: the file it is said of, the line its items
/// go after or the lines it takes the place of, and the block as written.
#[derive(Debug)]
struct ToldBlock {
    /// The file, as the refusal names it.
    file: String,
    /// The line of the file's list its items go after, where it says one.
    after: Option<u64>,
    /// The lines of the file it takes the place of: items that answer no
    /// more, or a list written otherwise than one item a line.
    replaced: Vec<(u64, u64)>,
    /// The block, its lines as written.
    block: String,
}

/// The lines "line N" or "lines N to M" of `said` name, each.
fn lines_named(said: &str) -> Vec<(u64, u64)> {
    let words: Vec<&str> = said
        .split([' ', ',', ':'])
        .filter(|word| !word.is_empty())
        .collect();
    let number = |word: &str| word.parse::<u64>().ok();
    let mut named = Vec::new();
    for (at, word) in words.iter().enumerate() {
        match (*word, words.get(at + 1).copied().and_then(number)) {
            ("line", Some(line)) => named.push((line, line)),
            ("lines", Some(first)) => {
                let last = words.get(at + 3).copied().and_then(number).unwrap_or(first);
                named.push((first, last));
            }
            _ => {}
        }
    }
    named
}

/// Every block `said` tells to copy, each with where it goes.
fn told_blocks(said: &str) -> Vec<ToldBlock> {
    let lines: Vec<&str> = said.lines().collect();
    let mut told = Vec::new();
    let mut file = String::new();
    for (at, line) in lines.iter().enumerate() {
        if let Some(rest) = line.strip_prefix("error[finding-not-acknowledged]: ") {
            rest.split(": warning[")
                .next()
                .unwrap_or_default()
                .clone_into(&mut file);
        }
        let Some(placed) = line.strip_prefix("  = one block acknowledges ") else {
            continue;
        };
        let (after, replaced) = if placed.contains("in place of line") {
            // In place of a list written otherwise: the lines it names.
            (None, lines_named(placed))
        } else if let Some((list, renewed)) = placed
            .split_once("`acknowledge:` list of ")
            .map(|(_, list)| list.split_once(", in place of").unwrap_or((list, "")))
        {
            (
                lines_named(list).first().map(|(_, last)| *last),
                lines_named(renewed),
            )
        } else {
            (None, Vec::new())
        };
        let block: String = lines[at + 1..]
            .iter()
            .skip_while(|line| line.starts_with("  = "))
            .take_while(|line| line.starts_with("      "))
            .flat_map(|line| [&line["      ".len()..], "\n"])
            .collect();
        told.push(ToldBlock {
            file: file.clone(),
            after,
            replaced,
            block,
        });
    }
    told
}

/// Each block `said` tells, its placeholders replaced by `because` and
/// `expires`, pasted into its file in the project at `at` where it says.
fn pasted_where_told(at: &std::path::Path, said: &str, (because, expires): (&str, &str)) {
    for told in told_blocks(said) {
        let path = at.join(&told.file);
        let text = std::fs::read_to_string(&path).expect("the file told");
        let block = told
            .block
            .replace(atomos_config::warnings::BECAUSE_PROPOSED, because)
            .replace(atomos_config::warnings::EXPIRES_PROPOSED, expires);
        let mut written = String::new();
        let mut placed = told.after.is_none() && told.replaced.is_empty();
        for (number, line) in (1_u64..).zip(text.lines()) {
            let gone = told
                .replaced
                .iter()
                .any(|(first, last)| (*first..=*last).contains(&number));
            if gone && told.after.is_none() && !placed {
                written.push_str(&block);
                placed = true;
            }
            if !gone {
                written.push_str(line);
                written.push('\n');
            }
            if told.after == Some(number) {
                written.push_str(&block);
            }
        }
        if told.after.is_none() && told.replaced.is_empty() {
            written.push_str(&block);
        }
        std::fs::write(&path, written).expect("pasted");
    }
}

/// `atomos validate` of the whole project at `at`: whether it went
/// through, and what it said.
fn project_validated(at: &std::path::Path) -> (bool, String) {
    let out = atomos()
        .args(["validate"])
        .current_dir(at)
        .output()
        .expect("it runs");
    (
        out.status.success(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Verifies: S-ACK-7 end to end (the review of acknowledgeform, finding
/// 3) -- two machines held at one line of the project's file are answered
/// by the one block the run says of the project's file, one item for each
/// finding, and that block pasted as told, into a file without a list,
/// gives a project `validate` accepts; an item of it expired is renewed by
/// a block told to take its place in the list, which pasted as told is
/// accepted again. Technique: state transition, end to end -- held, every
/// block pasted, one item expired, renewed. Oracle: the exit of each run
/// and the findings it says acknowledged.
pub(super) fn two_machines_held_at_the_project_s_line_are_answered_by_its_one_block() {
    const OWN_FEED: &str = "the office stands on the building's own feed";
    let temporary = super::projects::office_project("one-block");
    let at = temporary.path();
    // A large project -- 300 people -- whose router and file server stand
    // at one site of one feed and one switch.
    let project = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    let grown: String = project
        .lines()
        .flat_map(|line| match line.split_once("people: ") {
            Some((indent, _)) => [indent, "people: 300\n"],
            None => [line, "\n"],
        })
        .collect();
    std::fs::write(at.join("atomos.project.yaml"), grown).expect("written");
    let files: String = std::fs::read_to_string(at.join("files.atomos.yaml"))
        .expect("written")
        .lines()
        .filter(|line| !line.starts_with("sleep: "))
        .flat_map(|line| [line, "\n"])
        .collect();
    std::fs::write(
        at.join("files.atomos.yaml"),
        format!(
            "{files}services:\n  - name: shares\n    command: [/usr/sbin/smbd, --foreground]\n    \
             speaks: [smb]\n    reachable_from: [lan]\n"
        ),
    )
    .expect("written");
    atomos_config::recommended::write(at).expect("its choices written");
    let (through, said) = project_validated(at);
    assert!(!through, "{said}");
    let project = told_blocks(&said)
        .into_iter()
        .find(|told| told.file == "./atomos.project.yaml")
        .unwrap_or_else(|| panic!("a block of the project's file:\n{said}"));
    for id in ["single-power-feed", "single-switch"] {
        assert_eq!(
            project.block.matches(&format!("- warning: {id}\n")).count(),
            1,
            "{id} once for both machines:\n{said}"
        );
    }
    pasted_where_told(at, &said, (OWN_FEED, "2099-12-31"));
    let (through, said) = project_validated(at);
    assert!(through, "{said}");
    assert!(
        said.contains(&format!(
            "warning[single-power-feed] acknowledged: {OWN_FEED}"
        )),
        "{said}"
    );
    // The project's item of single-power-feed given a last day that passed:
    // held again, renewed in its place.
    let written = std::fs::read_to_string(at.join("atomos.project.yaml")).expect("written");
    let mut expired = String::new();
    let mut in_the_item = false;
    for line in written.lines() {
        expired.push_str(line);
        expired.push('\n');
        if line.trim_start() == "- warning: single-power-feed" {
            in_the_item = true;
        }
        if in_the_item && line.trim_start().starts_with("because: ") {
            let indent = &line[..line.len() - line.trim_start().len()];
            expired.push_str(indent);
            expired.push_str("expires: 2020-01-31\n");
            in_the_item = false;
        }
    }
    std::fs::write(at.join("atomos.project.yaml"), expired).expect("written");
    let (through, said) = project_validated(at);
    assert!(!through, "{said}");
    assert!(said.contains("it expired on 2020-01-31"), "{said}");
    let renewal = told_blocks(&said)
        .into_iter()
        .find(|told| told.file == "./atomos.project.yaml")
        .unwrap_or_else(|| panic!("a block of the project's file:\n{said}"));
    assert!(
        renewal.after.is_some() && !renewal.replaced.is_empty(),
        "{renewal:?}\n{said}"
    );
    pasted_where_told(at, &said, (OWN_FEED, "2099-12-31"));
    let (through, said) = project_validated(at);
    assert!(through, "{said}");
}
