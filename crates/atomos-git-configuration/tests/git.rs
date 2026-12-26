// SPDX-License-Identifier: Apache-2.0

//! The reader held to Git itself: every configuration of the partitions and
//! generated ones read by Git 2.47, Debian's, pinned, and by the reader, each assignment and
//! each refusal's line compared, and the values atomos writes read back by
//! `git config`. Oracle tests (CONTRIBUTING 5d rule 33): the mechanism
//! stage runs them, with `--ignored`.

use std::path::Path;

use atomos_git_configuration::{Configuration, quoted, truth};
use proptest::prelude::*;

/// A directory of the test's own (5d rule 31).
fn directory() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-git-configuration-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// Debian's Git, pinned with the other oracles' packages and laid over the
/// machine's in namespaces of the test's own (decision 0077), as a command
/// its arguments are added to: nothing of it is installed where the tests
/// run. The machine's `/usr` is the overlay's lowest layer, so Git is looked
/// for in the environment itself first -- a pin that is missing fails here
/// rather than being masked by a Git the machine happens to have. It runs
/// through within its category's bound, the namespaces' first process
/// ended with it.
fn pinned_git() -> atomos_testkit::run::Command {
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
        atomos_testkit::oracle::laid_over()
    );
    // Named, and a directory with its usr: laid_over has seen to both.
    let environment = std::path::PathBuf::from(
        std::env::var_os(atomos_testkit::oracle::ENVIRONMENT).unwrap_or_default(),
    );
    assert!(
        environment.join("usr/bin/git").is_file(),
        "/usr/bin/git is not in the pinned environment {}: name its package in \
        ci/oracles/packages, and run `cargo xtask oracles pin`",
        environment.display()
    );
    let bound = atomos_testkit::timeout::Timeout::Start
        .duration()
        .as_secs()
        .to_string();
    let mut command = atomos_testkit::run::command("unshare");
    command.args([
        "--user",
        "--map-root-user",
        "--mount",
        "--net",
        "--pid",
        "--fork",
        "--kill-child",
        "--mount-proc",
        "timeout",
        &bound,
        "sh",
        "-c",
        &script,
        "oracle",
        "/usr/bin/git",
    ]);
    command
}

/// `git config --file <file> <arguments>`, kept from every configuration
/// but the file: whether it succeeded, what it wrote and what it said.
fn git(at: &Path, text: &str, arguments: &[&str]) -> (bool, Vec<u8>, String) {
    let file = at.join("config");
    std::fs::write(&file, text).expect("written");
    let out = pinned_git()
        .arg("config")
        .arg("--file")
        .arg(&file)
        .args(arguments)
        .current_dir(at)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", at.join("global"))
        .env("HOME", at)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("unshare runs: util-linux's, which every Debian machine has");
    (
        out.status.success(),
        out.stdout,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// What Git reads in `text`: each assignment as `--list -z` names it, its
/// full name and its value -- or the line of its refusal.
fn git_read(at: &Path, text: &str) -> Result<Vec<(String, Option<String>)>, usize> {
    let (succeeded, listed, said) = git(at, text, &["--list", "-z"]);
    if !succeeded {
        let line = said
            .split("bad config line ")
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .and_then(|line| line.parse().ok())
            .unwrap_or_else(|| panic!("Git refused {text:?} saying {said}"));
        return Err(line);
    }
    let listed = String::from_utf8(listed).expect("UTF-8");
    Ok(listed
        .split_terminator('\0')
        .map(|entry| match entry.split_once('\n') {
            Some((name, value)) => (name.to_owned(), Some(value.to_owned())),
            None => (entry.to_owned(), None),
        })
        .collect())
}

/// What the reader reads in `text`, in Git's terms.
fn reader_read(text: &str) -> Result<Vec<(String, Option<String>)>, usize> {
    Configuration::read(text)
        .map(|configuration| {
            configuration
                .assignments()
                .iter()
                .map(|assignment| {
                    let mut name = assignment.section.clone();
                    if let Some(subsection) = &assignment.subsection {
                        name.push('.');
                        name.push_str(subsection);
                    }
                    if !name.is_empty() || assignment.subsection.is_some() {
                        name.push('.');
                    }
                    name.push_str(&assignment.key);
                    (name, assignment.value.clone())
                })
                .collect()
        })
        .map_err(|error| error.line)
}

/// The texts of the partitions: each construct of the grammar, read and
/// refused.
const TEXTS: &[&str] = &[
    "[core]\n\tbare = false\n",
    "[Core]\n\tBare = x\n",
    "[Remote.Origin]\nurl = x\n",
    "[Remote \"Origin\"]\nurl = x\n",
    "[a \t  \"q\\\"b\\\\c\\td ]#;\"]\nk = 1\n",
    "[a.B \"c\"]\nk = 1\n",
    "[ \"x\"]\nk = 1\n[a \"\"]\nl = 2\n",
    "[core] bare = true\n[x]k=1[y]\n",
    "[a-1]\n[b][c]\nk\n",
    "[s]\nk\n",
    "[s]\nk",
    "[s]\nk \t\n",
    "[s]\nk =\n",
    "[s]\nk = \"\"\n",
    "[s]\nk   =   v  \t\n",
    "[s]\nk = a b\t c\n",
    "[s]\nk = \"  x  \"  \n",
    "[s]\nk = a\"  \"b\n",
    "[s]\nk = a \" \" \n",
    "[s]\nk = \\\\\\\"\\n\\t\\b\n",
    "[s]\nk = a\\\n  b\n",
    "[s]\nk = a \\\n\n",
    "[s]\nk = a\\",
    "[s]\nk = a\\\r\nb\n",
    "[s]\nk = a # c\n",
    "[s]\nk = a ; c\n",
    "[s]\nk = \"a # b ; c\"\n",
    "[s]\nk = a\rb\n",
    "[s]\nk = a\r\n",
    "[s]\nk = gr\u{fc}n \u{1f511}\n",
    "\u{feff}[a]\r\nKey-2 = v\r\n",
    "",
    "# a\n; b\n\n  \t\r\n[a] # c\n# k = 1\nk = 2 ; d\n",
    "[a]\nk = 1\\\n2\r\n\n  l\n[b] m = 3",
    "[a",
    "[a\n",
    "[a\nk = 1\n",
    "[a b]\n",
    "[a \"b]\n",
    "[a \"b\\\n\"]\n",
    "[a \"b",
    "[a \"b\"x]\n",
    "[a \"b\"\n",
    "[]\n",
    "[a!]\n",
    "[a]\n1k = v\n",
    "[a]\n-k = v\n",
    "[a]\n\u{fc} = v\n",
    "\u{feff}\u{feff}[a]\n",
    "[a]\nk x\n",
    "[a]\nk.l = v\n",
    "[a]\nk # c\n",
    "[a]\nk = \"v\n",
    "[a]\nk = \"v",
    "[a]\nk = \\x\n",
    "[a]\nk = \\\rx\n",
];

/// Every text of the partitions read by Git 2.47 and by the reader. The
/// technique is a differential test over the partitions of
/// `tests/reading.rs`; the oracle `git config --list -z`, kept from every
/// configuration but the file's, and the line of its refusal.
#[test]
#[ignore = "an oracle: needs the pinned Git, and unshare, and the mechanism stage runs it"]
fn git_reads_every_partition_as_the_reader_does() {
    let at = directory();
    let mut failures = Vec::new();
    for text in TEXTS {
        let (git, read) = (git_read(at.path(), text), reader_read(text));
        if git != read {
            failures.push(format!("{text:?}: Git {git:?}, the reader {read:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "{} texts differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// A key's path written as `atomos admin init --sign-commits` writes it,
/// read back by `git config --get user.signingKey`. The technique is a
/// partition over the characters a path may hold that the grammar reads
/// otherwise; the oracle Git's own reading, and the reader's.
#[test]
#[ignore = "an oracle: needs the pinned Git, and unshare, and the mechanism stage runs it"]
fn git_reads_a_quoted_key_path_as_the_reader_does() {
    let at = directory();
    for path in [
        "/home/a/.ssh/id_atomos",
        "/home/a b/.ssh/id atomos",
        "/home/a/#keys/id;atomos",
        "/home/a/back\\slash/id",
        "/home/a/\"quoted\"/id",
        " /leading and trailing/ ",
        "/home/j\u{f6}rg/\u{1f511}/id",
        "/home/a/tab\there/line\nfeed/back\u{8}space/cr\r",
        "\\",
    ] {
        let text = format!(
            "[user]\n\tsigningKey = {}\n",
            quoted(path).expect("quotable")
        );
        let (succeeded, got, said) = git(at.path(), &text, &["-z", "--get", "user.signingKey"]);
        assert!(succeeded, "{text:?}: {said}");
        assert_eq!(got, format!("{path}\0").into_bytes(), "{text:?}");
        let read = Configuration::read(&text).expect("reads");
        assert_eq!(
            read.last("user.signingKey")
                .and_then(|assignment| assignment.value.as_deref()),
            Some(path)
        );
    }
}

/// Every truth value of the partition taken by Git 2.47 and by the reader.
/// The technique is a differential test over the partition of
/// `tests/reading.rs`; the oracle `git config --type=bool --get`, which
/// refuses what it takes for no truth value.
#[test]
#[ignore = "an oracle: needs the pinned Git, and unshare, and the mechanism stage runs it"]
fn git_takes_every_truth_value_as_the_reader_does() {
    let at = directory();
    for line in [
        "k",
        "k =",
        "k = true",
        "k = TRUE",
        "k = Yes",
        "k = on",
        "k = false",
        "k = No",
        "k = OFF",
        "k = 1",
        "k = 0",
        "k = -1",
        "k = 0x0",
        "k = 010",
        "k = 2k",
        "k = 0g",
        "k = \" 1\"",
        "k = \" yes\"",
        "k = maybe",
        "k = 2147483648",
        "k = \"1 \"",
        "k = 08",
        "k = 0x",
        "k = -2147483648",
        "k = 1G",
        "k = 2g",
    ] {
        let text = format!("[s]\n{line}\n");
        let (succeeded, got, _) = git(at.path(), &text, &["--type=bool", "--get", "s.k"]);
        let git = succeeded.then(|| got == b"true\n");
        let value = Configuration::read(&text).expect("reads");
        let value = value.last("s.k").expect("assigned").value.as_deref();
        assert_eq!(truth(value), git, "{line:?}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::with_cases(
        2048,
        "Each case runs Git once, a few milliseconds: a count of its own, not the tier's, \
         keeps the oracle's run within seconds and reaches far into the grammar's \
         combinations."
    ))]

    /// Texts of the grammar's own pieces, read by Git 2.47 and by the
    /// reader. The technique is a differential, property-based test; the
    /// oracle `git config --list -z`, kept from every configuration but
    /// the file's, and the line of its refusal.
    #[test]
    #[ignore = "an oracle: needs the pinned Git, and unshare, and the mechanism stage runs it"]
    fn git_reads_generated_texts_as_the_reader_does(
        pieces in prop::collection::vec(
            prop::sample::select(vec![
                "[", "]", "[a]", "[A.b]", "[a \"", "\"", "\\", "\\n", "\\x", "#", ";", "=",
                " ", "\t", "\n", "\r", "\r\n", "k", "K-2", ".", "1", "v", "\u{fc}", "\u{feff}",
            ]),
            0..24,
        ),
    ) {
        let text: String = pieces.concat();
        let at = directory();
        prop_assert_eq!(reader_read(&text), git_read(at.path(), &text), "{:?}", text);
    }
}
