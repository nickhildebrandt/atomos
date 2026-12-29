// SPDX-License-Identifier: Apache-2.0

//! Each completion script run in the shell it is written for: bash, zsh
//! and fish (decision 0023's shells; a shipped script is tested in the
//! program that runs it). The shell is given the words a person typed as
//! it would split them and runs the script's function; its answerer -- a
//! function of the test's that writes down the words it was handed and
//! answers what the tree answers for them -- stands for `atomos
//! __complete`. What the shell offers is read back from the shell itself:
//! bash's `COMPREPLY`, the calls of zsh's `compadd`, fish's `complete -C`.
//!
//! bash is every machine's. zsh and fish are Debian's, pinned in
//! `ci/oracles/packages.lock` and laid over the machine's in namespaces of
//! the test's own (decision 0077): nothing of them is installed where the
//! tests run.

mod common;

use std::path::{Path, PathBuf};

use atomos_arguments::{Environment, Shell, answer, script};

use common::{PROGRAM, words};

/// `word` quoted for the shells ([`common::quoted`]).
fn in_quotes(word: &str) -> String {
    String::from_utf8_lossy(&common::quoted(word.as_bytes())).into_owned()
}

/// The answerer the scripts are written with: a function of the shell's.
const ANSWERER: &str = "answerer";

/// A place of the test's own: the directory the shell completes paths in,
/// with two files, and beside it the script, the answer and what the
/// answerer was handed.
struct Place {
    root: atomos_syscall_process::temporary::TemporaryDirectory,
}

impl Place {
    fn new(shell: Shell) -> Self {
        let root = atomos_syscall_process::temporary::TemporaryDirectory::for_test(option_env!(
            "CARGO_TARGET_TMPDIR"
        ))
        .expect("a directory of the test's own");
        let paths = root.path().join("paths");
        std::fs::create_dir(&paths).expect("the directory paths are completed in");
        for name in ["router.yaml", "routes"] {
            std::fs::write(paths.join(name), b"").expect("a file to complete");
        }
        std::fs::write(
            root.path().join("script"),
            script(shell, "atomos", ANSWERER),
        )
        .expect("the script");
        Self { root }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    /// `name`'s path, quoted for the shells.
    fn named(&self, name: &str) -> String {
        in_quotes(
            self.file(name)
                .to_str()
                .expect("a temporary directory's path is UTF-8"),
        )
    }

    /// The tree's answer for `handed`, where the answerer finds it.
    fn answers(&self, handed: &[&str]) {
        std::fs::write(
            self.file("answer"),
            answer(&PROGRAM, &words(handed), &Environment::default()).written(),
        )
        .expect("the answer");
    }

    /// The words the answerer was handed, one a line.
    fn handed(&self) -> Vec<String> {
        std::fs::read_to_string(self.file("handed"))
            .expect("the answerer was asked")
            .lines()
            .map(str::to_owned)
            .collect()
    }
}

/// `--` and `handed`: what the script hands its answerer.
fn handed(handed: &[&str]) -> Vec<String> {
    std::iter::once("--")
        .chain(handed.iter().copied())
        .map(str::to_owned)
        .collect()
}

/// What `output` says, where its program succeeded.
fn said(program: &str, output: &std::process::Output) -> String {
    assert!(
        output.status.success(),
        "{program}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// A line typed in bash, the words bash splits it into, the words the
/// script hands its answerer, and what bash offers.
type BashCase = (
    &'static str,
    &'static [&'static str],
    &'static [&'static str],
    &'static [&'static str],
);

/// Verifies: REQ-ARG-11. Technique: partition (a command word, an empty
/// word, a value after `=` -- the `=` a word of bash's own, the cursor
/// after it and after a space beyond it -- a long name's prefix, a path as
/// the next word and after `=`). Oracle: reference (GNU Bash, which runs
/// the script with the words and the line as its completion gives them).
#[test]
#[ignore = "an oracle: needs bash, and the mechanism stage runs it"]
fn bash_hands_the_words_whole_and_offers_what_the_tree_answers() {
    let place = Place::new(Shell::Bash);
    let cases: &[BashCase] = &[
        ("atomos in", &["atomos", "in"], &["in"], &["install"]),
        (
            "atomos -v ",
            &["atomos", "-v", ""],
            &["-v", ""],
            &["install", "admin", "run"],
        ),
        (
            "atomos install --format=j",
            &["atomos", "install", "--format", "=", "j"],
            &["install", "--format=j"],
            &["json", "javascript"],
        ),
        (
            "atomos install --format=",
            &["atomos", "install", "--format", "="],
            &["install", "--format="],
            &["text", "json", "javascript"],
        ),
        (
            "atomos install --format= ",
            &["atomos", "install", "--format", "=", ""],
            &["install", "--format=", ""],
            &[],
        ),
        (
            "atomos install --f",
            &["atomos", "install", "--f"],
            &["install", "--f"],
            &["--format="],
        ),
        (
            "atomos install --settings rou",
            &["atomos", "install", "--settings", "rou"],
            &["install", "--settings", "rou"],
            &["router.yaml", "routes"],
        ),
        (
            "atomos install --settings=rou",
            &["atomos", "install", "--settings", "=", "rou"],
            &["install", "--settings=rou"],
            &["router.yaml", "routes"],
        ),
    ];
    for (line, split, given, offered) in cases {
        place.answers(given);
        let program = format!(
            "{ANSWERER}() {{ printf '%s\\n' \"$@\" > {handed}; cat {answer}; }}\n\
             compopt() {{ :; }}\n\
             source {script}\n\
             COMP_LINE={line}\n\
             COMP_POINT={point}\n\
             COMP_WORDS=({words})\n\
             COMP_CWORD={current}\n\
             _atomos_complete\n\
             printf '%s\\n' \"${{COMPREPLY[@]}}\"\n",
            handed = place.named("handed"),
            answer = place.named("answer"),
            script = place.named("script"),
            line = in_quotes(line),
            point = line.len(),
            words = split
                .iter()
                .map(|word| in_quotes(word))
                .collect::<Vec<_>>()
                .join(" "),
            current = split.len() - 1,
        );
        let output = atomos_testkit::run::cleared("/usr/bin/bash")
            .args(["--norc", "--noprofile", "-c", &program])
            .current_dir(place.file("paths"))
            .output()
            .unwrap_or_else(|error| {
                panic!("bash cannot be started: {}", atomos_error::said(&error))
            });
        let reply = said("bash", &output);
        // Readline sorts what it shows; compgen lists a directory in the
        // order the file system keeps it.
        let mut reply: Vec<&str> = reply.lines().filter(|line| !line.is_empty()).collect();
        reply.sort_unstable();
        let mut offered = offered.to_vec();
        offered.sort_unstable();
        assert_eq!(place.handed(), handed(given), "{line:?}");
        assert_eq!(reply, offered, "{line:?}");
    }
}

/// `program` run with `arguments` in the pinned environment, laid over the
/// machine's in namespaces of the test's own, in `folder`.
fn pinned(program: &str, arguments: &[&str], folder: &Path) -> String {
    let laid = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin; {}; exec \"$@\"",
        atomos_testkit::oracle::laid_over()
    );
    let output = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--fork",
            "--kill-child",
            "sh",
            "-c",
            &laid,
            "oracle",
            program,
        ])
        .args(arguments)
        .current_dir(folder)
        .env("LC_ALL", "C.UTF-8")
        .env("HOME", folder)
        .output()
        .unwrap_or_else(|error| {
            panic!("unshare cannot be started: {}", atomos_error::said(&error))
        });
    said(program, &output)
}

/// Verifies: REQ-ARG-11. Technique: partition (a command word, a long
/// name's prefix, a value after `=`, a path after `=`). Oracle: reference
/// (Debian's zsh, which runs the script: `compadd`, `compset` and `_files`
/// stand in for the completion system's own, and say how they were called).
#[test]
#[ignore = "an oracle: needs zsh unshare, and the mechanism stage runs it"]
fn a_script_run_in_zsh_hands_the_words_and_offers_what_the_tree_answers() {
    let place = Place::new(Shell::Zsh);
    let cases: &[(&[&str], &[&str], &str)] = &[
        (
            &["atomos", "in"],
            &["in"],
            "compadd -- install\ncompadd -S  --\n",
        ),
        (
            &["atomos", "install", "--f"],
            &["install", "--f"],
            "compadd --\ncompadd -S  -- --format=\n",
        ),
        (
            &["atomos", "install", "--format=j"],
            &["install", "--format=j"],
            "compadd -- --format=json --format=javascript\ncompadd -S  --\n",
        ),
        (
            &["atomos", "install", "--settings=rou"],
            &["install", "--settings=rou"],
            "compset -P *=\nfiles\n",
        ),
    ];
    for (typed, given, offered) in cases {
        place.answers(given);
        let program = format!(
            "{ANSWERER}() {{ print -rl -- \"$@\" > {handed}; cat {answer}; }}\n\
             compdef() {{ :; }}\n\
             compadd() {{ print -r -- \"compadd $*\"; }}\n\
             compset() {{ print -r -- \"compset $*\"; }}\n\
             _files() {{ print -r -- files; }}\n\
             source {script}\n\
             words=({words})\n\
             CURRENT={current}\n\
             _atomos\n",
            handed = place.named("handed"),
            answer = place.named("answer"),
            script = place.named("script"),
            words = typed
                .iter()
                .map(|word| in_quotes(word))
                .collect::<Vec<_>>()
                .join(" "),
            current = typed.len(),
        );
        let reply = pinned(
            "/usr/bin/zsh",
            &["-f", "-c", &program],
            &place.file("paths"),
        );
        assert_eq!(place.handed(), handed(given), "{typed:?}");
        assert_eq!(reply, *offered, "{typed:?}");
    }
}

/// Verifies: REQ-ARG-11. Technique: partition (a command word, an empty
/// word after a flag that awaits its value, a value after `=`, a path as
/// the next word and after `=`). Oracle: reference (Debian's fish, whose
/// `complete -C` completes a command line as a person's Tab does, and
/// sorts what it offers).
#[test]
#[ignore = "an oracle: needs fish unshare, and the mechanism stage runs it"]
fn a_script_run_in_fish_hands_the_words_and_offers_what_the_tree_answers() {
    let place = Place::new(Shell::Fish);
    let cases: &[(&str, &[&str], &[&str])] = &[
        ("atomos in", &["in"], &["install"]),
        (
            "atomos install --format ",
            &["install", "--format", ""],
            &["javascript", "json", "text"],
        ),
        (
            "atomos install --format=j",
            &["install", "--format=j"],
            &["--format=javascript", "--format=json"],
        ),
        (
            "atomos install --settings rou",
            &["install", "--settings", "rou"],
            &["router.yaml", "routes"],
        ),
        (
            "atomos install --settings=rou",
            &["install", "--settings=rou"],
            &["--settings=router.yaml", "--settings=routes"],
        ),
    ];
    for (typed, given, offered) in cases {
        place.answers(given);
        let program = format!(
            "function {ANSWERER}; printf '%s\\n' $argv > {handed}; cat {answer}; end\n\
             source {script}\n\
             complete -C {typed}\n",
            handed = place.named("handed"),
            answer = place.named("answer"),
            script = place.named("script"),
            typed = in_quotes(typed),
        );
        let reply = pinned(
            "/usr/bin/fish",
            &["--no-config", "-c", &program],
            &place.file("paths"),
        );
        let reply: Vec<&str> = reply
            .lines()
            .map(|line| line.split('\t').next().unwrap_or_default())
            .collect();
        assert_eq!(place.handed(), handed(given), "{typed:?}");
        assert_eq!(reply, *offered, "{typed:?}");
    }
}

/// Verifies: REQ-ARG-11. Technique: partition (a word with an apostrophe,
/// the empty word). Oracle: specification (a word quoted for the shells
/// stands for itself).
#[test]
fn a_word_handed_to_a_shell_is_quoted_whole() {
    assert_eq!(in_quotes("it's"), "'it'\\''s'");
    assert_eq!(in_quotes(""), "''");
}
