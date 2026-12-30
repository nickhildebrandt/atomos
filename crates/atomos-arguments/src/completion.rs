// SPDX-License-Identifier: MIT OR Apache-2.0

//! Completion from the tree, by one protocol: the program that owns the
//! model is asked `PROGRAM __complete -- WORD... CURRENT` -- the words
//! after its name up to the cursor, the word being typed last -- and
//! answers what may stand there ([`answer`]). `__complete` is a hidden
//! command of the tree ([`COMPLETE`]), never a variable of the
//! environment, so that no command changes what it does under a variable;
//! a program with no free first word -- a GNU command -- is asked through
//! the multi-call executable entered by its own name
//! (`atomos-commands __complete cp -- ...`). Every shell's script is a few
//! lines that hand the words over and offer the answer ([`script`]), so
//! that one walk of one tree completes in every shell and a program's own
//! names -- machines, administrators -- come from its own state.
//!
//! The walk is the reader's: the same tables, read by the same scanner, so
//! that a word completes as the reader will take it -- an option awaiting
//! its argument is the scanner's refusal of a missing argument at the last
//! word.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;

use crate::grammar::{Argument, Arity, Command, Flag, Kind, Operand, Program, Scope, Value};
use crate::reader::{Environment, places, switches, table_of};
use crate::scan::{Item, Letter, Order, Refused, Scanner};

/// The hidden command that answers a shell: `__complete -- WORD...`.
pub static COMPLETE: Command = Command {
    shown: false,
    operands: &[Operand::new(
        Argument::new("WORD", Kind::Text),
        Arity::Any,
        "the words after the program's name, the word being typed last",
    )],
    ..Command::named(
        "__complete",
        "Answer a shell's completion of the words given",
    )
};

/// One word offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate {
    /// The word, whole: `--format=json`, not `json`.
    pub word: String,
    /// What it is, for the shells that show it.
    pub help: String,
}

/// What may stand at the cursor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    /// The words the tree offers.
    pub candidates: Vec<Candidate>,
    /// What the tree leaves to another.
    pub deferred: Deferred,
}

/// What the tree cannot list itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deferred {
    /// Nothing.
    Nothing,
    /// A path, which the shell completes.
    Path,
    /// One of the program's own names of this kind, which the program adds
    /// to the candidates before it writes the answer.
    Name(&'static str),
}

impl Answer {
    /// The answer as the protocol writes it: a first line, `paths` where
    /// the shell is to complete a path, else `words`; then each candidate
    /// on a line of its own, its help after a tab where it has one.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::from(if self.deferred == Deferred::Path {
            "paths\n"
        } else {
            "words\n"
        });
        for candidate in &self.candidates {
            text.push_str(&candidate.word);
            if !candidate.help.is_empty() {
                text.push('\t');
                text.push_str(&candidate.help);
            }
            text.push('\n');
        }
        text
    }
}

/// Where the cursor stands, after the words before it.
struct Place {
    command: &'static Command,
    table: Vec<&'static Flag>,
    /// The flag whose argument the word being typed is.
    awaiting: Option<&'static Flag>,
    /// Operands given so far to the command at the end.
    operands: usize,
    /// `--`, or the first operand of a command read in POSIX's order, has
    /// ended the options.
    operands_only: bool,
}

/// What may stand at the last of `words` -- the words after the program's
/// name up to the cursor, the word being typed last, empty where a new word
/// begins -- under `program`'s tree, in the order `environment` reads
/// them in (`POSIXLY_CORRECT`). Nothing where the words before are
/// refused.
#[must_use]
pub fn answer(program: &Program, words: &[OsString], environment: &Environment) -> Answer {
    let nothing = Answer {
        candidates: Vec::new(),
        deferred: Deferred::Nothing,
    };
    let Some((current, before)) = words.split_last() else {
        return nothing;
    };
    let Some(place) = place(program, before, environment) else {
        return nothing;
    };
    let typed = current.as_bytes();
    if let Some(flag) = place.awaiting {
        return of_argument(flag.argument(), typed, "");
    }
    if !place.operands_only && typed.first() == Some(&b'-') {
        return of_flag(&place.table, typed);
    }
    if !place.command.commands.is_empty() {
        return Answer {
            candidates: place
                .command
                .commands
                .iter()
                .filter(|beneath| beneath.shown && beneath.name.as_bytes().starts_with(typed))
                .map(|beneath| Candidate {
                    word: beneath.name.to_owned(),
                    help: beneath.summary.to_owned(),
                })
                .collect(),
            deferred: Deferred::Nothing,
        };
    }
    let declared = place.command.operands;
    let at = places(declared, place.operands + 1)
        .get(place.operands)
        .copied();
    of_argument(at.map(|at| &declared[at].argument), typed, "")
}

/// The words before the cursor read as the reader reads them, level by
/// level; `None` where they are refused or name no command.
fn place(program: &Program, before: &[OsString], environment: &Environment) -> Option<Place> {
    let mut path: Vec<&'static Command> = vec![program.root];
    let mut inherited: Vec<&'static Flag> = Vec::new();
    let mut rest = before;
    let mut sealed = false;
    loop {
        let command = path[path.len() - 1];
        let table = table_of(command, &inherited, path.len() == 1);
        let switches = switches(&table);
        if command.commands.is_empty() {
            let mut operands = 0;
            let order = command.order.under(environment.posixly_correct);
            let mut scanner = Scanner::new(&switches, rest, order);
            if sealed {
                operands = rest.len();
            } else {
                for item in scanner.by_ref() {
                    match item {
                        Ok(Item::Operand(_)) => operands += 1,
                        Ok(Item::Option { .. }) => {}
                        Err(refused) => {
                            return awaited(&table, &refused).map(|flag| Place {
                                command,
                                table: table.clone(),
                                awaiting: Some(flag),
                                operands,
                                operands_only: false,
                            });
                        }
                    }
                }
            }
            return Some(Place {
                command,
                awaiting: None,
                operands,
                operands_only: sealed || scanner.ended_options(),
                table,
            });
        }
        let mut scanner = Scanner::new(&switches, rest, Order::RequireOrder);
        if !sealed {
            if let Err(refused) = scanner.options_before_operand() {
                return awaited(&table, &refused).map(|flag| Place {
                    command,
                    table: table.clone(),
                    awaiting: Some(flag),
                    operands: 0,
                    operands_only: false,
                });
            }
            sealed = scanner.ended_options();
        }
        let remaining = scanner.rest();
        let Some(word) = remaining.first() else {
            return Some(Place {
                command,
                table,
                awaiting: None,
                operands: 0,
                operands_only: sealed,
            });
        };
        let next = command
            .commands
            .iter()
            .find(|beneath| beneath.name.as_bytes() == word.as_bytes())?;
        inherited.extend(
            command
                .flags
                .iter()
                .filter(|flag| flag.scope == Scope::Global),
        );
        path.push(next);
        rest = &remaining[1..];
    }
}

/// The flag a refusal of the words before the cursor leaves awaiting its
/// argument in the word being typed: an argument missing at the end.
fn awaited(table: &[&'static Flag], refused: &Refused) -> Option<&'static Flag> {
    match refused {
        Refused::LongArgumentMissing(name) => {
            table.iter().copied().find(|flag| flag.long == Some(*name))
        }
        Refused::ShortArgumentMissing(letter) => table
            .iter()
            .copied()
            .find(|flag| flag.short.map(Letter::byte) == Some(*letter)),
        _ => None,
    }
}

/// The flags `typed` begins, by their long names, and a flag with a letter
/// alone by its letter; or, for `--name=value`, the arguments of the flag
/// the scanner finds for `--name`.
fn of_flag(table: &[&'static Flag], typed: &[u8]) -> Answer {
    if let Some(equals) = typed.iter().position(|byte| *byte == b'=')
        && typed.starts_with(b"--")
    {
        let name = vec![OsString::from(OsStr::from_bytes(&typed[..equals]))];
        let switches = switches(table);
        let flag = match Scanner::new(&switches, &name, Order::Permute).next() {
            Some(Ok(Item::Option { key, .. })) => Some(table[key]),
            Some(Err(refused)) => awaited(table, &refused),
            _ => None,
        };
        let prefix = String::from_utf8_lossy(&typed[..=equals]).into_owned();
        return of_argument(flag.and_then(Flag::argument), &typed[equals + 1..], &prefix);
    }
    Answer {
        candidates: table
            .iter()
            .filter_map(|flag| {
                let word = flag
                    .long
                    .map(|long| match flag.value {
                        Value::Required(_) => format!("--{long}="),
                        Value::Absent | Value::Optional(_) => format!("--{long}"),
                    })
                    .or_else(|| flag.short.map(|letter| format!("-{}", char::from(letter))))?;
                Some(Candidate {
                    word,
                    help: flag.help.to_owned(),
                })
            })
            .filter(|candidate| candidate.word.as_bytes().starts_with(typed))
            .collect(),
        deferred: Deferred::Nothing,
    }
}

/// The values of `argument` that `typed` begins, each after `prefix`, or
/// what the tree defers.
fn of_argument(argument: Option<&Argument>, typed: &[u8], prefix: &str) -> Answer {
    let kind = argument.map_or(Kind::Text, |argument| argument.kind);
    let (candidates, deferred) = match kind {
        Kind::Choice(groups) => (
            groups
                .iter()
                .flat_map(|group| group.iter())
                .filter(|word| word.as_bytes().starts_with(typed))
                .map(|word| Candidate {
                    word: format!("{prefix}{word}"),
                    help: String::new(),
                })
                .collect(),
            Deferred::Nothing,
        ),
        Kind::Path => (Vec::new(), Deferred::Path),
        Kind::Name(what) => (Vec::new(), Deferred::Name(what)),
        Kind::Text | Kind::Number => (Vec::new(), Deferred::Nothing),
    };
    Answer {
        candidates,
        deferred,
    }
}

/// A shell a completion script is written for: decision 0023's five.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shell {
    /// GNU Bash.
    Bash,
    /// The Z shell.
    Zsh,
    /// fish, the shell the atomos Shell adopts.
    Fish,
    /// Elvish.
    Elvish,
    /// PowerShell.
    PowerShell,
}

impl Shell {
    /// Every shell, in decision 0023's order.
    pub const ALL: [Self; 5] = [
        Self::Bash,
        Self::Zsh,
        Self::Fish,
        Self::Elvish,
        Self::PowerShell,
    ];

    /// The shell's name, as `completion <SHELL>` takes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Bash => "bash",
            Self::Zsh => "zsh",
            Self::Fish => "fish",
            Self::Elvish => "elvish",
            Self::PowerShell => "powershell",
        }
    }
}

/// The script that completes `program` in `shell`: it hands the words to
/// `answerer` -- the command that answers, `atomos __complete` or
/// `atomos-commands __complete cp` -- after a `--`, and offers its answer,
/// a path where the answer says `paths`. A word the shell cut at `=` or
/// `:` is joined again before it is handed over, and each word offered
/// whole is cut as the shell cut the word being typed.
#[must_use]
pub fn script(shell: Shell, program: &str, answerer: &str) -> String {
    let name = program.replace(|c: char| !c.is_ascii_alphanumeric(), "_");
    match shell {
        Shell::Bash => bash(program, &format!("_{name}_complete"), answerer),
        Shell::Zsh => zsh(program, &format!("_{name}"), answerer),
        Shell::Fish => fish(program, &format!("_{name}_complete"), answerer),
        Shell::Elvish => elvish(program, answerer),
        Shell::PowerShell => powershell(program, answerer),
    }
}

/// bash's script: the words bash cut at `=` and `:` joined again where
/// the line has no space between them, and each word offered cut where
/// bash replaces the word it completes.
fn bash(program: &str, function: &str, answerer: &str) -> String {
    format!(
        r#"# The completion of {program} in bash: the words up to the cursor handed
# to `{answerer}`, joined where bash cut them at `=` or `:`.
{function}() {{
    local line=${{COMP_LINE:0:COMP_POINT}} at=0 index word space
    local words=()
    for ((index = 0; index <= COMP_CWORD; index++)); do
        word=${{COMP_WORDS[index]}}
        space=${{line:at}}
        space=${{space%%[![:space:]]*}}
        at=$((at + ${{#space}} + ${{#word}}))
        ((index)) || continue
        if [[ -z $space && ${{#words[@]}} -gt 0 ]]; then
            words[-1]+=$word
        else
            words+=("$word")
        fi
    done
    ((${{#words[@]}})) || words=("")
    local current=${{words[-1]}} piece=${{COMP_WORDS[COMP_CWORD]}}
    [[ $piece == [=:] ]] && piece=
    local cut=$((${{#current}} - ${{#piece}})) answer=() value
    mapfile -t answer < <({answerer} -- "${{words[@]}}" 2>/dev/null)
    COMPREPLY=()
    if [[ ${{answer[0]-}} == paths ]]; then
        value=$current
        [[ $current == --*=* ]] && value=${{current#*=}}
        compopt -o filenames
        while IFS= read -r word; do
            word=${{current%"$value"}}$word
            COMPREPLY+=("${{word:cut}}")
        done < <(compgen -f -- "$value")
        return
    fi
    for word in "${{answer[@]:1}}"; do
        word=${{word%%$'\t'*}}
        [[ $word == *= ]] && compopt -o nospace
        COMPREPLY+=("${{word:cut}}")
    done
}}
complete -F {function} {program}
"#
    )
}

/// zsh's script, under the name its completion system gives the file of
/// `program`'s completion, `_program`: autoloaded from `fpath`, it
/// completes; sourced, it registers itself.
fn zsh(program: &str, function: &str, answerer: &str) -> String {
    format!(
        r#"#compdef {program}
# The completion of {program} in zsh: the words up to the cursor handed to
# `{answerer}`.
{function}() {{
    local -a answer spaced unspaced
    local line current=${{words[CURRENT]}}
    answer=("${{(@f)$({answerer} -- "${{(@)words[2,CURRENT]}}" 2>/dev/null)}}")
    if [[ ${{answer[1]}} == paths ]]; then
        [[ $current == --*=* ]] && compset -P '*='
        _files
        return
    fi
    for line in "${{(@)answer[2,-1]}}"; do
        line=${{line%%$'\t'*}}
        [[ -n $line ]] || continue
        if [[ $line == *= ]]; then
            unspaced+=("$line")
        else
            spaced+=("$line")
        fi
    done
    compadd -- "${{spaced[@]}}"
    compadd -S '' -- "${{unspaced[@]}}"
}}
if [[ $funcstack[1] == {function} ]]; then
    {function} "$@"
else
    compdef {function} {program}
fi
"#
    )
}

/// fish's script.
fn fish(program: &str, function: &str, answerer: &str) -> String {
    format!(
        r#"# The completion of {program} in fish: the words up to the cursor handed
# to `{answerer}`.
function {function}
    set -l token "$(commandline -ct)"
    set -l answer ({answerer} -- (commandline -xpc)[2..-1] $token 2>/dev/null)
    if test "$answer[1]" = paths
        set -l prefix ''
        if string match -q -- '--*=*' $token
            set prefix (string replace -r -- '=.*' '=' $token)
            set token (string replace -r -- '^[^=]*=' '' $token)
        end
        for path in (__fish_complete_path $token)
            printf '%s%s\n' $prefix $path
        end
        return
    end
    printf '%s\n' $answer[2..-1]
end
complete -c {program} -f -a '({function})'
"#
    )
}

/// Elvish's script.
fn elvish(program: &str, answerer: &str) -> String {
    format!(
        r#"# The completion of {program} in Elvish: the words up to the cursor handed
# to `{answerer}`.
use str
set edit:completion:arg-completer[{program}] = {{|@words|
    var answer = [({answerer} -- $@words[1..] 2>/dev/null)]
    if (== (count $answer) 0) {{
        return
    }}
    if (eq $answer[0] paths) {{
        var word = $words[-1]
        if (and (str:has-prefix $word --) (str:contains $word =)) {{
            var at = (+ (str:index $word =) 1)
            var prefix = $word[..$at]
            edit:complete-filename $word[$at..] | each {{|candidate|
                edit:complex-candidate $prefix$candidate[stem]
            }}
            return
        }}
        edit:complete-filename $word
        return
    }}
    for line $answer[1..] {{
        var parts = [(str:split "\t" $line)]
        edit:complex-candidate $parts[0] &display=(str:join ' ' $parts)
    }}
}}
"#
    )
}

/// PowerShell's script.
fn powershell(program: &str, answerer: &str) -> String {
    format!(
        r#"# The completion of {program} in PowerShell: the words up to the cursor
# handed to `{answerer}`.
Register-ArgumentCompleter -Native -CommandName '{program}' -ScriptBlock {{
    param($wordToComplete, $commandAst, $cursorPosition)
    $words = @($commandAst.CommandElements |
        Where-Object {{ $_.Extent.StartOffset -lt $cursorPosition }} |
        Select-Object -Skip 1 |
        ForEach-Object {{ $_.ToString() }})
    if ($wordToComplete -eq '') {{ $words += '' }}
    $answer = @(& {answerer} -- @words 2>$null)
    if ($answer.Count -eq 0) {{ return }}
    if ($answer[0] -eq 'paths') {{
        $prefix = ''
        $value = $wordToComplete
        if ($value -match '^(--[^=]+=)(.*)$') {{
            $prefix = $Matches[1]
            $value = $Matches[2]
        }}
        [System.Management.Automation.CompletionCompleters]::CompleteFilename($value) |
            ForEach-Object {{
                [System.Management.Automation.CompletionResult]::new(
                    $prefix + $_.CompletionText, $_.ListItemText, $_.ResultType, $_.ToolTip)
            }}
        return
    }}
    $answer | Select-Object -Skip 1 | ForEach-Object {{
        $word, $help = $_ -split "`t", 2
        if (-not $help) {{ $help = $word }}
        [System.Management.Automation.CompletionResult]::new($word, $word, 'ParameterValue', $help)
    }}
}}
"#
    )
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use crate::completion::{Answer, COMPLETE, Candidate, Deferred, Shell, answer, script};
    use crate::grammar::{Argument, Arity, Command, Exit, Flag, Kind, Operand, Program};
    use crate::reader::Environment;
    use crate::scan::Order;

    static VERBOSE: Flag = Flag::long("verbose", "say everything").short(b'v').global();
    static FORMAT: Flag = Flag::long("format", "how the answer is written")
        .short(b'f')
        .takes(Argument::new(
            "FORMAT",
            Kind::Choice(&[&["text"], &["json", "javascript"]]),
        ));
    static FOLDED: Flag = Flag::long("folded", "a neighbour of --format");
    static SETTINGS: Flag =
        Flag::long("settings", "the settings").takes(Argument::new("FILE", Kind::Path));
    static YES: Flag = Flag::long("yes", "confirm").may_take(Argument::new("NAME", Kind::Text));
    static INSTALL: Command = Command {
        flags: &[&FORMAT, &FOLDED, &SETTINGS, &YES],
        operands: &[
            Operand::new(
                Argument::new("MACHINE", Kind::Name("machine")),
                Arity::One,
                "",
            ),
            Operand::new(Argument::new("DISK", Kind::Path), Arity::Any, ""),
        ],
        ..Command::named("install", "Install a machine")
    };
    static INSPECT: Command = Command::named("inspect", "Inspect a machine");
    static SECRET: Command = Command {
        shown: false,
        ..Command::named("inside", "Not for people")
    };
    static LOG: Flag =
        Flag::long("log", "where the log goes").takes(Argument::new("FILE", Kind::Path));
    static LEVEL: Flag = Flag::letter(b'c', "compress");
    static RUN: Command = Command {
        flags: &[&LEVEL],
        operands: &[Operand::new(
            Argument::new("WORD", Kind::Text),
            Arity::Any,
            "",
        )],
        order: Order::RequireOrder,
        ..Command::named("run", "Run a command")
    };
    static ROOT: Command = Command {
        flags: &[&VERBOSE, &LOG],
        commands: &[&INSTALL, &INSPECT, &SECRET, &RUN, &COMPLETE],
        ..Command::named("atomos", "Build machines")
    };
    static OK: Exit = Exit {
        status: 0,
        meaning: "if OK",
    };
    static PROGRAM: Program = Program {
        root: &ROOT,
        usage: 0,
        exits: &[&OK],
    };

    fn asked(words: &[&str]) -> Answer {
        answer(
            &PROGRAM,
            &words.iter().map(OsString::from).collect::<Vec<_>>(),
            &Environment::default(),
        )
    }

    fn offered(words: &[&str]) -> Vec<String> {
        asked(words)
            .candidates
            .into_iter()
            .map(|candidate| candidate.word)
            .collect()
    }

    /// Verifies: REQ-ARG-10. Technique: partition (a flag of a level with
    /// commands awaiting its argument, `--=`, a flag with a letter alone, a
    /// command read in POSIX's order, `POSIXLY_CORRECT`). Oracle:
    /// specification (the reader takes what the completion offers, in the
    /// order it reads the words in).
    #[test]
    fn the_completion_reads_each_level_s_flags_in_its_order() {
        assert_eq!(
            asked(&["--log", ""]).deferred,
            Deferred::Path,
            "a flag of a level with commands awaits its argument"
        );
        assert_eq!(
            offered(&["--=x"]),
            Vec::<String>::new(),
            "`--=` names no flag"
        );
        assert_eq!(offered(&["run", "-"]), ["-c", "--verbose", "--help"]);
        assert_eq!(
            offered(&["run", "x", "-"]),
            Vec::<String>::new(),
            "after the first operand of a command read in POSIX's order a word is an operand"
        );
        let posixly_correct = Environment {
            posixly_correct: true,
            ..Environment::default()
        };
        assert_eq!(
            answer(
                &PROGRAM,
                &[
                    OsString::from("install"),
                    OsString::from("m"),
                    OsString::from("-")
                ],
                &posixly_correct
            )
            .candidates,
            Vec::new(),
            "under POSIXLY_CORRECT every command reads in POSIX's order"
        );
    }

    /// Verifies: REQ-ARG-7, REQ-ARG-10. Technique: decision-table (a
    /// command that permutes always, `POSIXLY_CORRECT` set and unset).
    /// Oracle: specification (libtest's grammar reads an option after a
    /// filter whatever the variable says, so the completion offers one
    /// there).
    #[test]
    fn a_command_that_permutes_always_is_offered_options_after_an_operand() {
        static FILTERED: Command = Command {
            flags: &[&LEVEL],
            operands: &[Operand::new(
                Argument::new("FILTER", Kind::Text),
                Arity::Any,
                "",
            )],
            order: Order::PermuteAlways,
            ..Command::named("filtered", "libtest's grammar")
        };
        static FILTERS: Program = Program {
            root: &FILTERED,
            usage: 0,
            exits: &[&OK],
        };
        let words = [OsString::from("name"), OsString::from("-")];
        let offered = |posixly_correct: bool| -> Vec<String> {
            let environment = Environment {
                posixly_correct,
                ..Environment::default()
            };
            answer(&FILTERS, &words, &environment)
                .candidates
                .into_iter()
                .map(|candidate| candidate.word)
                .collect()
        };
        assert!(
            offered(false).iter().any(|word| word == "-c"),
            "{:?}",
            offered(false)
        );
        assert_eq!(offered(true), offered(false));
    }

    /// Verifies: REQ-ARG-10. Technique: partition (a command word, a flag,
    /// an argument after `=` and in the next word, an operand by place, a
    /// refusal before the cursor). Oracle: specification (the reader takes
    /// what the completion offers).
    #[test]
    fn the_completion_offers_what_the_reader_takes_where_the_cursor_stands() {
        assert_eq!(
            offered(&["in"]),
            ["install", "inspect"],
            "hidden commands are not offered"
        );
        assert_eq!(offered(&["-v", "ins"]), ["install", "inspect"]);
        assert_eq!(offered(&["--verb"]), ["--verbose"]);
        assert_eq!(offered(&["install", "--fo"]), ["--format=", "--folded"]);
        assert_eq!(
            offered(&["install", "--fo=j"]),
            Vec::<String>::new(),
            "an ambiguous name completes nothing"
        );
        assert_eq!(
            offered(&["install", "--format="]),
            ["--format=text", "--format=json", "--format=javascript"]
        );
        assert_eq!(
            offered(&["install", "--forma=j"]),
            ["--forma=json", "--forma=javascript"]
        );
        assert_eq!(
            offered(&["install", "--format", "j"]),
            ["json", "javascript"]
        );
        assert_eq!(
            offered(&["install", "-f", ""]),
            ["text", "json", "javascript"]
        );
        assert_eq!(offered(&["install", "-vf", "t"]), ["text"]);
        assert_eq!(
            asked(&["install", "--settings", "a"]).deferred,
            Deferred::Path
        );
        assert_eq!(asked(&["install", "--settings=a"]).deferred, Deferred::Path);
        assert_eq!(asked(&["install", "--yes="]).deferred, Deferred::Nothing);
        assert_eq!(asked(&["install", ""]).deferred, Deferred::Name("machine"));
        assert_eq!(asked(&["install", "m", ""]).deferred, Deferred::Path);
        assert_eq!(
            asked(&["install", "m", "d", "-v", ""]).deferred,
            Deferred::Path
        );
        assert_eq!(
            offered(&["install", "--", "-"]),
            Vec::<String>::new(),
            "after `--` a word is an operand"
        );
        assert_eq!(
            asked(&["install", "--", "-"]).deferred,
            Deferred::Name("machine")
        );
        assert_eq!(
            asked(&["--", "install", "-"]).deferred,
            Deferred::Name("machine")
        );
        assert_eq!(offered(&["--", "in"]), ["install", "inspect"]);
        assert_eq!(offered(&["--bogus", "in"]), Vec::<String>::new());
        assert_eq!(
            offered(&["install", "--bogus", "--f"]),
            Vec::<String>::new()
        );
        assert_eq!(offered(&["--fo=", "in"]), Vec::<String>::new());
        assert_eq!(offered(&["insert", ""]), Vec::<String>::new());
        assert_eq!(offered(&["inspect", "--nothing="]), Vec::<String>::new());
        assert_eq!(offered(&["inspect", "--verbose=x"]), Vec::<String>::new());
        assert_eq!(asked(&["inspect", ""]).deferred, Deferred::Nothing);
        assert_eq!(asked(&[]).deferred, Deferred::Nothing);
    }

    /// Verifies: REQ-ARG-10. Technique: syntax. Oracle: specification (the
    /// protocol: a first line, then a word and its help a tab apart).
    #[test]
    fn an_answer_is_written_as_the_protocol_reads_it() {
        let words = Answer {
            candidates: vec![
                Candidate {
                    word: "install".to_owned(),
                    help: "Install a machine".to_owned(),
                },
                Candidate {
                    word: "--yes".to_owned(),
                    help: String::new(),
                },
            ],
            deferred: Deferred::Name("machine"),
        };
        assert_eq!(
            words.written(),
            "words\ninstall\tInstall a machine\n--yes\n"
        );
        let paths = Answer {
            candidates: Vec::new(),
            deferred: Deferred::Path,
        };
        assert_eq!(paths.written(), "paths\n");
        assert_eq!(
            asked(&["i"]).candidates,
            [
                Candidate {
                    word: "install".to_owned(),
                    help: "Install a machine".to_owned()
                },
                Candidate {
                    word: "inspect".to_owned(),
                    help: "Inspect a machine".to_owned()
                }
            ]
        );
    }

    /// Verifies: REQ-ARG-11. Technique: partition (each of decision 0023's
    /// shells). Oracle: specification (every script hands the words after
    /// `--` to the answerer and registers the program).
    #[test]
    fn every_shell_s_script_names_its_program_and_its_answerer() {
        assert_eq!(
            Shell::ALL.map(Shell::word),
            ["bash", "zsh", "fish", "elvish", "powershell"]
        );
        for shell in Shell::ALL {
            let written = script(shell, "atomos-commands", "atomos-commands __complete cp");
            assert!(
                written.contains("atomos-commands __complete cp --"),
                "{shell:?}: {written}"
            );
            assert!(written.is_ascii(), "{shell:?}");
        }
    }
}
