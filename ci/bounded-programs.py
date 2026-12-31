# SPDX-License-Identifier: Apache-2.0
"""A program of the workspace that a test runs to its end is run through
atomos_testkit::run::Run (CONTRIBUTING §5d rule 35, Q-536).

Read: the repository root, the list of programs still started by hand
(ci/bounded-programs.tsv), and the Rust sources to inspect, as arguments.
Written on standard output: one finding a line, `<kind>\t<where>\t<what>`,
and last a line `inspected <n>` with the number of files read. Before it
reads anything it asks itself the cases in FIXED, and answers with lines
starting FAIL instead where one is wrong.

A program of the workspace -- `atomos`, which derives keys, builds and
signs, and every other binary a crate builds -- does work, and a test
that waits for it waits on that work: `Command::output`, `status` and
`wait_with_output` wait without an end. `Run` waits within a `Timeout`
category counted on the program's own time -- the clock less what each
of its threads waited for a processor -- ends the program's whole process
group at its end, and says how the time went. So the reading finds:

- *STARTED*: a command made for a program of the workspace --
  `atomos_testkit::run::command` or `run::cleared`, the one way a test
  makes one, or std's `Command::new`, which a product says why it calls --
  handed Cargo's
  `env!("CARGO_BIN_EXE_<name>")`, the acceptance tests' copy of `atomos`
  (`released::alone()`), or a `let`, `const` or `static` of the file bound
  to either, a `Path::new` around it included.

A program a test starts to drive while it runs -- a daemon it talks to, a
program whose input it types as it reads what it says -- is no run to an
end: it is a row of ci/bounded-programs.tsv, its file, how many such
starts the file has, and how each is bounded -- waited for by
`atomos_testkit::run::ended`, or killed by the test. The count must be
met exactly: one more is a new site, one fewer a row to lower, so that
the list only shrinks.

What the reading does not see: a program's path handed to a function as
an argument and started there under another name. The workspace's
programs are named in tests by the two forms above, and a review holds
the rest. Comments are masked first, so that a start a comment shows is
not one; literals are kept, since Cargo names the program in one.
"""

import os
import re
import sys

COMMENT = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\"|b?'(?:[^'\\]|\\.)')", re.S)
PROGRAM = r"(?:env!\s*\(\s*\"CARGO_BIN_EXE_[^\"]+\"\s*\)|\breleased\s*::\s*alone\s*\(\s*\))"
BOUND = re.compile(
    r"\b(?:let|const|static)\s+(?:mut\s+)?(\w+)\s*(?::[^=;]*)?=\s*"
    r"(?:(?:std\s*::\s*path\s*::\s*)?Path\s*::\s*new\s*\(\s*)?" + PROGRAM)
STARTED = re.compile(r"\b(?:Command\s*::\s*new|run\s*::\s*(?:command|cleared))\s*\(\s*&?\s*(?:(?:\w+\s*::\s*)*?(" + PROGRAM
                     + r")|(?:\w+\s*::\s*)*(\w+)\b(?!\s*::))")


def masked(text):
    """`text` with every comment blanked, lines and literals kept."""
    return COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)) if m.group(1) else m.group(0), text)


def findings(text):
    """The line of each start of a program of the workspace in `text`."""
    code = masked(text)
    names = {m.group(1) for m in BOUND.finditer(code)}
    return [code.count("\n", 0, m.start()) + 1 for m in STARTED.finditer(code)
            if m.group(1) or m.group(2) in names]


FIXED = [
    # Run to an end by hand: Cargo's program, the acceptance tests' copy.
    ("let out = Command::new(env!(\"CARGO_BIN_EXE_atomos\"))\n    .output();", [1]),
    ("let child = std::process::Command::new(\n    env!( \"CARGO_BIN_EXE_atomos-update\" ),\n);", [1]),
    ("let mut build = Command::new(released::alone());\nCommand::new(crate::common::released::alone())", [1, 2]),
    # Bound to a name first, by let, const or static, a Path's included.
    ("const DAEMON: &str = env!(\"CARGO_BIN_EXE_atomos-testd\");\nfn f() {\n    Command::new(DAEMON).spawn();\n}", [3]),
    ("let program = std::path::Path::new(env!(\"CARGO_BIN_EXE_x\"));\nlet c = Command::new(&program);", [2]),
    ("let atomos = released::alone();\nCommand::new(atomos)", [2]),
    # Through the testkit's one way to make a command, a path before it or
    # none.
    ("let child = atomos_testkit::run::command(env!(\"CARGO_BIN_EXE_x\"))\n    .spawn();", [1]),
    ("const DAEMON: &str = env!(\"CARGO_BIN_EXE_t\");\nrun::cleared(DAEMON).spawn();", [2]),
    ("crate::run::command(released::alone())", [1]),
    # Through Run, or another program given the path: no start of its own.
    ("let out = Run::new(env!(\"CARGO_BIN_EXE_atomos\")).output();", []),
    ("let linked = atomos_testkit_programs::linked::read(env!(\"CARGO_BIN_EXE_atomos\"));", []),
    ("Command::new(\"/usr/bin/ldd\").arg(env!(\"CARGO_BIN_EXE_atomos\"))", []),
    ("atomos_testkit::run::command(\"/usr/bin/ldd\").arg(env!(\"CARGO_BIN_EXE_atomos\"))", []),
    ("const DAEMON: &str = env!(\"CARGO_BIN_EXE_t\");\nCommand::new(UNSHARE).arg(DAEMON)", []),
    # A name bound to something else, and a start a comment shows.
    ("let program = \"/bin/true\";\nCommand::new(program)", []),
    ("// Command::new(env!(\"CARGO_BIN_EXE_atomos\"))\n/* Command::new(released::alone()) */", []),
]


def selftest():
    """The FIXED cases this reading answers wrongly, as FAIL lines."""
    return [f"FAIL\tthe reading says {findings(source)} of {source!r}, where it must say {expected}"
            for source, expected in FIXED if findings(source) != expected]


def listed(path):
    """The rows of ci/bounded-programs.tsv, by file: its count; a
    malformed row as a ROW finding."""
    rows, bad = {}, []
    with open(path, encoding="utf-8") as handle:
        for number, row in enumerate(handle, 1):
            row = row.rstrip("\n")
            if not row or row.startswith("#"):
                continue
            fields = row.split("\t")
            if len(fields) != 3 or not fields[1].isdigit() or not fields[2].strip():
                bad.append(f"ROW\t{number}\t{row}")
                continue
            rows[fields[0]] = int(fields[1])
    return rows, bad


def main():
    wrong = selftest()
    if wrong:
        print("\n".join(wrong))
        sys.exit(1)
    root, table, paths = sys.argv[1], sys.argv[2], sys.argv[3:]
    rows, bad = listed(table)
    for line in bad:
        print(line)
    inspected, counted = 0, {}
    for path in paths:
        where = os.path.relpath(path, root)
        if not where.startswith("crates/"):
            continue
        inspected += 1
        with open(path, encoding="utf-8") as handle:
            for line in findings(handle.read()):
                if where in rows:
                    counted[where] = counted.get(where, 0) + 1
                    continue
                print(f"STARTED\t{where}:{line}\t")
    for where, count in sorted(rows.items()):
        if counted.get(where, 0) != count:
            print(f"COUNT\t{where}\t{counted.get(where, 0)} where the row says {count}")
    print(f"inspected {inspected}")


if __name__ == "__main__":
    main()
