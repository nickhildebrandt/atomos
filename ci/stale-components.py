# SPDX-License-Identifier: Apache-2.0
"""What atomos removed stays removed (CONTRIBUTING §5c, 2026-12-16).

Read: the repository root, as the one argument; the table of removed
components (ci/stale-components.tsv), the narrow allowances
(ci/stale-components-allowed.tsv), and every file git knows or would add
(`git ls-files --cached --others --exclude-standard`), a file deleted but
not yet staged passed over. Written on standard output: one finding a line,
`<kind>\t<where>\t<what>`, and last a line `inspected <n>` with the number
of files read. Before it reads anything it asks itself the cases in FIXED,
and then puts a revival back into a file of the tree that is allowed to name
the component, its breaker; it answers with lines starting FAIL instead
where one comes out wrong.

**By meaning, not by one spelling.** A component is named by its terms: each
a sequence of words, which a file names in any case and by any convention a
name is written in -- `client groups`, `client-groups`, `client_groups`,
`ClientGroups`, `clientGroup`, `client.groups`, the words apart across a line
break or a comment's leader -- singular or plural. A file's text is read as
its words: a run of letters split where the case turns from lower to upper
(`ClientGroups` is `client`, `groups`; `PostgreSQL` is `postgre`, `sql`), and
a run of digits; everything else is a separator. A term is named where a run
of consecutive words, joined, spells the term's words joined, with an `s` or
not, and only a separator GAP admits stands between them. A term that ends in `:` is a key: it is named only where a colon
follows the last word at once (`postgres:` in YAML and in a Rust field),
and not a path's `::`.

**Where the history is.** Some files record what was, and say so: the
decision records, the measurements, the questions' log and the owner's
decisions not built yet (docs/planning/decided.md), and the plans a later
round superseded as a whole. HISTORY lists them with why; a removed
component is the owner's reversal there, which takes its row out of the
table. A live plan -- the roadmap, the test plan -- is read, but for the
section that records what was dropped or changed.

**Allowances are narrow.** An allowance names a file, a component and an
excerpt -- the text of the file that names the component, as a comparison,
a dated record or the refusal itself -- and covers only a mention that lies
wholly inside an occurrence of its excerpt. A space in an excerpt stands for
any run of white space and comment leaders, so that a sentence broken over
lines is one excerpt. So a new mention in an allowed file is a finding, and
the excerpt must itself name the component.

Kinds written: NAMED (a file names a removed component), UNUSED (an
allowance covers nothing), ROW (a malformed line of either table, or one
naming a component the table lacks), HISTORY (a history path that is gone).
"""

import os
import re
import subprocess
import sys

TABLE = "ci/stale-components.tsv"
ALLOWED = "ci/stale-components-allowed.tsv"

# What records what was, never a part of atomos: a path, a directory
# (ending in `/`), or a file and the heading of its section that is the
# record. A component named in one is history, and a revival written there
# is the owner's decision to reverse the removal.
HISTORY = [
    ("docs/decisions/", None, "the decision records: what was decided, and what superseded it"),
    ("docs/measurements/", None, "the measurements: dated records of what was measured, with what"),
    ("docs/QUESTIONS.md", None, "the questions' log: every question and the owner's answer"),
    ("docs/planning/decided.md", None, "the owner's decisions, each with what superseded it"),
    ("docs/planning/apps.md", None, "a plan round 16 superseded whole"),
    ("docs/planning/backup.md", None, "a plan Q-454 superseded whole"),
    ("docs/planning/containers.md", None, "a plan decision 0047 superseded whole"),
    ("docs/planning/reverse-proxy.md", None, "a plan decision 0047 superseded, the Caddy of it whole"),
    ("docs/planning/master-prompt.md", None, "the dated prompt of 2026-09-20 the project began from"),
    ("docs/planning/follow-up-network-security.md", None, "the dated prompt of 2026-09-22 that followed it"),
    ("docs/planning/audit-2026-10-04.md", None, "the dated audit of 2026-10-04"),
    ("docs/planning/round-14.md", None, "the record of round 14, of 2026-10-18"),
    ("docs/planning/round-15.md", None, "the record of round 15, of 2026-10-25"),
    ("docs/planning/round-16.md", None, "the record of round 16, of 2026-12-05"),
    ("docs/planning/the-network-phase.md", None, "the dated design of 2026-09-26, what the network was then"),
    ("docs/planning/code-structure.md", None, "the dated audit of 2026-12-10, counted at ed146402"),
    ("crates/atomos-config/data/program-behaviour.tab", None,
     "the dated record of what Debian's programs did when run, at the archive state the lock names: "
     "a component named there is Debian's package, observed, never a part of atomos"),
    ("docs/planning/roadmap.md", "## Dropped or changed", "the roadmap's record of what was dropped or changed, and why"),
]

# The tables themselves name every component.
OWN = (TABLE, ALLOWED, "ci/stale-components.py")

WORD = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+")
TERM = re.compile(r"[a-z0-9]+(?: [a-z0-9]+)*:?")
# What may stand between two words of a term: nothing (`ClientGroups`), one
# of the separators names are written with (`client_groups`, `client-groups`,
# `postgres.databases`, `modules/postgres`, `modules::postgres`), an argument
# list's (`"vault", "postgres"`), or white space and the leaders a comment's
# line opens with (`client\n/// groups`). Not an option's dash: `s_client
# -groups` is OpenSSL's, and names no removed component.
GAP = re.compile(r'(?:[_\-./]|::|"\s*,\s*"|[\s/#*!>]*\s[\s/#*!>]*)?')
# A key's colon: one, never a path's `::`.
KEYED = re.compile(r":(?!:)")


def words(text):
    """Each word of `text`: its first offset, its end and its letters in
    lower case."""
    return [(found.start(), found.end(), found.group().lower()) for found in WORD.finditer(text)]


def mentions(text, terms):
    """Where `text` names one of `terms`, as (start, end) offsets, in order:
    a run of consecutive words that, joined, spell a term's words joined,
    with an `s` or not; a key's term only where a colon follows at once."""
    read = words(text)
    spelled = [(term.rstrip(":").replace(" ", ""), term.endswith(":")) for term in terms]
    found = []
    for first in range(len(read)):
        joined, ends = "", None
        for last in range(first, len(read)):
            if last > first and not GAP.fullmatch(text, read[last - 1][1], read[last][0]):
                break
            joined += read[last][2]
            if len(joined) > max(len(word) for word, _ in spelled) + 1:
                break
            end = read[last][1]
            for word, key in spelled:
                if joined in (word, word + "s") and (not key or KEYED.match(text, end)):
                    ends = end + (1 if key else 0)
            if ends is not None:
                break
        if ends is not None:
            found.append((read[first][0], ends))
    return found


def excerpted(excerpt):
    """The pattern an excerpt is found by: its words as written, a space
    any run of white space and the comment leaders a line may open with."""
    pieces = [re.escape(piece) for piece in excerpt.split()]
    return re.compile(r"[\s/#*!>]*\s[\s/#*!>]*".join(pieces))


def parse_terms(cell):
    """A row's terms, or None where one is not a term."""
    terms = cell.split("|")
    return terms if all(TERM.fullmatch(term) for term in terms) else None


def read_table(lines):
    """The table: component -> terms; and its malformed lines as ROW
    findings."""
    table, bad = {}, []
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        terms = parse_terms(fields[1]) if len(fields) == 3 else None
        if terms is None or not fields[0].strip() or not fields[2].strip() or fields[0] in table:
            bad.append(f"ROW\t{TABLE}:{number}\tnot a component, its terms -- words of lower-case letters "
                       f"and digits, apart by one space, a key ending in a colon, several apart by | -- and "
                       f"a decision, apart by tabs, each component once: {line!r}")
            continue
        table[fields[0]] = terms
    return table, bad


def read_allowed(lines, table):
    """The allowances, as [path, component, excerpt, line number]; and the
    malformed lines as ROW findings. An excerpt must itself name its
    component."""
    allowed, bad = [], []
    for number, line in enumerate(lines, 1):
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 4 or not all(field.strip() for field in fields):
            bad.append(f"ROW\t{ALLOWED}:{number}\tnot a file, a component, an excerpt and why, apart by tabs: {line!r}")
            continue
        path, component, excerpt, _ = fields
        if component not in table:
            bad.append(f"ROW\t{ALLOWED}:{number}\tnames {component!r}, which {TABLE} does not")
            continue
        if not mentions(excerpt, table[component]):
            bad.append(f"ROW\t{ALLOWED}:{number}\tthe excerpt {excerpt!r} does not name {component}: "
                       f"an allowance covers a mention, never a file")
            continue
        allowed.append([path, component, excerpt, number])
    return allowed, bad


def history_of(path, text):
    """The spans of `text` that are history: the whole file, a section of
    it, or none."""
    spans = []
    for where, section, _ in HISTORY:
        if where.endswith("/") and path.startswith(where) or path == where and section is None:
            return [(0, len(text))]
        if path == where:
            level = section.split(" ")[0]
            start = ("\n" + text).find("\n" + section + "\n")
            if start < 0:
                continue
            following = re.compile(r"\n#{1," + str(len(level)) + r"} ").search(text, start + 1)
            spans.append((start, following.start() if following else len(text)))
    return spans


def findings(path, text, table, allowed):
    """What `text`, the file at `path`, names that it may not: NAMED lines;
    and the allowances it used, by line number."""
    squeezed = re.sub(r"[^a-z0-9]", "", text.lower())
    history = history_of(path, text)
    said, used = [], set()
    for component, terms in table.items():
        if not any(term.rstrip(":").replace(" ", "") in squeezed for term in terms):
            continue
        covers = []
        for entry in allowed:
            if entry[0] == path and entry[1] == component:
                covers.extend((found.start(), found.end(), entry[3]) for found in excerpted(entry[2]).finditer(text))
        for start, end in mentions(text, terms):
            if any(low <= start < high for low, high in history):
                continue
            cover = next((number for low, high, number in covers if low <= start and end <= high), None)
            if cover is not None:
                used.add(cover)
                continue
            line = text.count("\n", 0, start) + 1
            said.append(f"NAMED\t{path}:{line}\t{component}")
    return said, used


# Each case: a file, its text, and the NAMED findings it must give against
# the table below; the review's probes of 2026-12-16 among them.
FIXED_TABLE = [
    "# a comment",
    "client groups\tclient group\tthe owner",
    "native PostgreSQL module\tvault postgres|mod postgres|mod postgresql|modules postgres|atomos postgresql"
    "|postgres:|postgres databases\tQ-362",
    "caddy\tcaddy|caddyfile\tdecision 0047",
]
FIXED_ALLOWED = [
    "crates/x/src/removed.rs\tclient groups\tpub client_groups: Removed<ClientGroups>\tthe refusal",
]
FIXED = [
    ("crates/x/src/a.rs", "pub mod postgresql;\n", ["crates/x/src/a.rs:1\tnative PostgreSQL module"]),
    ("crates/x/src/a.rs", "use atomos_modules::postgres::Postgres;\n", ["crates/x/src/a.rs:1\tnative PostgreSQL module"]),
    ("crates/x/src/a.rs", "struct M {\n    pub postgres: Option<Spanned<Postgres>>,\n}\n",
     ["crates/x/src/a.rs:2\tnative PostgreSQL module"]),
    ("examples/office/db.atomos.yaml", "target: vm\npostgres:\n  databases: []\n",
     ["examples/office/db.atomos.yaml:2\tnative PostgreSQL module"]),
    ("crates/x/tests/a.rs", 'run(&["vault", "postgres"]);\n', ["crates/x/tests/a.rs:1\tnative PostgreSQL module"]),
    ("docs/cli.md", "atomos vault  postgres\n", ["docs/cli.md:1\tnative PostgreSQL module"]),
    ("crates/x/src/a.rs", 'const UNIT: &str = "atomos-postgresql.service";\n',
     ["crates/x/src/a.rs:1\tnative PostgreSQL module"]),
    ("crates/x/src/a.rs", "struct ClientGroup;\nfn client_groups_by_name() {}\n",
     ["crates/x/src/a.rs:1\tclient groups", "crates/x/src/a.rs:2\tclient groups"]),
    ("docs/a.md", "the client-groups block, and the client\ngroups of a route\n",
     ["docs/a.md:1\tclient groups", "docs/a.md:1\tclient groups"]),
    ("docs/a.md", "a Caddyfile, and Caddy's sites\n", ["docs/a.md:1\tcaddy", "docs/a.md:1\tcaddy"]),
    ("crates/x/src/a.rs", "/// the vault's\n/// postgres verb\nlet f = config.postgres.databases;\n",
     ["crates/x/src/a.rs:3\tnative PostgreSQL module"]),
    ("crates/x/src/a.rs", "/// a client\n    /// group\nopenssl s_client -groups X25519\n",
     ["crates/x/src/a.rs:1\tclient groups"]),
    ("docs/a.md", "owner: postgres\npackages: [postgresql-17]\nPostgreSQL through CloudNativePG\nthe clients of a group\n",
     []),
    ("crates/x/src/removed.rs", "pub client_groups: Removed<ClientGroups>,\n", []),
    ("crates/x/src/removed.rs", "pub client_groups: Removed<ClientGroups>,\npub client_groups: Vec<Group>,\n",
     ["crates/x/src/removed.rs:2\tclient groups"]),
    ("docs/decisions/0047-k3s.md", "Caddy was the ingress.\n", []),
    ("docs/planning/roadmap.md", "## M5\n| M5.3 | Caddy back |\n## Dropped or changed\n| Caddy | retired |\n",
     ["docs/planning/roadmap.md:2\tcaddy"]),
    ("docs/planning/roadmap.md", "## Dropped or changed\nCaddy\n### Within\ncaddy\n## After\ncaddy\n",
     ["docs/planning/roadmap.md:6\tcaddy"]),
]
# Each case: a table's or an allowance's lines, and the ROW findings'
# line numbers they must give.
FIXED_ROWS = [
    ("table", ["broken\tcaddy|(unclosed\tdecision"], [1]),
    ("table", ["caddy\tcaddy"], [1]),
    ("table", ["caddy\tCaddy\tdecision"], [1]),
    ("table", ["caddy\tcaddy\tdecision", "caddy\tcaddyfile\tdecision"], [2]),
    ("table", ["caddy\tcaddy|caddy file\tdecision 0047"], []),
    ("allowed", ["docs/a.md\tcaddy\tCaddy was\twhy", "docs/a.md\tcaddy\tTraefik is\twhy",
                 "docs/a.md\tpodman\tPodman\twhy", "docs/a.md\tcaddy\tCaddy"], [2, 3, 4]),
]

# The revival put back into a file that is allowed to name the component:
# the file, the text the revival goes after, the revival, and the component.
BREAKER = ("crates/atomos-config/src/schema/firewall.rs", "pub struct Firewall {\n",
           "    pub client_groups: Vec<Group>,\n", "client groups")


def selftest():
    """The FIXED cases this guard answers wrongly, as FAIL lines."""
    table, bad = read_table(FIXED_TABLE)
    wrong = [f"FAIL\tthe fixed table is read as malformed: {bad}"] if bad else []
    allowed, bad = read_allowed(FIXED_ALLOWED, table)
    wrong += [f"FAIL\tthe fixed allowances are read as malformed: {bad}"] if bad else []
    for path, text, expected in FIXED:
        said = [line.split("\t", 1)[1] for line in findings(path, text, table, allowed)[0]]
        if said != expected:
            wrong.append(f"FAIL\tthe guard says {said} of {text!r} in {path}, where it must say {expected}")
    for kind, lines, expected in FIXED_ROWS:
        rows = read_table(lines)[1] if kind == "table" else read_allowed(lines, table)[1]
        said = [int(row.split("\t")[1].rsplit(":", 1)[1]) for row in rows]
        if said != expected:
            wrong.append(f"FAIL\tthe {kind} {lines!r} is read with malformed lines {said}, where it must be {expected}")
    return wrong


def breakers(root, table, allowed):
    """The revival put back into the tree's own file, as FAIL lines where
    the guard does not find it at its line."""
    where, after, revival, component = BREAKER
    with open(os.path.join(root, where), encoding="utf-8") as handle:
        text = handle.read()
    if text.count(after) != 1:
        return [f"FAIL\tthe breaker's site, {after!r}, is not in {where} once: move the breaker with it"]
    if not any(entry[0] == where and entry[1] == component for entry in allowed):
        return [f"FAIL\tthe breaker's file, {where}, is allowed no mention of {component}: move the breaker"]
    line = text[:text.index(after) + len(after)].count("\n") + 1
    said = findings(where, text.replace(after, after + revival), table, allowed)[0]
    if said != [f"NAMED\t{where}:{line}\t{component}"]:
        return [f"FAIL\tthe breaker, {revival.strip()} put back at {where}:{line}, is read as {said}"]
    return []


def lines_of(root, path):
    """The lines of a table, without their ends."""
    with open(os.path.join(root, path), encoding="utf-8") as handle:
        return handle.read().splitlines()


def main():
    root = sys.argv[1]
    wrong = selftest()
    table, bad = read_table(lines_of(root, TABLE))
    allowed, bad_allowed = read_allowed(lines_of(root, ALLOWED), table)
    wrong += breakers(root, table, allowed)
    if wrong:
        print("\n".join(wrong))
        sys.exit(1)
    for line in bad + bad_allowed:
        print(line)
    for where, _, _ in HISTORY:
        if not os.path.exists(os.path.join(root, where)):
            print(f"HISTORY\t{where}\tis no longer in the tree")
    listed = subprocess.run(
        ["git", "-C", root, "ls-files", "--cached", "--others", "--exclude-standard", "-z"],
        check=True, capture_output=True).stdout.decode().split("\0")
    inspected, used = 0, set()
    for path in sorted(filter(None, listed)):
        full = os.path.join(root, path)
        if path in OWN or not os.path.isfile(full):
            continue
        with open(full, "rb") as handle:
            data = handle.read()
        if b"\0" in data:
            continue
        inspected += 1
        said, covered = findings(path, data.decode("utf-8", "replace"), table, allowed)
        used |= covered
        for line in said:
            print(line)
    for path, component, excerpt, number in allowed:
        if number not in used:
            print(f"UNUSED\t{ALLOWED}:{number}\t{path} names {component} nowhere in {excerpt!r}")
    print(f"inspected {inspected}")


if __name__ == "__main__":
    main()
