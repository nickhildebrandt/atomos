# SPDX-License-Identifier: Apache-2.0
"""The README held to the tree (CONTRIBUTING §8, the owner's of 2026-12-17:
the front door of the repository is kept current, always).

    ci/readme.py check <root>   the README's paths, steps and status table
    ci/readme.py steps <root>   the steps a new Debian 13 machine runs, as one
                                shell script, for ci/readme-install.sh

`check` writes one finding a line, `README.md:<line>: <what>`, and last a
line `inspected <n> paths, <n> steps, <n> rows`. Before it reads anything it
asks itself the cases in FIXED, and answers with lines starting FAIL instead
where one is wrong. What it holds:

- *Every path the README names is the repository's.* A word with a slash in
  it, in an inline code span or a line of a code block, that is no URL, no
  absolute path, no option and no placeholder, names a file or a directory
  of the repository, and it is there. One beneath `target/` is what a build
  writes, and none of the repository's. A link is the `docs` stage's
  (the rule §8 of atomos-conformance), which holds every Markdown file's.
- *The steps a new machine runs are there, in order.* A block the stage-3
  runner executes is a `sh` block directly under the line
  `<!-- debian-13: <step> -->`, and the README has exactly the steps of
  STEPS, each once, in that order: what ci/readme-install.sh runs and holds
  to its result. Every fence of the README starts at the line's first
  column, so that this reading and the command line's grammar test
  (crates/atomos-cli/tests/readme.rs), which reads it with mdBook's parser,
  read the same blocks.
- *The source is fetched from where the workspace says it is.* A `git
  clone` names the workspace's `repository` with `.git`: the runner hands
  the machine the commit under test under exactly that address.
- *The programs built are the release's.* A `cargo build` that names
  packages names the packages of the programs a release ships, each once:
  ci/release-flags.sh's one list, which `check` reads on its standard
  input as `release_programs` writes it, a package and its program a line.
- *The status is the roadmap's.* Every row of the table under `## Status`
  is `| <capability> | <status> <!-- roadmap: <id> ... --> |`: each id a
  row of docs/planning/roadmap.md, and the status what their share done
  makes it -- `Available` where every one is complete, `Planned` where none
  is begun, `In progress` otherwise.

`steps` writes the blocks of STEPS, in order, as one script for bash, each
after a line that says which step begins.
"""

import os
import re
import sys

README = "README.md"
ROADMAP = "docs/planning/roadmap.md"
MANIFEST = "Cargo.toml"
SHIPPED = "ci/release-flags.sh"

# The steps a new Debian 13 machine runs, in the README's order: the source
# fetched, the host set up, the programs built, the package made and
# installed (ci/readme-install.sh).
STEPS = ("source", "host", "build", "package")

MARKER = re.compile(r"^<!-- debian-13: ([a-z-]+) -->$")
FENCE = re.compile(r"^(\s*)(```|~~~)(.*)$")
SPAN = re.compile(r"(`+)(.+?)\1")
PLACEHOLDER = re.compile(r"[<>$*{}\[\]|]")
ROADMAP_ROW = re.compile(r"^\| (M\d+\.\d+) \|")
STATUS_ROW = re.compile(r"^\| (.+?) \| (.+?) <!-- roadmap: ([^>]*?) --> \|$")
ROADMAP_ID = re.compile(r"^M\d+\.\d+$")
STATUSES = ("Available", "In progress", "Planned")

# What a build writes, and none of the repository's.
BUILT = "target/"


def blocks(lines):
    """Every fenced block: (line of its fence, info string, its lines, the
    line above its fence), and every fence that does not start a line."""
    found, indented, index = [], [], 0
    while index < len(lines):
        match = FENCE.match(lines[index])
        if not match:
            index += 1
            continue
        if match.group(1):
            indented.append(index + 1)
        start, fence = index, match.group(2)
        body = []
        index += 1
        while index < len(lines) and not lines[index].lstrip().startswith(fence):
            body.append(lines[index])
            index += 1
        above = lines[start - 1] if start > 0 else ""
        found.append((start + 1, match.group(3).strip(), body, above))
        index += 1
    return found, indented


def prose(lines):
    """The lines outside every fenced block, with their numbers."""
    inside = False
    for number, line in enumerate(lines, 1):
        if FENCE.match(line):
            inside = not inside
            continue
        if not inside:
            yield number, line


def path_like(word):
    """Whether a word names a path of the repository: a slash in it, and no
    URL, absolute path, option, placeholder or build output."""
    word = word.strip("()").rstrip(".,;:")
    if word.startswith("./"):
        word = word[2:]
    if "/" not in word or "://" in word or PLACEHOLDER.search(word):
        return None
    if word.startswith(("/", "~", "-", "@")) or word.startswith(BUILT):
        return None
    return word


def commands(start, body):
    """A block's commands, each with the line it begins on: continuations
    joined, comments gone."""
    joined, current, first = [], "", None
    for number, line in enumerate(body, start + 1):
        line = line.split(" #", 1)[0].rstrip() if not line.lstrip().startswith("#") else ""
        if first is None:
            first = number
        if line.endswith("\\"):
            current += line[:-1].strip() + " "
            continue
        current += line.strip()
        if current:
            joined.append((first, current))
        current, first = "", None
    return joined


def workspace_repository(manifest):
    """The `repository` of the workspace's package table."""
    inside = False
    for line in manifest.splitlines():
        if line.startswith("["):
            inside = line.strip() == "[workspace.package]"
        elif inside:
            match = re.match(r'^repository\s*=\s*"([^"]+)"', line)
            if match:
                return match.group(1)
    return None


def shipped(listed):
    """The packages of the programs a release ships, from `listed`: the
    lines ci/release-flags.sh's `release_programs` writes, a package and its
    program each."""
    return [line.split()[0] for line in listed.splitlines() if line.strip()]


def roadmap_done(text):
    """Every roadmap row's id and its share done, from the right, since an
    item's text may hold a ` | ` of its own."""
    done = {}
    for line in text.splitlines():
        match = ROADMAP_ROW.match(line)
        if not match:
            continue
        cells = line.rstrip().rstrip("|").rstrip().split(" | ")
        try:
            done[match.group(1)] = float(cells[-2])
        except (IndexError, ValueError):
            done[match.group(1)] = None
    return done


def status_of(shares):
    """What the shares done of a row's roadmap items make its status."""
    if all(share >= 100 for share in shares):
        return "Available"
    if all(share == 0 for share in shares):
        return "Planned"
    return "In progress"


def findings(readme, exists, repository, programs, roadmap):
    """What is wrong with `readme`, a line each, and what was inspected:
    `exists` answers whether a path is the repository's."""
    lines = readme.splitlines()
    wrong, paths, rows = [], 0, 0
    found, indented = blocks(lines)
    for number in indented:
        wrong.append(f"{README}:{number}: a fence starts at the line's first column, so that every reader reads the same blocks")

    # Paths, in prose's inline code and in the lines of every block.
    places = []
    for number, line in prose(lines):
        places.extend((number, span[1]) for span in SPAN.findall(line))
    for start, _, body, _ in found:
        places.extend((start + offset, line) for offset, line in enumerate(body, 1))
    for number, text in places:
        for word in text.split():
            path = path_like(word)
            if path is None:
                continue
            paths += 1
            if not exists(path):
                wrong.append(f"{README}:{number}: `{path}` is no file or directory of the repository")

    # The steps a new machine runs.
    steps = []
    for number, line in enumerate(lines, 1):
        match = MARKER.match(line)
        if match:
            step = match.group(1)
            block = [entry for entry in found if entry[0] == number + 1]
            if not block or block[0][1] != "sh":
                wrong.append(f"{README}:{number}: step {step} is not directly above a sh block")
            steps.append(step)
    if tuple(steps) != STEPS:
        wrong.append(f"{README}: the steps a new Debian 13 runs are {', '.join(steps) or 'none'}, and are {', '.join(STEPS)}, each once, in that order")

    for start, _, body, _ in found:
        for number, command in commands(start, body):
            words = command.split()
            if words[:2] == ["git", "clone"] and (len(words) < 3 or words[2] != f"{repository}.git"):
                wrong.append(f"{README}:{number}: `{command}` fetches from elsewhere than the workspace's repository, {repository}.git")
            if words[:2] == ["cargo", "build"] and "-p" in words:
                named = [words[index + 1] for index, word in enumerate(words[:-1]) if word == "-p"]
                if sorted(named) != sorted(programs) or len(set(named)) != len(named):
                    wrong.append(f"{README}:{number}: `cargo build` builds {' '.join(named)}, and the release's programs are {' '.join(programs)} ({SHIPPED})")

    # The status table.
    heading = next((index for index, line in enumerate(lines) if line == "## Status"), None)
    if heading is None:
        wrong.append(f"{README}: no `## Status` section, the table of what is built and what is planned")
    else:
        index = heading + 1
        while index < len(lines) and not lines[index].startswith("|"):
            index += 1
        table = []
        while index < len(lines) and lines[index].startswith("|"):
            table.append((index + 1, lines[index]))
            index += 1
        for number, line in table[2:]:
            rows += 1
            match = STATUS_ROW.match(line)
            if not match:
                wrong.append(f"{README}:{number}: a status row is `| <capability> | <status> <!-- roadmap: <id> ... --> |`")
                continue
            status, ids = match.group(2), match.group(3).split()
            if status not in STATUSES:
                wrong.append(f"{README}:{number}: \"{status}\" is no status; one of {', '.join(STATUSES)}")
                continue
            if not ids or not all(ROADMAP_ID.match(entry) for entry in ids):
                wrong.append(f"{README}:{number}: the row names no roadmap item")
                continue
            unknown = [entry for entry in ids if entry not in roadmap]
            if unknown:
                wrong.append(f"{README}:{number}: {', '.join(unknown)} is no row of {ROADMAP}")
                continue
            unread = [entry for entry in ids if roadmap[entry] is None]
            if unread:
                wrong.append(f"{README}:{number}: {', '.join(unread)} has no share done that can be read in {ROADMAP}")
                continue
            derived = status_of([roadmap[entry] for entry in ids])
            if derived != status:
                shares = ", ".join(f"{entry} {roadmap[entry]:g} %" for entry in ids)
                wrong.append(f"{README}:{number}: says {status}, and its roadmap items ({shares}) make it {derived}")
        if rows == 0:
            wrong.append(f"{README}: the status table has no row")
    return wrong, (paths, len(steps), rows)


def script(readme):
    """The blocks of STEPS, in order, as one script for bash."""
    lines = readme.splitlines()
    found, _ = blocks(lines)
    out = []
    for number, line in enumerate(lines, 1):
        match = MARKER.match(line)
        if not match:
            continue
        block = [entry for entry in found if entry[0] == number + 1]
        if not block:
            continue
        out.append(f"printf '%s\\n' '### step: {match.group(1)}'")
        out.extend(block[0][2])
    return "\n".join(out) + "\n"


# The cases this file must answer as written, asked before every answer.
GOOD = """# x

`ci/run-all.sh` and `target/release/atomos` and `/usr/bin/atomos`, `a/<b>`.

<!-- debian-13: source -->
```sh
git clone https://example.org/x.git
cd x
```

<!-- debian-13: host -->
```sh
sudo bash ci/host-setup.sh   # the host
```

<!-- debian-13: build -->
```sh
cargo build --locked --release \\
    -p one -p two
```

<!-- debian-13: package -->
```sh
ci/release-package.sh --compile target/debian
```

## Status

| Capability | Status |
| --- | --- |
| Done | Available <!-- roadmap: M1.1 M1.2 --> |
| Half | In progress <!-- roadmap: M1.1 M1.3 --> |
| None | Planned <!-- roadmap: M1.3 --> |
"""

ROADMAP_FIXED = """| ID | Item | Days | Done | Source |
| --- | --- | --- | --- | --- |
| M1.1 | a `x | y` in it | 1 | 100 | here |
| M1.2 | b | 0.5 | 100 | here |
| M1.3 | c | 2 | 0 | here |
| M1.4 | d | 2 | soon | here |
"""

THERE = {"ci/run-all.sh", "ci/host-setup.sh", "ci/release-package.sh"}

FIXED = [
    (GOOD, []),
    (GOOD.replace("`ci/run-all.sh`", "`ci/gone.sh`"),
     ["README.md:3: `ci/gone.sh` is no file or directory of the repository"]),
    (GOOD.replace("sudo bash ci/host-setup.sh", "sudo bash ./ci/nowhere.sh"),
     ["README.md:13: `ci/nowhere.sh` is no file or directory of the repository"]),
    (GOOD.replace("<!-- debian-13: host -->\n", ""),
     ["README.md: the steps a new Debian 13 runs are source, build, package, and are source, host, build, package, each once, in that order"]),
    (GOOD.replace("<!-- debian-13: host -->\n```sh", "<!-- debian-13: host -->\n\n```sh"),
     ["README.md:11: step host is not directly above a sh block"]),
    (GOOD.replace("https://example.org/x.git", "https://elsewhere.org/x.git"),
     ["README.md:7: `git clone https://elsewhere.org/x.git` fetches from elsewhere than the workspace's repository, https://example.org/x.git"]),
    (GOOD.replace("-p one -p two", "-p one"),
     ["README.md:18: `cargo build` builds one, and the release's programs are one two (ci/release-flags.sh)"]),
    (GOOD.replace("| Half | In progress", "| Half | Available"),
     ["README.md:32: says Available, and its roadmap items (M1.1 100 %, M1.3 0 %) make it In progress"]),
    (GOOD.replace("| None | Planned", "| None | Soon"),
     ["README.md:33: \"Soon\" is no status; one of Available, In progress, Planned"]),
    (GOOD.replace("roadmap: M1.3 -->", "roadmap: M9.9 -->"),
     ["README.md:33: M9.9 is no row of docs/planning/roadmap.md"]),
    (GOOD.replace("roadmap: M1.3 -->", "roadmap: M1.4 -->"),
     ["README.md:33: M1.4 has no share done that can be read in docs/planning/roadmap.md"]),
    (GOOD.replace(" <!-- roadmap: M1.3 -->", ""),
     ["README.md:33: a status row is `| <capability> | <status> <!-- roadmap: <id> ... --> |`"]),
    (GOOD.replace("```sh\nsudo", "  ```sh\nsudo"),
     ["README.md:12: a fence starts at the line's first column, so that every reader reads the same blocks"]),
    (GOOD.replace("## Status", "## State"),
     ["README.md: no `## Status` section, the table of what is built and what is planned"]),
]

STEPS_FIXED = (
    "printf '%s\\n' '### step: source'\ngit clone https://example.org/x.git\ncd x\n"
    "printf '%s\\n' '### step: host'\nsudo bash ci/host-setup.sh   # the host\n"
    "printf '%s\\n' '### step: build'\ncargo build --locked --release \\\n    -p one -p two\n"
    "printf '%s\\n' '### step: package'\nci/release-package.sh --compile target/debian\n"
)


def fixed():
    """What FIXED answers wrongly, a line each."""
    wrong = []
    roadmap = roadmap_done(ROADMAP_FIXED)
    for readme, want in FIXED:
        got, _ = findings(readme, THERE.__contains__, "https://example.org/x", ["one", "two"], roadmap)
        if got != want:
            wrong.append(f"FAIL\ta case answers {got!r}, and should {want!r}")
    if script(GOOD) != STEPS_FIXED:
        wrong.append(f"FAIL\tthe steps are written as {script(GOOD)!r}")
    return wrong


def read(root, path):
    with open(os.path.join(root, path), encoding="utf-8") as handle:
        return handle.read()


def main(argv):
    if len(argv) != 3 or argv[1] not in ("check", "steps"):
        sys.stderr.write("usage: ci/readme.py check|steps <root>\n")
        return 3
    root = argv[2]
    wrong = fixed()
    if wrong:
        print("\n".join(wrong))
        return 1
    readme = read(root, README)
    if argv[1] == "steps":
        sys.stdout.write(script(readme))
        return 0
    repository = workspace_repository(read(root, MANIFEST))
    if repository is None:
        print(f"FAIL\t{MANIFEST} names no repository in [workspace.package]")
        return 1
    found, counted = findings(
        readme,
        lambda path: os.path.exists(os.path.join(root, path)),
        repository,
        shipped(sys.stdin.read()),
        roadmap_done(read(root, ROADMAP)),
    )
    for line in found:
        print(line)
    print("inspected {} paths, {} steps, {} rows".format(*counted))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
