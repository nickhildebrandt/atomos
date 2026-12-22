# SPDX-License-Identifier: Apache-2.0
"""An error reported to a person or a test, or made text, is said with
every cause under it (CONTRIBUTING §5d rule 39, 2026-12-14); and no
error a secret passes through holds a cause that could echo it (§6).

Read: the repository root and the Rust sources to inspect, as arguments.
Written on standard output: one finding a line, `BARE\t<where>\t<name>`,
`TEXT\t<where>\t<name>` or `SECRET\t<where>\t<type>`, and last a line
`inspected <n>` with the number of files read. Before it reads anything it
asks itself the cases in FIXED, SECRET_FIXED and DERIVATION_FIXED, and
answers with lines starting FAIL instead where one is wrong; then it puts
the incident back into the tree's own file (INCIDENT), its breaker, and
must find it there, and must find a crate a secret passes through.

An error says its cause once (§6): in its own message when the cause is a
string, as `source()` when it is an error a caller might inspect. Its
`Display` alone therefore leaves out why whenever it has a source -- a
sandbox's `Error::Io` says "the sandbox at <path>", and the full disk under
it is its source. Where an error stops being an error, it is said as
`atomos_error::said` says it: its message, then each cause under it, each
once. Every error value is held to that one form, whether it has a source
or not -- which a reading cannot know, and a source added later must not
silently go unsaid -- and anyhow's `{error:#}`, which does say the chain,
is refused for the same uniformity.

BARE is a report of one: a format string of a report -- `panic!`,
`unreachable!`, `todo!`, `unimplemented!`, an assertion's message
(proptest's among them), `print!`, `println!`, `eprint!`, `eprintln!`,
`write!` or `writeln!` to standard error or output, a log line of
`tracing`'s, a program's `say!`, `say(...)` or PID 1's `last_words(...)`,
a tool's `output.error`, `note`, `warning`, `notice` or `outcome` -- that
writes an error value bare: `{error}`, `{error:>8}`, `{error:#}`, `{}`
with `error`, `&error`, `*error`, `error.to_string()` or `error.as_ref()`
as its argument, or a `tracing` field `%error` or `cause = %error`; and
`{error:?}` in a report, since `Debug` is the fallback only of a value
that has no `Display`, and an error has one -- a `format!` of it is a
test of `Debug` itself, and is none.

TEXT is an error made a `String` by its `Display` alone: the format of a
`format!`, `anyhow!`, `bail!` or `ensure!` that writes it bare as above,
and the closure handed a `Result`'s error that answers
`error.to_string()` -- or is `ToString::to_string` -- as its value.
`error.to_string()` read further (`.contains(..)`, compared) is a test
holding the error's own message, and is none.

An error value is a name bound as `error` (§5d rule 16); or, where it is
used, a name bound by an `Err(..)` pattern -- for the body of an `if let`
or `while let`, for the block around it otherwise -- or as the parameter
of a closure handed the error of a `Result` (`unwrap_or_else`, `map_err`,
`inspect_err`, `or_else`, `map_or_else`) the use is inside, or by a `let`
whose value is a `Result`'s `expect_err(..)` or `unwrap_err()`, for the
block around it. `why` is a `String` reason by rule 16, and is not one; a
name bound by `Err(..)`, a closure or a `let` may hold a value that is no
error, and is held to `Display` alone, never to `Debug`.

SECRET is a cause an error of a crate a secret passes through holds that
is no error of the standard library's `io`, of the crate's own or of
another atomos crate's: a `#[source]` or `#[from]` field, or one named
`source`, of a type derived `Error`. A cause of another crate's -- a serde
or base64 error over the bytes it was handed -- may say that input, and
`said` would then put the secret in the journal. The atomos crates' own
errors are each read here in turn.

The crates a secret passes through are derived, never listed: each
workspace member under `crates/` that is `atomos-secret` or
`atomos-vault` (SECRET_HOLDERS), names one as a dependency its own code
is built with -- `[dependencies]` or a target's, inherited from the
workspace, a version, a dotted key, a table of its own, renamed by
`package` here or in the workspace -- or whose `src/` names
`CREDENTIALS_DIRECTORY`, systemd's credentials read by hand. A
dev-dependency reaches only tests and a build-dependency only the build
script; the code under `src/` can name neither, and neither counts.

A cause's type is read as what a `Box`, `Arc`, `Rc` or `Option` holds,
and through the file's own `use` declarations -- plain, grouped, renamed
with `as`, `self` in a group: `use atomos_archive::tar;` makes
`tar::Error` atomos's, `use base64::DecodeError as Undecoded;` makes
`Undecoded` base64's. A plain name the file does not import is the
crate's own; a glob imports no name the reading knows; a `dyn` is no
type it can know.

Comments are masked first, so that a report a comment shows is not one.
"""

import os
import re
import sys
import tomllib

COMMENT = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\"|b?'(?:[^'\\]|\\.)')", re.S)
REPORT = re.compile(
    r"\b(panic|unreachable|todo|unimplemented|assert|assert_eq|assert_ne|debug_assert"
    r"|debug_assert_eq|debug_assert_ne|prop_assert|prop_assert_eq|prop_assert_ne"
    r"|eprint|eprintln|print|println|write|writeln|say|trace|debug|info|warn|error"
    r"|format|anyhow|bail|ensure)\s*!\s*\("
    r"|(?<![.\w])(?:say|last_words)\s*\("
    r"|\boutput\s*\.\s*(?:error|note|warning|notice|outcome)\s*\(")
# How many arguments come before the message: an assertion's operands, a
# stream written to.
OPERANDS = {"assert": 1, "debug_assert": 1, "prop_assert": 1, "assert_eq": 2, "assert_ne": 2,
            "debug_assert_eq": 2, "debug_assert_ne": 2, "prop_assert_eq": 2, "prop_assert_ne": 2,
            "ensure": 1, "write": 1, "writeln": 1}
# What makes text rather than reporting it.
TEXTS = {"format", "anyhow", "bail", "ensure"}
# What writes to a stream: a report only where the stream is a person's.
STREAMS = {"write", "writeln"}
STANDARD_STREAM = re.compile(r"\b(?:stderr|stdout)\b")
TRACING = {"trace", "debug", "info", "warn", "error"}
STRING = re.compile(r"r(#*)\"(.*?)\"\1|\"((?:[^\"\\]|\\.)*)\"", re.S)
NAME = r"([a-z_][a-z0-9_]*)"
PATTERN = re.compile(r"\bErr\s*\(\s*(?:ref\s+)?(?:mut\s+)?" + NAME + r"\s*\)")
CLOSURE = re.compile(
    r"\b(?:unwrap_or_else|map_err|inspect_err|or_else|map_or_else)\s*\(\s*(?:move\s+)?\|\s*(?:mut\s+)?"
    + NAME + r"\s*(?::[^|]*)?\|")
CONVERTER = re.compile(
    r"\b(?:unwrap_or_else|map_err|or_else|map_or_else)\s*\(\s*(?:std\s*::\s*string\s*::\s*)?"
    r"ToString\s*::\s*to_string\s*[,)]")
CONDITIONAL = re.compile(r"\b(?:if|while)\s+let\s+[^;{}=]*$")
BINDING = re.compile(r"\blet\s+(?:mut\s+)?" + NAME + r"\s*(?::[^=;]*)?=(?!=)")
EXPECTED = re.compile(r"\.\s*(?:expect_err|unwrap_err)\s*$")
PLACEHOLDER = re.compile(r"\{\{|\}\}|\{([^{}]*)\}")
IDENTIFIER = re.compile(r"[&*\s]*" + NAME + r"(?:\s*\.\s*(?:to_string|as_ref)\s*\(\s*\))?\s*")
FIELD = re.compile(r"\s*(?:[a-z_][a-z0-9_.]*\s*=\s*)?%(.*)", re.S)
FORMATTED = re.compile(r"\s*&?\s*format\s*!\s*\(")
NOT_ERRORS = {"why", "_"}


def masked(text):
    """`text` with every comment blanked, lines and literals kept."""
    return COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)) if m.group(1) else m.group(0), text)


def skeleton(code):
    """`code` with every comment and literal blanked: what brackets and
    semicolons it holds are its own."""
    return COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), code)


def closing(blank, start, opening, closer):
    """The offset of what closes the bracket open at `start` in `blank`,
    or, where `start` is no bracket, of what closes the one around it."""
    depth = 0 if blank[start:start + 1] == opening else 1
    for here in range(start, len(blank)):
        if blank[here] == opening:
            depth += 1
        elif blank[here] == closer:
            depth -= 1
            if depth == 0:
                return here
    return len(blank)


def ahead(blank, start, wanted):
    """The offset of the first of `wanted` at or after `start` outside
    every bracket opened after it, or the end."""
    depth = 0
    for here in range(start, len(blank)):
        char = blank[here]
        if depth == 0 and char in wanted:
            return here
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth < 0:
                return here
    return len(blank)


def scopes(code):
    """Each name bound as an error other than by its name, with the span
    it is one in and how it was bound: an `Err(..)` pattern's body or
    block, a closure's call, a `let`'s block."""
    blank = skeleton(code)
    found = []
    for bound in PATTERN.finditer(blank):
        if CONDITIONAL.search(blank, max(0, bound.start() - 300), bound.start()):
            body = ahead(blank, bound.end(), "{;")
            end = closing(blank, body, "{", "}") if blank[body:body + 1] == "{" else body
        else:
            end = closing(blank, bound.start(), "{", "}")
        found.append((bound.group(1), bound.start(), end, "pattern"))
    for bound in CLOSURE.finditer(blank):
        opened = blank.index("(", bound.start())
        found.append((bound.group(1), bound.end(), closing(blank, opened, "(", ")"), "closure"))
    for bound in BINDING.finditer(blank):
        value = blank[bound.end():ahead(blank, bound.end(), ";")].rstrip()
        if not value.endswith(")"):
            continue
        depth, here = 0, len(value) - 1
        while here >= 0:
            depth += {")": 1, "(": -1}.get(value[here], 0)
            if depth == 0:
                break
            here -= 1
        if EXPECTED.search(value[:max(here, 0)]):
            found.append((bound.group(1), bound.start(), closing(blank, bound.start(), "{", "}"), "let"))
    # A later `let` of the name shadows it, from there on.
    shadowed = []
    for name, start, end, how in found:
        again = re.compile(r"\blet\s+(?:mut\s+)?" + name + r"\b").search(blank, start + 1, end)
        shadowed.append((name, start, again.start() if again else end, how))
    return [(name, start, end, how) for name, start, end, how in shadowed if name not in NOT_ERRORS]


def arguments(code, start):
    """The top-level arguments of the call whose `(` is at `start`, each
    with its offset, and the offset after its `)`."""
    depth, here, begun, found = 0, start, start + 1, []
    while here < len(code):
        literal = STRING.match(code, here) if code[here] in "r\"" else None
        if literal and (code[here] == "\"" or code[here + 1] in "#\""):
            here = literal.end()
            continue
        if code[here] == "'" and re.match(r"'(?:[^'\\]|\\.)'", code[here:here + 4]):
            here += re.match(r"'(?:[^'\\]|\\.)'", code[here:]).end()
            continue
        char = code[here]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0:
                found.append((code[begun:here], begun))
                return found, here + 1
        elif char == "," and depth == 1:
            found.append((code[begun:here], begun))
            begun = here + 1
        here += 1
    return found, here


def written(expression, names):
    """The error value `expression` is, of `names`, or None."""
    shown = IDENTIFIER.fullmatch(expression.strip())
    return shown.group(1) if shown and shown.group(1) in names else None


def bare(message, rest, names, reported):
    """The error values `message`, a format string, writes bare, `rest`
    its arguments; `reported` where it is a report rather than text."""
    positional = [argument.strip() for argument in rest if not re.match(r"\s*\w+\s*=[^=]", argument)]
    named = dict(re.match(r"\s*(\w+)\s*=\s*(.*)", argument, re.S).groups()
                 for argument in rest if re.match(r"\s*\w+\s*=[^=]", argument))
    found, counter = [], 0
    for placeholder in PLACEHOLDER.finditer(message):
        inside = placeholder.group(1)
        if inside is None:
            continue
        name, _, spec = inside.partition(":")
        name = name.strip()
        # A precision `.*` takes the next positional argument before the
        # value; a width or precision `1$` names one and takes none.
        if ".*" in spec:
            counter += 1
        if not name:
            expression = positional[counter] if counter < len(positional) else ""
            counter += 1
        elif name.isdigit():
            expression = positional[int(name)] if int(name) < len(positional) else ""
        else:
            expression = named.get(name, name)
        value = written(expression, names)
        # Debug is no escape for a name bound as an error (rule 16) in a
        # report; a value an Err(..) or a closure binds may have no
        # Display, and text made by Debug is a test of Debug itself.
        if value and ("?" not in spec or (value == "error" and reported)):
            found.append(value)
    return found


def message_of(rest):
    """The format string of `report` among `rest`, its offset and the
    arguments after it; or None. A `tracing` field before it is read
    as one."""
    for index, (argument, offset) in enumerate(rest):
        literal = STRING.fullmatch(argument.strip())
        if literal:
            message = literal.group(2) if literal.group(2) is not None else literal.group(3)
            return message, offset + len(argument) - len(argument.lstrip()), rest[:index], rest[index + 1:]
    return None


def findings(text):
    """Each error value `text` reports or makes text bare: its line, its
    name and which of the two."""
    code = masked(text)
    blank = skeleton(code)
    bound = scopes(code)
    found, spans, consumed = [], [], set()

    def line_of(offset):
        return code.count("\n", 0, offset) + 1

    def names_at(offset):
        return {"error"} | {name for name, start, end, _ in bound if start < offset < end}

    for report in REPORT.finditer(code):
        macro = report.group(1)
        if report.end() - 1 in consumed:
            continue
        names = names_at(report.start())
        arguments_of, after = arguments(code, report.end() - 1)
        spans.append((report.end() - 1, after))
        skip = OPERANDS.get(macro, 0)
        if macro in STREAMS and not (arguments_of and STANDARD_STREAM.search(arguments_of[0][0])):
            continue
        kind = "TEXT" if macro in TEXTS else "BARE"
        rest = arguments_of[skip:]
        # A program's say(priority, &format!(...)): the message is the
        # format's.
        for argument, offset in rest if macro is None else []:
            formatted = FORMATTED.match(argument)
            if formatted:
                consumed.add(offset + formatted.end() - 1)
                rest, _ = arguments(code, offset + formatted.end() - 1)
                break
        located = message_of(rest)
        message, offset, before, after_message = located or ("", 0, rest, [])
        if macro in TRACING:
            for argument, at in before:
                field = FIELD.fullmatch(argument)
                value = field and written(field.group(1), names)
                if value:
                    found.append((line_of(at + len(argument) - len(argument.lstrip())), value, kind))
        found += [(line_of(offset), name, kind)
                  for name in (bare(message, [a for a, _ in after_message], names, kind == "BARE") if located else [])]
    # A closure handed a Result's error that answers its Display.
    for name, start, end, how in bound:
        if how != "closure":
            continue
        for made in re.finditer(r"\b" + name + r"\s*\.\s*to_string\s*\(\s*\)(?!\s*(?:\.|==|!=))", blank[start:end]):
            at = start + made.start()
            if not any(opened < at < closed for opened, closed in spans):
                found.append((line_of(at), name, "TEXT"))
    for made in CONVERTER.finditer(blank):
        found.append((line_of(made.start()), "ToString::to_string", "TEXT"))
    return sorted(found)


FIXED = [
    # A test's helper, a match arm, an assertion's message: bare.
    ("let x = f().unwrap_or_else(|error| panic!(\"{error}\"));", [(1, "error", "BARE")]),
    ("match f() {\n    Ok(x) => x,\n    Err(failure) => panic!(\"the next run: {failure}\"),\n}",
     [(3, "failure", "BARE")]),
    ("assert!(error.to_string().contains(\"x\"), \"{error}\");", [(1, "error", "BARE")]),
    ("assert_eq!(a, b, \"{}: {}\", path.display(), &error);", [(1, "error", "BARE")]),
    ("assert_ne!(a, b, \"{0}\", error);", [(1, "error", "BARE")]),
    ("eprintln!(\"atomos: {error:#}\");\neprint!(\"{}\", error);", [(1, "error", "BARE"), (2, "error", "BARE")]),
    ("if let Err(problem) = booted {\n    say(Priority::Error, &format!(\"{problem}\"));\n}",
     [(2, "problem", "BARE")]),
    ("if let Err(problem) = booted {\n    say!(Priority::Error, \"booting: {problem}\");\n}", [(2, "problem", "BARE")]),
    ("unreachable!(\"{gone}\", gone = error);", [(1, "error", "BARE")]),
    ("output.outcome(Outcome::Failed, what, &format!(\"{}\", error));", [(1, "error", "BARE")]),
    ("tracing::info!(\"{url}: not kept: {error}\");\nprintln!(\"the sandbox: {error}\");",
     [(1, "error", "BARE"), (2, "error", "BARE")]),
    ("proptest::prop_assert!(error.to_string().starts_with(\"input\"), \"{error}\");", [(1, "error", "BARE")]),
    ("last_words(&format!(\"atomos-init: {candidate} could not be started: {error}\\n\"));",
     [(1, "error", "BARE")]),
    ("let x = f().map_err(|cause: io::Error| {\n    panic!(\"{cause}\")\n});", [(2, "cause", "BARE")]),
    # Bound by expect_err or unwrap_err, for the block around the let.
    ("{\n    let refused = open(&path).expect_err(\"full\");\n    assert!(ok, \"{refused}\");\n}\npanic!(\"{refused}\");",
     [(3, "refused", "BARE")]),
    ("let mut gone: Error = f(|x| { x }).unwrap_err();\npanic!(\"{}\", gone.to_string());", [(2, "gone", "BARE")]),
    # The ways around it the review of 2026-12-14 found: a wider
    # argument, a target, a tracing field, map_or_else, a stream, a
    # precision taken from the arguments, Debug.
    ("panic!(\"{}\", error.to_string());\npanic!(\"{}\", *error);\npanic!(\"{}\", &*error);\npanic!(\"{}\", error.as_ref());",
     [(1, "error", "BARE"), (2, "error", "BARE"), (3, "error", "BARE"), (4, "error", "BARE")]),
    ("tracing::warn!(target: \"atomos\", \"kept: {error}\");", [(1, "error", "BARE")]),
    ("tracing::warn!(%error);\ntracing::warn!(%error, \"kept\");\ntracing::error!(cause = %error, \"kept\");\ntracing::info!(?error, \"x\");",
     [(1, "error", "BARE"), (2, "error", "BARE"), (3, "error", "BARE")]),
    ("let x = r.map_or_else(|failure| panic!(\"{failure}\"), |x| x);", [(1, "failure", "BARE")]),
    ("writeln!(std::io::stderr(), \"atomos: {error}\")?;\nwrite!(io::stdout().lock(), \"{}\", error)?;",
     [(1, "error", "BARE"), (2, "error", "BARE")]),
    ("panic!(\"{:.*} {}\", 2, 1.5, error);\npanic!(\"{:2$} {}\", a, error, 4);",
     [(1, "error", "BARE"), (2, "error", "BARE")]),
    ("panic!(\"{error:?}\");\npanic!(\"{:#?}\", error);", [(1, "error", "BARE"), (2, "error", "BARE")]),
    # Made text: a format, anyhow's, a closure's Display.
    ("let x = format!(\"{error}\");\nbail!(\"{}\", error);\nlet y = anyhow!(\"{error:#}\");",
     [(1, "error", "TEXT"), (2, "error", "TEXT"), (3, "error", "TEXT")]),
    ("let x = f().map_err(|error| error.to_string())?;\nlet y = g().map_err(|refused| Error::Said(refused.to_string()));",
     [(1, "error", "TEXT"), (2, "refused", "TEXT")]),
    ("let x = f().map_err(ToString::to_string);\nlet y = f().map_err(std::string::ToString::to_string)?;",
     [(1, "ToString::to_string", "TEXT"), (2, "ToString::to_string", "TEXT")]),
    # Said whole, by Debug where no Display is known, or a reason: none.
    ("let x = f().unwrap_or_else(|error| panic!(\"{}\", said(&error)));", []),
    ("let x = f().map_err(|refusals| panic!(\"{refusals:?}\"));", []),
    ("let shown = format!(\"{error:?}\");\nassert!(shown.contains(\"kind\"), \"{shown}\");", []),
    ("let x = f().map_err(|error| said(&error));\nlet y = g().map_err(|error| said(error.as_ref()));", []),
    # A name an Err(..) bound elsewhere, past an if let's body, or a
    # closure that has ended: no error here.
    ("fn a() {\n    if let Err(other) = f() { return; }\n}\nfn b(other: &str) {\n    panic!(\"{other}\");\n}", []),
    ("if let Err(other) = f() {\n    return;\n} else {\n    panic!(\"{other}\");\n}\npanic!(\"{other}\");", []),
    ("while let Err(other) = f() {\n    panic!(\"{other}\");\n}\npanic!(\"{other}\");", [(2, "other", "BARE")]),
    ("let x = f().unwrap_or_else(|said| g(said));\npanic!(\"{said}\");", []),
    ("Err(why) => panic!(\"{why}\"),", []),
    ("panic!(\"{}\", error.kind());\npanic!(\"{refused}\");", []),
    ("assert!(said.contains(\"x\"), \"{said}: {}\", other.len());", []),
    ("panic!(\"{{error}}\");\npanic!(\"{:?} {}\", said(&error), said(&error));", []),
    # A test holding an error's own message, a value no error, a let
    # that is not the error, a stream no person reads: none.
    ("assert!(r.is_err_and(|error| error.to_string().contains(\"x\")));\n"
     "let x = f().map_err(|error| error.to_string() == \"x\");", []),
    ("let x = size.map_or_else(|| none.to_owned(), |size| size.to_string());", []),
    ("let refused = f().expect_err(\"x\").to_string();\npanic!(\"{refused}\");", []),
    ("let said = f().expect_err(\"x\");\nlet said = format!(\"{}\", g(&said));\npanic!(\"{said}\");", []),
    ("writeln!(formatter, \"{error}\")?;\nwrite!(file, \"{}\", error)?;", []),
    # In a comment, or a literal that is no format: none.
    ("// panic!(\"{error}\")\nlet text = \"panic!(\\\"{error}\\\")\";", []),
    ("assert_eq!(x, \"{error}\");", []),
]


# The incident (2026-12-14): the sandbox's test that said only "the next
# run: the sandbox at .../2330087-0" of a full disk. Put back as it was
# written, in the file as it is now, the reading must find it there.
INCIDENT = (
    "crates/atomos-engine/tests/sandbox.rs",
    'panic!("the next run: {}", atomos_error::said(&error))',
    'panic!("the next run: {error}")',
)

# The crates that hold a secret: a crate that is one of them, or names one
# as a dependency its own code is built with, is one a secret passes
# through; and so is one that reads systemd's credentials by hand.
SECRET_HOLDERS = {"atomos-secret", "atomos-vault"}
CREDENTIALS = re.compile(r"\bCREDENTIALS_DIRECTORY\b")
DERIVED = re.compile(r"#\s*\[\s*derive\s*\([^)]*\b(?:thiserror\s*::\s*)?Error\b[^)]*\)\s*\]")
CAUSE = re.compile(r"#\s*\[\s*(?:source|from)\s*\]\s*(?:#\s*\[[^\]]*\]\s*)*(?:pub\b\s*(?:\([^)]*\)\s*)?)?"
                   r"(?:[a-z_][a-z0-9_]*\s*:(?!:)\s*)?|\bsource\s*:(?!:)\s*")
ADMITTED = re.compile(r"(?:std\s*::\s*)?io\s*::\s*Error|(?:crate|super|self|atomos_[a-z_]+)\s*::.*")
WRAPPER = re.compile(r"(?:(?:std|alloc|core)::(?:boxed|sync|rc|option)::)?(?:Box|Arc|Rc|Option)<(.*)>")
USE = re.compile(r"(?<![\w$])use\s+([^;]*);")


def dependencies(manifest, workspace):
    """The packages a manifest's own code is built with, by their package
    names: `[dependencies]` and each target's, a renamed one by its
    `package`, one inherited from the workspace by the workspace's entry.
    A dev-dependency reaches only tests, a build-dependency only the build
    script; the code under `src/` can name neither."""
    inherited = workspace.get("workspace", {}).get("dependencies", {})
    tables = [manifest.get("dependencies", {})]
    tables += [target.get("dependencies", {}) for target in manifest.get("target", {}).values()]
    names = set()
    for table in tables:
        for key, entry in table.items():
            entry = entry if isinstance(entry, dict) else {}
            origin = inherited.get(key, {}) if entry.get("workspace") is True else {}
            origin = origin if isinstance(origin, dict) else {}
            names.add(entry.get("package") or origin.get("package") or key)
    return names


def secret_crate(manifest, sources, workspace=""):
    """Why a secret passes through the crate of the manifest `manifest`
    (TOML text) whose `src/` holds the Rust texts `sources`, under the
    workspace manifest `workspace`; or None. A pure reading: no tree."""
    package = tomllib.loads(manifest)
    name = package.get("package", {}).get("name", "")
    if name in SECRET_HOLDERS:
        return f"is {name}"
    held = sorted(dependencies(package, tomllib.loads(workspace)) & SECRET_HOLDERS)
    if held:
        return "depends on " + " and ".join(held)
    if any(CREDENTIALS.search(masked(text)) for text in sources):
        return "reads CREDENTIALS_DIRECTORY"
    return None


def secret_crates(root):
    """Each crate under `root`'s `crates/` a secret passes through, as the
    prefix of its `src/`, with why."""
    found = {}
    with open(os.path.join(root, "Cargo.toml"), encoding="utf-8") as handle:
        workspace = handle.read()
    crates = os.path.join(root, "crates")
    for crate in sorted(os.listdir(crates)):
        manifest = os.path.join(crates, crate, "Cargo.toml")
        if not os.path.isfile(manifest):
            continue
        sources = []
        for at, _, files in os.walk(os.path.join(crates, crate, "src")):
            for file in sorted(name for name in files if name.endswith(".rs")):
                with open(os.path.join(at, file), encoding="utf-8") as handle:
                    sources.append(handle.read())
        with open(manifest, encoding="utf-8") as handle:
            why = secret_crate(handle.read(), sources, workspace)
        if why:
            found[f"crates/{crate}/src/"] = why
    return found


def imports(code):
    """Each name `code`'s `use` declarations bring in, with the paths it
    stands for: `use a::b;`, `use a::{b, c::{self, d}};`, `use a::b as c;`.
    A glob brings in no name the reading knows; thiserror's `Error` is a
    derive macro, and leaves the crate's own `Error` its name."""
    found = {}

    def walk(prefix, tree):
        depth, begun, items = 0, 0, []
        for here, char in enumerate(tree + ","):
            depth += {"{": 1, "}": -1}.get(char, 0)
            if char == "," and depth == 0:
                items.append(tree[begun:here])
                begun = here + 1
        for item in filter(None, items):
            if "{" in item:
                walk(prefix + item[:item.index("{")], item[item.index("{") + 1:item.rindex("}")])
                continue
            path, _, alias = item.partition("@")
            path = (prefix + path).lstrip(":")
            if path.endswith("::self"):
                path = path[:-len("::self")]
            name = alias or path.split("::")[-1]
            if name not in ("*", "_") and not path.startswith("thiserror::"):
                found.setdefault(name, set()).add(path)

    for declared in USE.finditer(code):
        walk("", re.sub(r"\s+", "", re.sub(r"\s+as\s+", "@", declared.group(1))))
    return found


# The most segments a path read through imports grows to: an import of a
# name by itself (`use tar::tar;`) or two that import each other would grow
# it for ever; a path that long is kept as it stands.
LONGEST_PATH = 16


def resolved(kind, imported):
    """The paths `kind` stands for, its first segment read through what
    the file imports; itself where the file imports no such name."""
    kinds, seen = {kind}, set()
    while kinds - seen:
        current = (kinds - seen).pop()
        seen.add(current)
        first, _, rest = current.partition("::")
        if first in imported and current.count("::") < LONGEST_PATH:
            kinds.discard(current)
            kinds |= {origin + ("::" + rest if rest else "") for origin in imported[first]}
    return kinds


def admitted(kind, modules, imported=None):
    """Whether a cause of type `kind` is one of `std::io`'s or atomos's:
    a `Box`, `Arc`, `Rc` or `Option` read as what it holds; read through
    the file's imports `imported`, a path into this crate or another
    atomos crate, or a name the crate defines. A `dyn` is none."""
    wrapped = WRAPPER.fullmatch(kind)
    while wrapped:
        kind = wrapped.group(1)
        wrapped = WRAPPER.fullmatch(kind)
    for path in resolved(kind.lstrip(":"), imported or {}):
        if ADMITTED.fullmatch(path):
            continue
        if "::" in path:
            if path.split("::")[0] not in modules:
                return False
        elif re.fullmatch(r"[A-Z]\w*", path) is None:
            return False
    return True


def causes(text, modules):
    """Each cause type a derived error of `text` holds that is no error of
    `std::io`'s or of atomos's, with its line; `modules` the names of the
    crate's own modules."""
    code = skeleton(masked(text))
    imported = imports(code)
    found = []
    for derived in DERIVED.finditer(code):
        body = ahead(code, derived.end(), "{(;")
        if code[body:body + 1] not in "{(":
            continue
        end = closing(code, body, code[body], "}" if code[body] == "{" else ")")
        for cause in CAUSE.finditer(code, body, end):
            stop = ahead(code, cause.end(), ",)}")
            # Spaces go, but the one between two words: `dyn Error`.
            typed = code[cause.end():min(stop, end)].strip()
            kind = re.sub(r"\s+", "", re.sub(r"(?<=\w)\s+(?=\w)", "\0", typed)).replace("\0", " ")
            if kind and not admitted(kind, modules, imported):
                found.append((code.count("\n", 0, cause.start()) + 1, kind))
    return found


SECRET_FIXED = [
    ("#[derive(Debug, thiserror::Error)]\npub enum Error {\n    #[error(\"x\")]\n    Read(#[source] std::io::Error),\n"
     "    #[error(\"y\")]\n    Vault(#[from] atomos_vault::Error),\n    #[error(\"z\")]\n    Told(#[from] crate::peer::Untold),\n"
     "    #[error(\"w\")]\n    Local(#[from] secrets::Malformed),\n    #[error(\"v\")]\n    Mine(#[source] Unread),\n}", []),
    ("#[derive(Debug, Error)]\npub enum Error {\n    #[error(\"the key\")]\n    Key(#[source] base64::DecodeError),\n"
     "    #[error(\"the file\")]\n    File {\n        path: PathBuf,\n        source: serde_json::Error,\n    },\n}",
     [(4, "base64::DecodeError"), (8, "serde_json::Error")]),
    ("#[derive(Debug, thiserror::Error)]\n#[error(\"x\")]\npub struct Unread {\n    #[source]\n    cause: toml::de::Error,\n}", [(4, "toml::de::Error")]),
    ("#[derive(Debug)]\npub struct Plain {\n    source: serde_json::Error,\n}", []),
    # Read through the file's imports: plain, grouped, renamed, self and
    # super; a foreign name imported plain or renamed is found, a module
    # neither imported nor the crate's is foreign.
    ("use atomos_archive::tar;\nuse atomos_x::{a, b::{self, Closed}};\nuse atomos_cryptography::tls as secure;\n"
     "use self::inner::Fault;\nuse super::peer;\nuse std::io::{self, Read};\n"
     "#[derive(Debug, Error)]\npub enum Error {\n"
     "    A(#[from] tar::Error),\n    B(#[source] a::Error),\n    C(#[source] b::Error),\n    D(#[from] Closed),\n"
     "    E(#[from] secure::Error),\n    F(#[from] Fault),\n    G(#[from] peer::Refused),\n"
     "    H(#[source] io::Error),\n}", []),
    ("use base64::DecodeError as Undecoded;\nuse serde_json as json;\nuse openssl::error::{self as stack};\n"
     "#[derive(Debug, Error)]\npub enum Error {\n    A(#[source] Undecoded),\n    B(#[from] json::Error),\n"
     "    C(#[from] stack::ErrorStack),\n    D(#[from] tar::Error),\n}",
     [(6, "Undecoded"), (7, "json::Error"), (8, "stack::ErrorStack"), (9, "tar::Error")]),
    # thiserror's Error is a derive macro: the crate's own Error keeps its
    # name.
    ("use thiserror::Error;\n#[derive(Debug, Error)]\npub enum Outer {\n    Inner(#[from] Error),\n}", []),
    # A Box, an Arc, an Rc, an Option read as what it holds; a dyn is none.
    ("use atomos_cryptography::tls;\n#[derive(Debug, Error)]\npub enum Error {\n    A(#[from] Box<atomos_x::Error>),\n"
     "    B(#[source] std::sync::Arc<tls::Error>),\n    C(#[from] Rc<Option<Box<Unread>>>),\n"
     "    D(#[source] Box<base64::DecodeError>),\n"
     "    E {\n        source: Option<Arc<dyn std::error::Error + Send + Sync>>,\n    },\n}",
     [(7, "Box<base64::DecodeError>"), (9, "Option<Arc<dyn std::error::Error+Send+Sync>>")]),
    # An import of a name by itself, and two that import each other, read
    # to an end: what neither makes atomos's is foreign.
    ("use tar::tar;\nuse a::b;\nuse b::a;\n#[derive(Debug, Error)]\npub enum Error {\n"
     "    A(#[from] tar::Error),\n    B(#[source] a::Error),\n}",
     [(6, "tar::Error"), (7, "a::Error")]),
    # A visibility before a field's type or name is no part of the type.
    ("#[derive(Debug, Error)]\n#[error(\"x\")]\npub struct Sessionless(#[source] pub atomos_peer::Refusal);\n"
     "#[derive(Debug, Error)]\n#[error(\"y\")]\npub struct Unread {\n"
     "    #[source]\n    pub(crate) cause: serde_json::Error,\n}",
     [(7, "serde_json::Error")]),
]


# Each a manifest, the texts of its src/, the workspace's manifest, and why
# a secret passes through the crate, or None.
CRATE = "[package]\nname = \"atomos-a\"\n"
DERIVATION_FIXED = [
    # Every spelling of a dependency on a holder: inherited, a version, a
    # dotted key, a table of its own, renamed, renamed by the workspace,
    # a target's.
    (CRATE + "[dependencies]\natomos-secret = { workspace = true }\n", [], "", "depends on atomos-secret"),
    (CRATE + "[dependencies]\natomos-vault = \"0.1\"\natomos-secret.workspace = true\n", [], "",
     "depends on atomos-secret and atomos-vault"),
    (CRATE + "[dependencies.atomos-vault]\nworkspace = true\n", [], "", "depends on atomos-vault"),
    (CRATE + "[dependencies]\nsealed = { package = \"atomos-secret\", path = \"../atomos-secret\" }\n", [], "",
     "depends on atomos-secret"),
    (CRATE + "[dependencies]\nsealed = { workspace = true }\n", [],
     "[workspace.dependencies]\nsealed = { package = \"atomos-vault\", path = \"crates/atomos-vault\" }\n",
     "depends on atomos-vault"),
    (CRATE + "[target.'cfg(target_os = \"linux\")'.dependencies]\natomos-secret = { workspace = true }\n", [], "",
     "depends on atomos-secret"),
    # A holder itself; systemd's credentials read by hand.
    ("[package]\nname = \"atomos-vault\"\n", [], "", "is atomos-vault"),
    (CRATE, ["fn f() {}", "let at = std::env::var_os(\"CREDENTIALS_DIRECTORY\");"], "", "reads CREDENTIALS_DIRECTORY"),
    # A test's, a build script's, a comment's: none.
    (CRATE + "[dev-dependencies]\natomos-secret = { workspace = true }\n"
     "[target.'cfg(unix)'.dev-dependencies]\natomos-vault = { workspace = true }\n", [], "", None),
    (CRATE + "[build-dependencies]\natomos-vault = { workspace = true }\n[dependencies]\natomos-error = \"0.1\"\n",
     ["// systemd hands the key in CREDENTIALS_DIRECTORY"], "", None),
]


def selftest():
    """The FIXED cases this reading answers wrongly, as FAIL lines."""
    wrong = [f"FAIL\tthe reading says {findings(source)} of {source!r}, where it must say {expected}"
             for source, expected in FIXED if findings(source) != expected]
    wrong += [f"FAIL\tthe reading of causes says {causes(source, {'secrets'})} of {source!r}, "
              f"where it must say {expected}"
              for source, expected in SECRET_FIXED if causes(source, {"secrets"}) != expected]
    return wrong + [f"FAIL\tthe derivation says {secret_crate(manifest, sources, workspace)!r} of {manifest!r} "
                    f"with {sources!r} under {workspace!r}, where it must say {expected!r}"
                    for manifest, sources, workspace, expected in DERIVATION_FIXED
                    if secret_crate(manifest, sources, workspace) != expected]


def breakers(root, secret):
    """The incident put back into the tree's own file, as FAIL lines where
    the reading does not find it at its line, or the file no longer holds
    the site; and a FAIL line where the derivation finds no crate a secret
    passes through in the tree, `secret` -- where it read nothing."""
    if not secret:
        return [f"FAIL\tthe derivation finds no crate a secret passes through under {root}/crates"]
    where, said, bare_ = INCIDENT
    with open(os.path.join(root, where), encoding="utf-8") as handle:
        text = handle.read()
    if text.count(said) != 1:
        return [f"FAIL\tthe breaker's site, {said}, is not in {where} once: move the breaker with it"]
    line = text[:text.index(said)].count("\n") + 1
    found = findings(text.replace(said, bare_))
    if found != [(line, "error", "BARE")]:
        return [f"FAIL\tthe breaker, {bare_} put back at {where}:{line}, is read as {found}"]
    return []


def modules_of(root, crate):
    """The names of the modules of `crate`'s `src/`, at any depth."""
    names = set()
    for _, directories, files in os.walk(os.path.join(root, crate)):
        names.update(directories)
        names.update(name[:-3] for name in files if name.endswith(".rs"))
    return names


def main():
    root, paths = sys.argv[1], sys.argv[2:]
    secret = secret_crates(root)
    wrong = selftest() + breakers(root, secret)
    if wrong:
        print("\n".join(wrong))
        sys.exit(1)
    inspected = 0
    for path in paths:
        where = os.path.relpath(path, root)
        if not where.startswith("crates/"):
            continue
        inspected += 1
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        for line, name, kind in findings(text):
            print(f"{kind}\t{where}:{line}\t{name}")
        for crate in secret:
            if where.startswith(crate):
                for line, kind in causes(text, modules_of(root, crate)):
                    print(f"SECRET\t{where}:{line}\t{kind}")
    print(f"inspected {inspected}")


if __name__ == "__main__":
    main()
