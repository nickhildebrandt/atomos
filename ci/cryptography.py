#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The cryptography audit of the contract stage (CONTRIBUTING section 4,
"The one cryptography crate"; decision 0074).

`atomos-cryptography` is the one crate of the workspace that chooses
cryptography. The rule is held on what Cargo resolved, never on what a
manifest's text seems to say (the standard's section 5.4, rule 1): `cargo
metadata --all-features` of both workspaces -- the main one and `fuzz/` --
gives every dependency edge with the name the dependent's code calls it by,
whichever section, target or feature declared it, and however it was
renamed, in the member's manifest or the workspace's.

- **The crates** (`ci/cryptography-crates.tsv`, rule 2). Every package of
  either lock that is cryptographic -- by its crates.io category
  `cryptography`, by a `links` key naming a native cryptography library, or
  by a name of the lexicon below -- is a row, with its kind: `policy` (what
  atomos-cryptography is built on), `legacy` (read-only, standing exception
  EX-7), `memory` (a secret's memory: wiping, constant time) or
  `non-security`. An unlisted one fails, whatever its name.
- **The edges** (`ci/cryptography-dependents.tsv`, `dependency` rows). Every
  edge into a cryptographic package that is not `memory` -- from a member of
  either workspace but atomos-cryptography, or from a package that is not
  cryptographic itself, which is how a crate pulls cryptography in
  transitively -- is a row `dependent/package` with its kind (`normal`,
  `build`, `dev`); a row admits that kind alone.
- **The files** (`file` rows). A member with such an edge can name the
  package in its code; every Rust file that does -- by a path from the
  crate's root, `::openssl::`, `use {openssl, ..}` or `extern crate`, under
  the name the member gave it -- is a row with its scope: `test` where every
  naming is test code (`tests/`, a `#[cfg(test)]` or `#[test]` item, or a
  module only those declare), `code` where any is not, `public` where the
  file's public API hands a cryptographic type on. A row admits its scope
  and the narrower ones. A member without the edge cannot name the package:
  the compiler refuses it, so nothing else needs reading.
- **The policy's own API.** atomos-cryptography hands no cryptographic
  crate's type to its dependents: no `pub` item of its code names one, so
  that a crate without a row holds no OpenSSL object to call.
- **Each row's end** is an item of the standard's phase-2 plan (`phase 2,
  item 4`), a standing exception `policy.rs` defines (`EX-n`), `test` for a
  test's own reference or fixture, `audit` for the TLS checker, or
  `non-security` for a third party's edge; `test` admits test code alone.
- **The list only shrinks.** A `dependency` row of a member's or a `file`
  row that is not at the base the `affected` stage compares against, or a
  scope wider than the base's, fails; a row that matches nothing fails.

    python3 -I ci/cryptography.py dependents <repository> <metadata.json> \
        <fuzz-metadata.json> [<base dependents.tsv>]

prints one line per finding, `<what>\t<why>`, and exits 1 where there is
one, 0 where there is none, 2 where it cannot read what it is to check.
"""

import json
import re
import sys
from pathlib import Path

# The one crate that binds OpenSSL (decision 0261): rust-openssl adopted,
# where every `unsafe` that touches the library is. It is cryptographic by
# its name, and no member but the policy may depend on it at all -- not by a
# row of the list, which admits nothing here: a crate asks the policy.
BOUNDARY = "atomos-openssl"

# The TLS checker's handshake, which offers what the policy refuses (Q-249,
# decisions 0074 and 0261): the policy's module `tls::audit`, compiled with
# its feature `audit`, which one member alone enables and names.
AUDIT_FEATURE = "audit"
AUDITOR = "atomos-testd"

# The lexicon: crates that do cryptography by their names -- OpenSSL and its
# bindings, the RustCrypto family, the other libraries of cryptography in
# Rust's ecosystem, and the sources of randomness a crate could draw from
# without the policy. A crate's category or `links` is the first net; the
# lexicon catches what carries neither.
LEXICON = frozenset(
    {
        "aead", "aes", "aes-gcm", "aes-gcm-siv", "aes-kw", "aes-siv", "age",
        "argon2", "aws-lc-rs", "aws-lc-sys", "balloon-hash", "bcrypt",
        "blake2", "blake3", "blowfish", "boring", "boring-sys", "camellia",
        "cast5", "ccm", "chacha20", "chacha20poly1305", "cipher", "cmac",
        "crypto-bigint", "crypto-common", "crypto_box", "crypto_secretbox",
        "ctr", "curve25519-dalek", "der", "des", "digest", "dsa", "ecdsa",
        "ed25519", "ed25519-dalek", "ed448", "ed448-goldilocks", "elliptic-curve",
        "fastrand", "foreign-types", "getrandom", "gost94", "hkdf", "hmac",
        "hpke", "k256", "libcrux", "libsodium-sys", "md-5", "md2", "md4",
        "md5", "ml-dsa", "ml-kem", "native-tls", "oqs", "oqs-sys", "openssl",
        "openssl-macros", "openssl-sys", "orion", "p224", "p256", "p384",
        "p521", "pbkdf2", "pgp", "pkcs1", "pkcs8", "poly1305", "polyval",
        "rand", "rand_chacha", "rand_core", "rand_hc", "rand_isaac", "rc2",
        "rc4", "rcgen", "ring", "ripemd", "rsa", "rustls", "rustls-pki-types",
        "rustls-webpki", "salsa20", "scrypt", "sec1", "sequoia-openpgp",
        "sha1", "sha1-checked", "sha1_smol", "sha2", "sha3", "signature",
        "slh-dsa", "sm3", "sm4", "sodiumoxide", "spki", "ssh-cipher",
        "ssh-key", "streebog", "tiger", "twofish", "universal-hash",
        "webpki", "webpki-roots", "whirlpool", "x25519-dalek", "x448",
        "x509-cert", "x509-parser", "yescrypt", "zeroize", "secrecy", "subtle",
        BOUNDARY,
    }
)

# Crates whose name begins so are cryptographic too.
PREFIXES = ("pqcrypto", "rustls-", "tokio-openssl", "openssl-", "libcrux-")

# `links` keys of native cryptography libraries.
LINKS = re.compile(
    r"^(openssl|ssl|crypto|sodium|aws_lc|aws-lc|boringssl|bssl|mbedtls|wolfssl"
    r"|gnutls|nettle|gcrypt|oqs|ring_core|ring-core|botan)",
    re.IGNORECASE,
)

# The crate that is the policy.
POLICY = "atomos-cryptography"

# Packages that are development throughout -- built for the fuzzer, shipped
# nowhere: their edges are held as `dev`, their files as test code.
DEVELOPMENT = frozenset({"atomos-fuzz"})

CRATE_KINDS = ("policy", "legacy", "memory", "non-security")
ROW_KINDS = ("dependency", "file")
DEPENDENCY_SCOPES = ("dev", "build", "normal")
FILE_SCOPES = ("test", "code", "public")
ENDS = re.compile(r"^(phase 2, items? (?P<items>[0-9a-z ,]+)|(?P<ex>EX-[0-9]+b?)|test|audit|non-security)$")
# The items of the standard's phase-2 plan (its section 6): 1 to 28, and 1a.
ITEMS = frozenset([str(item) for item in range(1, 29)] + ["1a"])


# -- Rust, read as tokens --------------------------------------------------

IDENT = re.compile(r"(?:r#)?[A-Za-z_][A-Za-z0-9_]*")
NUMBER = re.compile(r"[0-9][0-9A-Za-z_]*")
CHAR = re.compile(r"'(?:\\(?:u\{[0-9A-Fa-f]{1,6}\}|x[0-9A-Fa-f]{2}|.)|[^\\'\n])'")


def tokens(text):
    """The tokens of a Rust source, `(text, line)` each, without comments,
    string, byte-string and character literals -- what a path can be
    named in. A lifetime is its quote alone and its name."""
    found = []
    at, line, end = 0, 1, len(text)
    while at < end:
        char = text[at]
        if char == "\n":
            line += 1
            at += 1
        elif char.isspace():
            at += 1
        elif text.startswith("//", at):
            stop = text.find("\n", at)
            at = end if stop < 0 else stop
        elif text.startswith("/*", at):
            depth, at = 1, at + 2
            while at < end and depth:
                if text.startswith("/*", at):
                    depth, at = depth + 1, at + 2
                elif text.startswith("*/", at):
                    depth, at = depth - 1, at + 2
                else:
                    line += text[at] == "\n"
                    at += 1
        elif raw := re.match(r'(?:b|c)?r(#*)"', text[at : at + 300]):
            closing = '"' + raw.group(1)
            stop = text.find(closing, at + raw.end())
            stop = end if stop < 0 else stop + len(closing)
            line += text.count("\n", at, stop)
            at = stop
        elif text.startswith('"', at) or (
            char in "bc" and text.startswith('"', at + 1)
        ):
            at = text.index('"', at) + 1
            while at < end and text[at] != '"':
                line += text[at] == "\n"
                at += 2 if text[at] == "\\" else 1
            at += 1
        elif char == "b" and (literal := CHAR.match(text, at + 1)):
            at = literal.end()
        elif char == "'":
            literal = CHAR.match(text, at)
            at = literal.end() if literal else at + 1
        elif ident := IDENT.match(text, at):
            found.append((ident.group(0).removeprefix("r#"), line))
            at = ident.end()
        elif number := NUMBER.match(text, at):
            at = number.end()
        elif text.startswith("::", at):
            found.append(("::", line))
            at += 2
        else:
            found.append((char, line))
            at += 1
    return found


def closing(words, at):
    """The index past the item that begins at `at`: its `;`, or the `}`
    that closes its first brace, whichever comes first outside brackets."""
    depth = 0
    while at < len(words):
        word = words[at]
        if word in "([":
            depth += 1
        elif word in ")]":
            depth -= 1
        elif word == ";" and depth == 0:
            return at + 1
        elif word == "{" and depth == 0:
            braces = 0
            while at < len(words):
                braces += {"{": 1, "}": -1}.get(words[at], 0)
                at += 1
                if braces == 0:
                    return at
        at += 1
    return at


def attribute(words, at):
    """The attribute at `at` (`#[..]` or `#![..]`): `(inner, its words, the
    index past it)`, or None where none begins there."""
    if words[at] != "#":
        return None
    inner = at + 1 < len(words) and words[at + 1] == "!"
    start = at + 2 if inner else at + 1
    if start >= len(words) or words[start] != "[":
        return None
    depth, stop = 0, start
    while stop < len(words):
        depth += {"[": 1, "]": -1}.get(words[stop], 0)
        stop += 1
        if depth == 0:
            break
    return inner, words[start + 1 : stop - 1], stop


def testing(inside):
    """Whether an attribute's words make its item test code: `test`, or a
    `cfg` that asks for `test` and negates nothing."""
    return inside == ["test"] or (
        inside[:1] == ["cfg"] and "test" in inside and "not" not in inside
    )


def scopes(words):
    """Which tokens are test code, as a list of booleans; whether the whole
    file is (`#![cfg(test)]`); and the modules declared without a body,
    `(name, test)` each, which are files of their own."""
    test = [False] * len(words)
    whole = False
    declared = []
    at = 0
    while at < len(words):
        found = attribute(words, at)
        if found is None:
            if words[at] == "mod" and at + 2 < len(words) and words[at + 2] == ";":
                declared.append((words[at + 1], test[at]))
            at += 1
            continue
        inner, inside, past = found
        if not testing(inside):
            at = past
            continue
        if inner:
            whole = True
            at = past
            continue
        item = past
        while (more := attribute(words, item)) is not None:
            item = more[2]
        stop = closing(words, item)
        for index in range(at, stop):
            test[index] = True
        if item + 2 < len(words) and words[item] == "mod" and words[item + 2] == ";":
            declared.append((words[item + 1], True))
        elif "mod" in words[item : item + 3]:
            # A module with a body, `pub(crate) mod x;` among them.
            name_at = words.index("mod", item) + 1
            if name_at + 1 < len(words) and words[name_at + 1] == ";":
                declared.append((words[name_at], True))
        at = stop
    return test, whole, declared


# The keywords a path from the root can follow, `use ::openssl` and the like.
KEYWORDS = frozenset(
    "as async await break const dyn else enum fn for if impl in let loop match mod move mut "
    "pub ref return static struct trait type unsafe use where while".split()
)


def rooted(words, at):
    """Whether the identifier at `at` begins a path from the crate graph's
    root: not the tail of `a::b`, `crate::b` or `<T>::b`."""
    if at > 0 and words[at - 1] == "::":
        before = words[at - 2] if at >= 2 else ""
        return before in KEYWORDS or not (IDENT.fullmatch(before) or before == ">")
    return True


def namings(words, names):
    """The indices at which one of the crates `names` is named: a rooted
    path into it (`openssl::`, `::openssl::`), a `use` of it, alone or in a
    group (`use openssl;`, `use {openssl, x}`), or `extern crate`."""
    found = []
    in_use = False
    for at, word in enumerate(words):
        if word == "use":
            in_use = True
        elif word == ";":
            in_use = False
        if word not in names or not rooted(words, at):
            continue
        following = words[at + 1] if at + 1 < len(words) else ""
        before = words[at - 1] if at else ""
        if before == "::" and at >= 2:
            before = words[at - 2]
        if following == "::":
            found.append(at)
        elif in_use and before in ("use", "{", ","):
            found.append(at)
        elif before == "crate" and at >= 2 and words[at - 2] == "extern":
            found.append(at)
    return found


def imported(words, names):
    """The names a file binds from the crates `names` by `use`: each leaf,
    or its alias. A glob binds nothing that can be followed."""
    bound = set()
    at = 0
    while at < len(words):
        if words[at] != "use":
            at += 1
            continue
        stop = words.index(";", at) if ";" in words[at:] else len(words)
        statement = words[at + 1 : stop]
        if statement[:1] == ["::"]:
            statement = statement[1:]
        if statement and statement[0] in names:
            for index, word in enumerate(statement):
                ahead = statement[index + 1] if index + 1 < len(statement) else ""
                if word == "as" and IDENT.fullmatch(ahead):
                    bound.add(ahead)
                elif IDENT.fullmatch(word) and ahead in (",", "}", "") and (
                    index == 0 or statement[index - 1] != "as"
                ):
                    if word == "self":
                        continue
                    bound.add(word)
        at = stop + 1
    return bound


def declaration(words, at):
    """The words of the public declaration at `at` (`pub` not followed by a
    restriction) that a dependent sees: an enum's or a trait's whole body,
    every part of which is as public as it is; a struct's head, whose public
    fields say `pub` of their own; a function's signature; a type's, a
    constant's or a `use`'s whole; a field's type."""
    kind_at = at + 1
    while kind_at + 1 < len(words) and words[kind_at] in ("const", "unsafe", "async", "extern"):
        if words[kind_at] == "const" and words[kind_at + 1] != "fn":
            break
        kind_at += 1
    kind = words[kind_at] if kind_at < len(words) else ""
    if kind in ("enum", "trait"):
        return words[at : closing(words, at)]
    if kind == "mod":
        return []
    ends = {
        "struct": ("(", "{", ";"),
        "union": ("{",),
        "fn": ("{", ";"),
        "use": (";",),
        "type": (";",),
        "static": (";",),
        "const": (";",),
    }.get(kind, (",", "}"))
    depth = 0
    stop = at
    while stop < len(words):
        word = words[stop]
        if depth == 0 and word in ends:
            break
        if word in "([{":
            depth += 1
        elif word in ")]}":
            depth -= 1
            if depth < 0:
                break
        stop += 1
    return words[at:stop]


def exposures(words, test, names):
    """The lines at which a public declaration of code names a type of the
    crates `names`, by a path into one or by a name imported from one."""
    bound = imported(words, names)
    found = []
    for at, word in enumerate(words):
        if word != "pub" or test[at]:
            continue
        if at + 1 < len(words) and words[at + 1] == "(":
            continue
        declared = declaration(words, at)
        if namings(declared, names) or bound.intersection(declared):
            found.append(at)
    return found


# -- What Cargo resolved ---------------------------------------------------


def cryptographic(package):
    """Whether a package of `cargo metadata` does cryptography: by its
    category, by its native library, or by its name."""
    name = package["name"]
    return (
        "cryptography" in package.get("categories", [])
        or bool(package.get("links") and LINKS.match(package["links"]))
        or name in LEXICON
        or name.startswith(PREFIXES)
    )


def edges(metadata):
    """Each edge of the resolved graph: `(dependent, package, its name in
    the dependent's code, kind)`, the kind `normal`, `build` or `dev` --
    one per kind the edge is declared under, any target."""
    named = {package["id"]: package for package in metadata["packages"]}
    for node in metadata["resolve"]["nodes"]:
        dependent = named[node["id"]]["name"]
        for dependency in node["deps"]:
            package = named[dependency["pkg"]]["name"]
            kinds = {kind["kind"] or "normal" for kind in dependency["dep_kinds"]}
            for kind in sorted(kinds):
                if dependent in DEVELOPMENT:
                    kind = "dev"
                yield dependent, package, dependency["name"], kind


def members(metadata):
    """Each member of a workspace: its name and its directory."""
    named = {package["id"]: package for package in metadata["packages"]}
    for member in metadata["workspace_members"]:
        package = named[member]
        yield package["name"], Path(package["manifest_path"]).parent


# -- The two tables --------------------------------------------------------


def table(path, width, kinds):
    """The rows of a table of `width` fields apart by tabs, the first of
    `kinds`: `(fields..., line)` each."""
    found = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        # A debt's and a grant's columns, which the driver's rule C-LISTS-1 holds
        # (CONTRIBUTING §10), passed over.
        fields = [field for field in line.split("\t") if not field.startswith(("until: ", "row: ", "granted: "))]
        if len(fields) != width or fields[0 if width == 5 else 1] not in kinds or not all(fields):
            raise ValueError(
                f"{path.name}:{number}: a row is {width} fields apart by tabs, the "
                f"{'first' if width == 5 else 'second'} one of {', '.join(kinds)}"
            )
        found.append((*fields, number))
    return found


def exceptions(root):
    """The standing exceptions `policy.rs` defines, as the lists write them."""
    source = (root / "crates" / POLICY / "src" / "policy.rs").read_text(encoding="utf-8")
    return set(re.findall(r'=> "(EX-[0-9]+b?)"', source))


def unended(ends, scope, standing):
    """What is wrong with a row's end, or None."""
    matched = ENDS.match(ends)
    if not matched:
        return (
            f"{ends!r} is no end: a phase-2 item, EX-n, test, audit or non-security"
        )
    if matched.group("ex") and matched.group("ex") not in standing:
        return f"{ends} is no standing exception of policy.rs's"
    if matched.group("items"):
        items = re.split(r", | and | to ", matched.group("items"))
        unknown = [item for item in items if item not in ITEMS]
        if unknown:
            return f"phase 2 has no item {', '.join(unknown)}"
    if ends == "test" and scope not in ("test", "dev"):
        return f"`test` ends test code alone, and the row admits {scope}"
    return None


def widest(scopes_found):
    """The widest of the scopes found."""
    return max(scopes_found, key=FILE_SCOPES.index)


def dependents(root, metadata, fuzz, base=None):
    """The findings."""
    crates_path = root / "ci" / "cryptography-crates.tsv"
    rows_path = root / "ci" / "cryptography-dependents.tsv"
    crate_rows = table(crates_path, 3, CRATE_KINDS)
    listed = table(rows_path, 5, ROW_KINDS)
    standing = exceptions(root)

    kinds = {}
    for name, kind, _why, number in crate_rows:
        if name in kinds:
            yield f"ci/cryptography-crates.tsv:{number}", f"{name} is listed twice"
        kinds[name] = kind

    by_subject = {}
    for kind, subject, scope, ends, _why, number in listed:
        where = f"ci/cryptography-dependents.tsv:{number}"
        if (kind, subject) in by_subject:
            yield where, f"{subject} is listed twice"
        allowed = DEPENDENCY_SCOPES if kind == "dependency" else FILE_SCOPES
        if scope not in allowed:
            yield where, f"{scope} is no scope of a {kind} row: {', '.join(allowed)}"
        wrong = unended(ends, scope, standing)
        if wrong:
            yield where, wrong
        by_subject[(kind, subject)] = (scope, number)

    seen_crates = set()
    seen = {}
    own = set()
    holding = {}
    graphs = [(metadata, root), (fuzz, root / "fuzz")]
    for graph, _top in graphs:
        packages = {package["name"]: package for package in graph["packages"]}
        workspace = {name for name, _ in members(graph)}
        own |= workspace
        for package in graph["packages"]:
            if not cryptographic(package):
                continue
            if package["name"] in seen_crates:
                continue
            seen_crates.add(package["name"])
            if package["name"] not in kinds:
                yield (
                    "ci/cryptography-crates.tsv",
                    f"{package['name']} {package['version']} does cryptography and is not "
                    "listed: list it with its kind and why, or drop what pulls it in",
                )
        for dependent, package, name, kind in edges(graph):
            if package == BOUNDARY and dependent != POLICY:
                yield (
                    f"{dependent}/{package}",
                    f"depends on {BOUNDARY} ({kind}): {POLICY} alone binds OpenSSL "
                    "(decision 0261); ask it for what the crate needs",
                )
                continue
            if dependent == POLICY or not cryptographic(packages[package]):
                continue
            if kinds.get(package) == "memory":
                continue
            if dependent not in workspace and cryptographic(packages[dependent]):
                continue
            subject = f"{dependent}/{package}"
            seen.setdefault(("dependency", subject), set()).add(kind)
            if dependent in workspace:
                holding.setdefault(dependent, set()).add(name)

    for graph, _top in graphs:
        yield from audit_enabled(graph)
        for crate, directory in members(graph):
            if crate == POLICY:
                yield from policy_api(root, directory, graph, kinds)
                continue
            if crate != AUDITOR:
                yield from audit_named(root, directory)
            names = holding.get(crate)
            if not names:
                continue
            for relative, scope, line in files(root, directory, names, crate):
                seen.setdefault(("file", relative), set()).add((scope, line))

    for (kind, subject), found in sorted(seen.items()):
        if kind == "dependency":
            scope = max(found, key=DEPENDENCY_SCOPES.index)
            line = None
        else:
            scope = widest(scope for scope, _ in found)
            line = min(line for found_scope, line in found if found_scope == scope)
        row = by_subject.get((kind, subject))
        where = subject if line is None else f"{subject}:{line}"
        allowed = DEPENDENCY_SCOPES if kind == "dependency" else FILE_SCOPES
        if row is None:
            yield (
                where,
                f"{'depends on' if kind == 'dependency' else 'names'} cryptography "
                f"({scope}) outside {POLICY}: ask it, or list `{kind}\t{subject}\t{scope}` "
                "with the item of the phase-2 plan that moves it there",
            )
        elif allowed.index(scope) > allowed.index(row[0]):
            yield (
                where,
                f"is {scope}, wider than its row's {row[0]} "
                f"(ci/cryptography-dependents.tsv:{row[1]})",
            )

    for (kind, subject), (_scope, number) in sorted(by_subject.items(), key=lambda item: item[1][1]):
        if (kind, subject) not in seen:
            yield (
                f"ci/cryptography-dependents.tsv:{number}",
                f"the {kind} {subject} names cryptography no more: strike the row (the "
                "list only shrinks)",
            )
    for name, _kind, _why, number in crate_rows:
        if name not in seen_crates:
            yield (
                f"ci/cryptography-crates.tsv:{number}",
                f"{name} is in neither lock, or does no cryptography: strike the row",
            )

    if base is not None:
        yield from shrinking(listed, base, own)


def shrinking(listed, base, own):
    """A row of atomos's own code that the base has not, or that admits
    more than the base's did. A second rule over the list's base beside the
    driver's C-LISTS-2, on the base of the affected stage: a debt on roadmap
    M0.86, whose port makes these rows breaches and deletes this."""
    then = {}
    for line in base.splitlines():
        fields = [field for field in line.split("\t") if not field.startswith(("until: ", "row: ", "granted: "))]
        if line.startswith("#") or len(fields) != 5:
            continue
        then[(fields[0], fields[1])] = fields[2]
    if not then:
        return
    for kind, subject, scope, _ends, _why, number in listed:
        if kind == "dependency" and subject.split("/")[0] not in own:
            continue
        before = then.get((kind, subject))
        allowed = DEPENDENCY_SCOPES if kind == "dependency" else FILE_SCOPES
        where = f"ci/cryptography-dependents.tsv:{number}"
        if before is None:
            yield (
                where,
                f"{subject} is a new row: the list of atomos's own code only shrinks "
                "(decision 0074); move what it does into atomos-cryptography",
            )
        elif before in allowed and allowed.index(scope) > allowed.index(before):
            yield where, f"{subject} admits {scope}, where it admitted {before}"


def sources(directory):
    """The Rust files of a package, but a build's own output."""
    for path in sorted(directory.rglob("*.rs")):
        relative = path.relative_to(directory)
        if "target" in relative.parts[:-1]:
            continue
        yield relative, path


def files(root, directory, names, crate):
    """Each file of a package that names one of the crates `names`:
    `(path, scope, line)`."""
    read = {}
    declared_test = set()
    for relative, path in sources(directory):
        words_lines = tokens(path.read_text(encoding="utf-8"))
        words = [word for word, _ in words_lines]
        test, whole, declared = scopes(words)
        read[relative] = (words, [line for _, line in words_lines], test, whole)
        here = relative.parent if relative.name in ("lib.rs", "main.rs", "mod.rs") else (
            relative.parent / relative.stem
        )
        for name, is_test in declared:
            if is_test or whole:
                declared_test.add(here / f"{name}.rs")
                declared_test.add(here / name / "mod.rs")
    changed = True
    while changed:
        changed = False
        for relative in sorted(declared_test & set(read)):
            words, _lines, _test, _whole = read[relative]
            here = relative.parent if relative.name == "mod.rs" else relative.parent / relative.stem
            for name, _ in scopes(words)[2]:
                for child in (here / f"{name}.rs", here / name / "mod.rs"):
                    if child not in declared_test:
                        declared_test.add(child)
                        changed = True
    for relative, (words, lines, test, whole) in sorted(read.items()):
        all_test = (
            whole
            or relative in declared_test
            or relative.parts[0] in ("tests", "benches", "examples")
            or crate in DEVELOPMENT
        )
        named = namings(words, names)
        exposed = [] if all_test else exposures(words, test, names)
        shown = str((directory / relative).relative_to(root))
        for at in named:
            yield shown, "test" if all_test or test[at] else "code", lines[at]
        for at in exposed:
            yield shown, "public", lines[at]


def audit_enabled(graph):
    """Each package but the auditor that enables the policy's feature
    `audit`: by a dependency of its on the policy, or by a feature of its
    own that names it (`atomos-cryptography/audit`, `?/audit`, under the
    name the dependency is given)."""
    for package in graph["packages"]:
        if package["name"] == AUDITOR:
            continue
        names = set()
        enabling = False
        for dependency in package.get("dependencies", []):
            if dependency["name"] != POLICY:
                continue
            names.add(dependency.get("rename") or POLICY)
            enabling = enabling or AUDIT_FEATURE in dependency.get("features", [])
        wanted = {f"{name}{mark}/{AUDIT_FEATURE}" for name in names for mark in ("", "?")}
        enabling = enabling or any(
            value in wanted for values in package.get("features", {}).values() for value in values
        )
        if enabling:
            yield (
                f"{package['name']}/{POLICY}",
                f"enables `{AUDIT_FEATURE}`, the TLS checker's handshake that offers what "
                f"the policy refuses: {AUDITOR} alone may (decisions 0074 and 0261)",
            )


def audit_named(root, directory):
    """Each place a member's Rust names the policy's `tls::audit`, read as
    tokens: a path `tls::audit`, or `audit` in a group under `tls`."""
    for relative, path in sources(directory):
        read = tokens(path.read_text(encoding="utf-8"))
        words = [word for word, _ in read]
        for at in audit_paths(words):
            yield (
                f"{(directory / relative).relative_to(root)}:{read[at][1]}",
                f"names {POLICY}'s tls::audit, the TLS checker's handshake: {AUDITOR} "
                "alone may (decisions 0074 and 0261)",
            )


def audit_paths(words):
    """The indices of `audit` named under `tls` in `words`: `tls::audit`,
    or inside a `tls::{..}` group -- and of every way `tls` could be named
    so that this reading would not see it: `tls` imported under another
    name (`tls as t`, `tls::{self as t}`) or by a glob (`tls::*`)."""
    found = []
    for at, word in enumerate(words):
        if word == "tls" and words[at + 1 : at + 2] == ["as"]:
            found.append(at)
        if word != "tls" or words[at + 1 : at + 2] != ["::"]:
            continue
        if words[at + 2 : at + 3] in (["audit"], ["*"]):
            found.append(at + 2)
        elif words[at + 2 : at + 3] == ["{"]:
            end = closing(words, at + 2)
            found += [
                inner
                for inner in range(at + 3, end)
                if (words[inner] in ("audit", "*") and words[inner - 1] in ("{", ","))
                or (words[inner] == "self" and words[inner + 1 : inner + 2] == ["as"])
            ]
    return found


def policy_api(root, directory, graph, kinds):
    """atomos-cryptography's public API, held to naming no type of a
    cryptographic crate's but a secret's memory."""
    packages = {package["name"]: package for package in graph["packages"]}
    names = {
        name
        for dependent, package, name, _kind in edges(graph)
        if dependent == POLICY
        and cryptographic(packages[package])
        and kinds.get(package) != "memory"
    }
    for relative, path in sources(directory):
        if relative.parts[0] != "src":
            continue
        words_lines = tokens(path.read_text(encoding="utf-8"))
        words = [word for word, _ in words_lines]
        test, whole, _declared = scopes(words)
        if whole:
            continue
        for at in exposures(words, test, names):
            shown = (directory / relative).relative_to(root)
            yield (
                f"{shown}:{words_lines[at][1]}",
                f"{POLICY} hands a type of {', '.join(sorted(names))} to its dependents: "
                "wrap it in a type of its own, so that a crate without a row holds no "
                "object of the library",
            )


# -- What the audit must answer, asked before every answer it gives -------

# A text, the crates depended on, and whether the text names one of them.
NAMED = [
    ("use openssl::sha::Sha256;", {"openssl"}, True),
    ("let x = openssl::rand::rand_bytes(&mut b);", {"openssl"}, True),
    ("    use openssl;", {"openssl"}, True),
    ("use ::openssl::rand;", {"openssl"}, True),
    ("let d = ::openssl::sha::sha1(b);", {"openssl"}, True),
    ("use {std::io, openssl};", {"openssl"}, True),
    ("use std::{io, x}; use {openssl::sha, y};", {"openssl"}, True),
    ("extern crate openssl_sys;", {"openssl_sys"}, True),
    ("use chacha20poly1305::XChaCha20Poly1305;", {"chacha20poly1305"}, True),
    ("let s = ssl::sha::sha1(b);", {"ssl"}, True),
    ("atomos_testkit::openssl::Server::start()", {"openssl"}, False),
    ("let digest = digest::sha256(bytes);", {"openssl"}, False),
    ('Command::new("openssl").args(["s_server"])', {"openssl"}, False),
    ('let text = "use openssl::sha;";', {"openssl"}, False),
    ("// openssl::sha::sha1 in a comment", {"openssl"}, False),
    ("/* openssl::sha /* nested */ openssl:: */", {"openssl"}, False),
    ('let raw = r#"openssl::x"#;', {"openssl"}, False),
    ("let c = 'o'; let l: &'a openssl_x = y;", {"openssl"}, False),
    ("my_openssl::thing()", {"openssl"}, False),
    ("crate::openssl::thing()", {"openssl"}, False),
    ("<T as X>::openssl::thing()", {"openssl"}, False),
    ("use openssl_probe::init;", {"openssl"}, False),
]

# A source, and the lines of its namings that are test code.
SCOPED = [
    (
        "fn a() { openssl::x(); }\n#[cfg(test)]\nmod tests {\n    fn b() { openssl::y(); }\n}\n"
        "fn c() { openssl::z(); }\n",
        [(1, False), (4, True), (6, False)],
    ),
    ("#[test]\nfn t() { openssl::x(); }\nfn u() { openssl::y(); }\n", [(2, True), (3, False)]),
    ("#[cfg(all(test, unix))]\nuse openssl::x;\nuse openssl::y;\n", [(2, True), (3, False)]),
    ("#[cfg(not(test))]\nuse openssl::x;\n", [(2, False)]),
    ("#![cfg(test)]\nuse openssl::x;\n", [(2, True)]),
]

# A source, and the lines at which its public API names an openssl type.
EXPOSED = [
    ("use openssl::x509::X509;\npub struct Met {\n    pub chain: Vec<X509>,\n}\n", [3]),
    ("pub struct E {\n    pub why: openssl::error::ErrorStack,\n}\n", [2]),
    ("pub enum Error {\n    Unmade { why: openssl::error::ErrorStack },\n}\n", [1]),
    ("pub use openssl;\n", [1]),
    ("use openssl::ssl::SslVersion as V;\npub fn oldest() -> V { V::TLS1_2 }\n", [2]),
    ("use openssl::x509::X509;\npub(crate) fn f(x: X509) {}\nfn g() -> X509 {}\n", []),
    ("use openssl::x509::X509;\npub struct S(X509);\npub fn new() -> S { S(x()) }\n", []),
    ("pub const NAME: &str = \"x\";\npub const fn f() -> openssl::V {}\n", [2]),
    ("use openssl::ssl::SslVersion;\npub const OLDEST: SslVersion = SslVersion::TLS1_2;\n", [2]),
    ("#[cfg(test)]\nmod tests {\n    pub fn f() -> openssl::x509::X509 {}\n}\n", []),
]

# Packages of `cargo metadata`, and whether each does cryptography.
CRYPTOGRAPHIC = [
    ({"name": "openssl", "categories": ["cryptography"], "links": None}, True),
    ({"name": "openssl-sys", "categories": [], "links": "openssl"}, True),
    ({"name": "k256", "categories": [], "links": None}, True),
    ({"name": "pqcrypto-mlkem", "categories": [], "links": None}, True),
    ({"name": "new-cipher", "categories": ["cryptography", "no-std"], "links": None}, True),
    ({"name": "aws-lc-sys", "categories": [], "links": "aws_lc_0_29_0"}, True),
    ({"name": "libz-sys", "categories": ["compression"], "links": "z"}, False),
    ({"name": "hex", "categories": ["encoding"], "links": None}, False),
]

# A graph, and the edges read from it: a rename by the dependent's name for
# it, a target's section, and each kind an edge is declared under.
GRAPH = {
    "packages": [
        {"id": "a", "name": "atomos-x", "manifest_path": "/r/crates/atomos-x/Cargo.toml"},
        {"id": "o", "name": "openssl"},
        {"id": "f", "name": "atomos-fuzz", "manifest_path": "/r/fuzz/Cargo.toml"},
    ],
    "workspace_members": ["a"],
    "resolve": {
        "nodes": [
            {
                "id": "a",
                "deps": [
                    {
                        "pkg": "o",
                        "name": "tls",
                        "dep_kinds": [
                            {"kind": None, "target": "cfg(unix)"},
                            {"kind": "dev", "target": None},
                        ],
                    }
                ],
            },
            {"id": "f", "deps": [{"pkg": "o", "name": "openssl", "dep_kinds": [{"kind": None, "target": None}]}]},
            {"id": "o", "deps": []},
        ]
    },
}
EDGES = [
    ("atomos-x", "openssl", "tls", "dev"),
    ("atomos-x", "openssl", "tls", "normal"),
    ("atomos-fuzz", "openssl", "openssl", "dev"),
]


def checked():
    """What of the cases above is answered wrongly now."""
    wrong = []
    for text, crates, want in NAMED:
        words = [word for word, _ in tokens(text)]
        if bool(namings(words, crates)) != want:
            wrong.append(
                f"FAIL\tcryptography.py says {text!r} {'names' if not want else 'does not name'} "
                f"{sorted(crates)}"
            )
    for text, want in SCOPED:
        read = tokens(text)
        words = [word for word, _ in read]
        test, whole, _ = scopes(words)
        got = [(read[at][1], whole or test[at]) for at in namings(words, {"openssl"})]
        if got != want:
            wrong.append(f"FAIL\tcryptography.py scopes {text!r} as {got} where {want}")
    for text, want in EXPOSED:
        read = tokens(text)
        words = [word for word, _ in read]
        test, _, _ = scopes(words)
        got = [read[at][1] for at in exposures(words, test, {"openssl"})]
        if got != want:
            wrong.append(f"FAIL\tcryptography.py finds {text!r} exposed at {got} where {want}")
    wrong += [
        f"FAIL\tcryptography.py takes {package['name']} for {'no ' if want else ''}cryptography crate"
        for package, want in CRYPTOGRAPHIC
        if cryptographic(package) != want
    ]
    got = list(edges(GRAPH))
    if got != EDGES:
        wrong.append(f"FAIL\tcryptography.py reads the edges {got} where {EDGES}")
    for text, want in [
        ("use atomos_cryptography::tls::audit::Met;", True),
        ("let met = atomos_cryptography::tls::audit::handshake(x);", True),
        ("use atomos_cryptography::tls::{self, audit};", True),
        ("use atomos_cryptography::tls::{Client, audit::Met};", True),
        ("use atomos_cryptography::tls::{Client, Server};", False),
        ("use atomos_cryptography::tls as t;", True),
        ("use atomos_cryptography::tls::{self as t, Client};", True),
        ("use atomos_cryptography::tls::*;", True),
        ("use atomos_cryptography::tls::{Client, *};", True),
        ("use atomos_cryptography::tls::{self, Client};", False),
        ("let tls = 1;", False),
        ("let audit = tls::Client::machine();", False),
        ('let words = "tls::audit";', False),
        ("// tls::audit in a comment", False),
    ]:
        words = [word for word, _ in tokens(text)]
        if bool(audit_paths(words)) != want:
            wrong.append(
                f"FAIL\tcryptography.py says {text!r} {'names' if not want else 'does not name'} "
                "tls::audit"
            )
    for ends, scope, want in [
        ("phase 2, items 2 to 5 and 18", "code", None),
        ("phase 2, item 29", "code", "phase 2 has no item 29"),
        ("EX-7", "code", None),
        ("EX-10", "code", "EX-10 is no standing exception of policy.rs's"),
        ("test", "code", "`test` ends test code alone, and the row admits code"),
        ("someday", "code", "'someday' is no end: a phase-2 item, EX-n, test, audit or non-security"),
    ]:
        if unended(ends, scope, {"EX-7"}) != want:
            wrong.append(f"FAIL\tcryptography.py ends {ends!r} wrongly")
    return wrong

# -- Each way around the rule, tried on a repository of its own -----------


def repository(at, sources, crates_rows, rows, policy_source="pub fn f() {}\n"):
    """A repository of two members under `at` -- `atomos-x`, and the policy
    -- with `sources` (path to text), the two tables and policy.rs."""
    for path, text in sources.items():
        (at / path).parent.mkdir(parents=True, exist_ok=True)
        (at / path).write_text(text, encoding="utf-8")
    policy = at / "crates" / POLICY / "src"
    policy.mkdir(parents=True, exist_ok=True)
    (policy / "policy.rs").write_text('Self::Ex7 => "EX-7",\n', encoding="utf-8")
    (policy / "lib.rs").write_text(policy_source, encoding="utf-8")
    (at / "ci").mkdir(exist_ok=True)
    (at / "ci" / "cryptography-crates.tsv").write_text(
        "".join(f"{row}\n" for row in crates_rows), encoding="utf-8"
    )
    (at / "ci" / "cryptography-dependents.tsv").write_text(
        "".join(f"{row}\n" for row in rows), encoding="utf-8"
    )


def graph(at, edges_of, packages=()):
    """`cargo metadata` of the repository at `at`: its two members and the
    `packages` more, `edges_of` each `(dependent, package, name, kind,
    target)`."""
    named = [
        {"name": "atomos-x", "manifest_path": str(at / "crates/atomos-x/Cargo.toml")},
        {"name": POLICY, "manifest_path": str(at / "crates" / POLICY / "Cargo.toml")},
        {"name": "openssl", "categories": ["cryptography"], "links": None},
        *packages,
    ]
    for package in named:
        package["id"] = package["name"]
        package.setdefault("categories", [])
        package.setdefault("links", None)
    nodes = {package["id"]: [] for package in named}
    for dependent, package, name, kind, target in edges_of:
        nodes[dependent].append(
            {"pkg": package, "name": name, "dep_kinds": [{"kind": kind, "target": target}]}
        )
    return {
        "packages": named,
        "workspace_members": ["atomos-x", POLICY],
        "resolve": {"nodes": [{"id": key, "deps": deps} for key, deps in nodes.items()]},
    }


LISTED = ["openssl\tpolicy\tOpenSSL"]
POLICY_EDGE = (POLICY, "openssl", "openssl", None, None)
ROW = "dependency\tatomos-x/openssl\tnormal\tphase 2, item 4\twhy"


def breakers():
    """Each way around the rule the review of decision 0074 named, and the
    finding it meets: a list of what went unfound."""
    import tempfile

    cases = [
        # A target's section: a dependency on `ring` for unix alone.
        (
            "a target's dependency",
            {"crates/atomos-x/src/lib.rs": ""},
            LISTED,
            [],
            [("atomos-x", "ring", "ring", None, "cfg(unix)")],
            [{"name": "ring", "links": "ring_core_0_17"}],
            None,
            ["ring 1 does cryptography", "atomos-x/ring"],
        ),
        # The workspace's rename: `tls = { package = "openssl" }`.
        (
            "a renamed dependency named in code",
            {"crates/atomos-x/src/lib.rs": "fn f() { tls::sha::sha1(b\"\"); }\n"},
            LISTED,
            [ROW],
            [("atomos-x", "openssl", "tls", None, None)],
            [],
            None,
            ["crates/atomos-x/src/lib.rs:1"],
        ),
        # An absolute path in a new file.
        (
            "an absolute path",
            {"crates/atomos-x/src/new.rs": "fn f() { ::openssl::sha::sha1(b\"\"); }\n"},
            LISTED,
            [ROW],
            [("atomos-x", "openssl", "openssl", None, None)],
            [],
            None,
            ["crates/atomos-x/src/new.rs:1"],
        ),
        # Production code in a file whose row admits its tests alone.
        (
            "code in a file listed for its tests",
            {
                "crates/atomos-x/src/lib.rs": "fn f() { openssl::sha::sha1(b\"\"); }\n"
                "#[cfg(test)]\nmod tests {\n    fn t() { openssl::x(); }\n}\n"
            },
            LISTED,
            [ROW, "file\tcrates/atomos-x/src/lib.rs\ttest\ttest\twhy"],
            [("atomos-x", "openssl", "openssl", None, None)],
            [],
            None,
            ["wider than its row's test"],
        ),
        # A development dependency made a normal one.
        (
            "a dependency's kind widened",
            {"crates/atomos-x/src/lib.rs": ""},
            LISTED,
            ["dependency\tatomos-x/openssl\tdev\ttest\twhy"],
            [("atomos-x", "openssl", "openssl", None, None)],
            [],
            None,
            ["is normal, wider than its row's dev"],
        ),
        # A cryptography crate by its category alone, through a third party.
        (
            "a transitive crate by its category",
            {"crates/atomos-x/src/lib.rs": ""},
            LISTED,
            [],
            [("atomos-x", "web", "web", None, None), ("web", "k512", "k512", None, None)],
            [{"name": "web"}, {"name": "k512", "categories": ["cryptography"]}],
            None,
            ["k512 1 does cryptography", "web/k512"],
        ),
        # OpenSSL pulled in by a crate that does no cryptography itself.
        (
            "a transitive pull",
            {"crates/atomos-x/src/lib.rs": ""},
            LISTED,
            [],
            [("atomos-x", "client", "client", None, None), ("client", "openssl", "openssl", None, None)],
            [{"name": "client"}],
            None,
            ["client/openssl"],
        ),
        # A row the base has not.
        (
            "a new row",
            {"crates/atomos-x/src/lib.rs": "use openssl::sha;\n"},
            LISTED,
            [ROW, "file\tcrates/atomos-x/src/lib.rs\tcode\tphase 2, item 4\twhy"],
            [("atomos-x", "openssl", "openssl", None, None)],
            [],
            ROW + "\n",
            ["is a new row"],
        ),
        # The policy handing OpenSSL's type to its dependents.
        (
            "the policy's public API",
            {"crates/atomos-x/src/lib.rs": ""},
            LISTED,
            [],
            [],
            [],
            None,
            ["hands a type of openssl"],
        ),
        # The binding depended on by a member, even with a row admitting it.
        (
            "a dependency on the binding",
            {"crates/atomos-x/src/lib.rs": ""},
            [*LISTED, f"{BOUNDARY}\tpolicy\tthe binding"],
            [f"dependency\tatomos-x/{BOUNDARY}\tnormal\taudit\twhy"],
            [("atomos-x", BOUNDARY, "atomos_openssl", None, None)],
            [{"name": BOUNDARY}],
            None,
            [f"atomos-x/{BOUNDARY} depends on {BOUNDARY}"],
        ),
        # The checker's handshake switched on by a member not the auditor.
        (
            "the audit feature enabled",
            {"crates/atomos-x/src/lib.rs": ""},
            LISTED,
            [],
            [("atomos-x", POLICY, "atomos_cryptography", None, None)],
            [],
            None,
            [f"atomos-x/{POLICY} enables `audit`"],
        ),
        # The same, by a feature of the member's own that names it.
        (
            "the audit feature enabled by a feature of its own",
            {"crates/atomos-x/src/lib.rs": ""},
            LISTED,
            [],
            [("atomos-x", POLICY, "atomos_cryptography", None, None)],
            [],
            None,
            [f"atomos-x/{POLICY} enables `audit`"],
        ),
        # The checker's handshake named by a member not the auditor.
        (
            "the audit module named",
            {"crates/atomos-x/src/lib.rs": "use atomos_cryptography::tls::{self, audit};\n"},
            LISTED,
            [],
            [],
            [],
            None,
            ["crates/atomos-x/src/lib.rs:1 names atomos-cryptography's tls::audit"],
        ),
        # A row whose end is no item of the plan.
        (
            "an end that is none",
            {"crates/atomos-x/src/lib.rs": ""},
            LISTED,
            ["dependency\tatomos-x/openssl\tnormal\tphase 2, item 40\twhy"],
            [("atomos-x", "openssl", "openssl", None, None)],
            [],
            None,
            ["phase 2 has no item 40"],
        ),
    ]
    unfound = []
    for name, sources, crates_rows, rows, edges_of, packages, base, wanted in cases:
        with tempfile.TemporaryDirectory(prefix="atomos-cryptography-breaker-") as directory:
            at = Path(directory)
            exposing = "pub struct E {\n    pub why: openssl::error::ErrorStack,\n}\n"
            repository(
                at,
                sources,
                crates_rows,
                rows,
                exposing if name == "the policy's public API" else "pub fn f() {}\n",
            )
            for package in packages:
                package.setdefault("version", "1")
            metadata = graph(at, [POLICY_EDGE, *edges_of], packages)
            for package in metadata["packages"]:
                package.setdefault("version", "1")
                if name == "the audit feature enabled" and package["name"] == "atomos-x":
                    package["dependencies"] = [{"name": POLICY, "features": [AUDIT_FEATURE]}]
                if (
                    name == "the audit feature enabled by a feature of its own"
                    and package["name"] == "atomos-x"
                ):
                    package["dependencies"] = [{"name": POLICY, "rename": "c"}]
                    package["features"] = {"checks": [f"c?/{AUDIT_FEATURE}"]}
            empty = {"packages": [], "workspace_members": [], "resolve": {"nodes": []}}
            said = " | ".join(
                f"{where} {why}" for where, why in dependents(at, metadata, empty, base)
            )
            unfound += [
                f"FAIL\tcryptography.py lets {name} through: {want!r} not in {said!r}"
                for want in wanted
                if want not in said
            ]
    return unfound


def main(arguments):
    """The command line."""
    if len(arguments) not in (4, 5) or arguments[0] != "dependents":
        print(
            "usage: cryptography.py dependents <repository> <metadata.json> "
            "<fuzz-metadata.json> [<base dependents.tsv>]",
            file=sys.stderr,
        )
        return 2
    wrong = checked() + breakers()
    if wrong:
        print("\n".join(wrong))
        return 1
    try:
        root = Path(arguments[1]).resolve()
        metadata = json.loads(Path(arguments[2]).read_text(encoding="utf-8"))
        fuzz = json.loads(Path(arguments[3]).read_text(encoding="utf-8"))
        base = Path(arguments[4]).read_text(encoding="utf-8") if len(arguments) == 5 else None
        findings = list(dependents(root, metadata, fuzz, base))
    except (OSError, ValueError, KeyError, UnicodeDecodeError) as error:
        print(f"cryptography.py: {error}", file=sys.stderr)
        return 2
    for where, why in findings:
        print(f"{where}\t{why}")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
