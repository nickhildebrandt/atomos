# SPDX-License-Identifier: Apache-2.0
"""No secret in the repository (the test strategy of 2026-12-12, stage 1).

    secrets.py <root> [--history <base>]

Read on standard input: the paths to scan, one per line, relative to the
repository root; a path that is no longer on disk is passed over. With
`--history`, every version of every file each commit of `<base>..HEAD`
wrote as well: a key added in one commit of a block and taken out in a
later one is in the history `develop` takes, which is mirrored in public,
though the tree at the end holds none (CI research of 2026-12-20, D2).
Written on standard output: one finding a line, `<path>:<line>: <what>
[finding <digest>]` -- `<commit>:` before it where a commit's version holds
it -- and last a line `scanned <n>` with the number of files and versions
read.

What counts as a secret, three ways:

- a form only a secret has: a private key's PEM armour, an OpenSSH or PGP
  private key, an age identity, and the tokens of the services whose prefix
  says what they are (GitHub, GitLab, Slack, AWS, Anthropic, OpenAI);
- a value given to a name that says it is one -- password, passphrase,
  secret, token, an API or private key -- that is long and random enough to be
  real: twelve characters or more, and at least 3.5 bits of entropy a
  character, the measure of a password nobody chose to be read;
- a vault that is not one: a file named `vault` or `*.vault`, or anything
  under a project's key directory (`atomos.project.keys/`), which is where a
  project's vault and its passphrase live and which no repository carries.
  A vault file must open with its magic line (decision 0012): every entry of
  one is encrypted, so a file that does is one whose secrets are sealed;
- the key a machine's pools' members' GUIDs are derived with (Q-370), a file
  named `pool-members.key`: sixty-four hexadecimal digits, which a digest
  also is, so found by its name, wherever it is.

A test needs keys of its own -- a fixture's private key, a known passphrase.
Each is a row of ci/secrets-allowed.tsv: the file, the finding's digest --
the first sixteen hexadecimal digits of the SHA-256 of what was found, its
white space as one space each, which a finding says -- and why it is
there. A row allows that finding and no
other: a second key in the same file is found as any key is, where a row
once passed its file over whole (D2). A row whose file is gone, or whose
file was read and held no such finding, is a finding of its own, so the list
never outlives what it allows.
"""

import hashlib
import math
import os
import re
import subprocess
import sys
import tempfile

ALLOWED = "ci/secrets-allowed.tsv"

FORMS = [
    (re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]{58}"), "an age identity"),
    (re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b"), "a GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"), "a GitHub token"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20}\b"), "a GitLab token"),
    (re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "a Slack token"),
    (re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "an AWS access key"),
    (re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "an Anthropic API key"),
    (re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b"), "an OpenAI API key"),
]

# The project's recovery key as `atomos init` prints it (Q-384): Bech32m
# (BIP-350) under its own human-readable part, upper case, in groups of four
# across lines, a comment's leader before each, or written whole. Found only
# where its checksum holds, so
# that an example made of the alphabet, as the documentation shows one, is
# passed over.
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
RECOVERY_HRP = "atomos-recovery"
RECOVERY = re.compile(
    RECOVERY_HRP + r"1((?:[\s#/!*]*[" + BECH32 + r"]){58})(?![" + BECH32 + r"])", re.IGNORECASE
)


def bech32m_polymod(values):
    generator = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    check = 1
    for value in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for bit, word in enumerate(generator):
            if (top >> bit) & 1:
                check ^= word
    return check


def bech32m_expanded(hrp):
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def bech32m_holds(hrp, data):
    values = [BECH32.index(c) for c in data]
    return bech32m_polymod(bech32m_expanded(hrp) + values) == 0x2BC830A3


# A name that says its value is a secret, and the value given to it: after
# `=` or `:`, quoted or not, up to white space, a quote or a comma.
NAMED = re.compile(
    r"(?i)(?<![:\w])(password|passphrase|secret|token|api[_-]?key|private[_-]?key)"
    r"[\"']?\s*(?<!:)(?:=(?![=>])|:(?!:))\s*([\"']?)([^\s\"',;]{12,})"
)

# A private key's armour, and the first line of its body: armour alone is
# what a parser of keys names, a body is a key.
ARMOURED = re.compile(
    r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----"
    r"(?:\\n|\n|\s)+(?:[A-Za-z][A-Za-z-]*: [^\n]*(?:\\n|\n))*\s*[A-Za-z0-9+/=]{40,}"
)

KEY_DIRECTORY = "atomos.project.keys/"
MEMBERS_KEY = "pool-members.key"
VAULT_MAGIC = ("atomos vault", "atomos runtime vault", "atomos project vault")


def entropy(text):
    """Shannon entropy of `text`, in bits a character."""
    counts = {}
    for character in text:
        counts[character] = counts.get(character, 0) + 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def random_enough(value):
    """Whether `value` reads as a real secret rather than a word, a path, a
    placeholder or a reference: no variable, template or vault reference,
    and random."""
    if re.search(r"[${}<>()\[\]]|^/|^vault:|^\*+$|example|changeme|dummy|placeholder", value, re.I):
        return False
    return entropy(value) >= 3.5


def digest(text):
    """What names a finding in ci/secrets-allowed.tsv: the first sixteen
    hexadecimal digits of the SHA-256 of what was found, its runs of white
    space as one space each, so that a fixture indented anew is the same
    finding."""
    return hashlib.sha256(" ".join(text.split()).encode("utf-8", "surrogateescape")).hexdigest()[:16]


def scan(root, path):
    """The findings in one file, `(line, what, found)` each."""
    try:
        with open(os.path.join(root, path), "rb") as handle:
            data = handle.read()
    except OSError:
        return in_key_directory(path)
    return scan_data(path, data)


def scan_data(path, data):
    """The findings in `data`, the content of a file at `path`."""
    return in_key_directory(path) + scan_text(path, readable(data), binary(data))


def in_key_directory(path):
    if path.startswith(KEY_DIRECTORY) or f"/{KEY_DIRECTORY}" in path:
        return [(0, "a file of a project's key directory, which holds its vault and passphrase", path)]
    return []


def binary(data):
    """Whether `data` is not text: a NUL in its first 8 KiB, where no
    byte-order mark says it is UTF-16."""
    return b"\0" in data[:8192] and not data.startswith((b"\xff\xfe", b"\xfe\xff"))


def readable(data):
    """The text in `data`: UTF-16 where a byte-order mark says so, else UTF-8,
    and a byte that is neither read as itself -- so that a key written into a
    file that is not text is still found by its shape."""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", errors="replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


def scan_text(path, text, not_text=False):
    """The findings in the text of the file at `path`. In a file that is not
    text, only the shapes a secret has whatever surrounds it: the names a
    value is given to are words of text."""
    found = []
    name = os.path.basename(path)
    if name == "vault" or name.endswith(".vault"):
        first = text.split("\n", 1)[0]
        if first not in VAULT_MAGIC:
            found.append((1, "a vault file that does not open with a vault's magic line, so not sealed", text))
    if name == MEMBERS_KEY:
        found.append((1, "the key a machine's pools' members' GUIDs are derived with", text))
    for match in ARMOURED.finditer(text):
        found.append((text.count("\n", 0, match.start()) + 1, "a private key", match.group(0)))
    for match in RECOVERY.finditer(text):
        if bech32m_holds(RECOVERY_HRP, re.sub(r"[\s#/!*]", "", match.group(1)).lower()):
            found.append((text.count("\n", 0, match.start()) + 1, "a project's recovery key", match.group(0)))
    source = path.endswith(".rs")
    for number, line in enumerate(text.splitlines(), 1):
        for form, what in FORMS:
            match = form.search(line)
            if match:
                found.append((number, what, match.group(0)))
        if not_text:
            continue
        for match in NAMED.finditer(line):
            # In source, only a literal: what follows a name there is
            # otherwise an expression.
            if source and not match.group(2):
                continue
            if random_enough(match.group(3)):
                found.append((number, f"a value given to {match.group(1)!r} that reads as a real one", match.group(3)))
    return found


def git(root, *arguments, data=None, environment=None):
    """What Git says to `arguments` in `root`, as bytes; its refusal raised.
    In `environment` where one is given: a breaker's repository is read with
    the GIT_ variables of a hook or a `rebase -x` gone, which would point
    Git at the repository the scan runs in."""
    return subprocess.run(
        ["git", "-C", root, *arguments], input=data, capture_output=True, check=True,
        env=environment,
    ).stdout


def versions(root, base, environment=None):
    """Every version of a file a commit of `base..HEAD` wrote: `(commit,
    path, blob)`, a blob once for each path it was written at. A merge's
    against each of its parents, so that what it brought in is read too."""
    seen, found = set(), []
    for commit in git(root, "rev-list", f"{base}..HEAD", environment=environment).decode().split():
        raw = git(root, "diff-tree", "-r", "-m", "--root", "--no-commit-id", "--no-renames",
                  "--diff-filter=d", "-z", commit, environment=environment).split(b"\0")
        for header, path in zip(raw[0::2], raw[1::2]):
            fields = header.decode().split()
            if len(fields) < 5 or fields[1] == "160000":
                continue
            key = (fields[3], path)
            if key not in seen:
                seen.add(key)
                found.append((commit, path.decode("utf-8", "surrogateescape"), fields[3]))
    return found


def blobs(root, wanted, environment=None):
    """The content of each blob of `wanted`, by its name, read through one
    `git cat-file --batch`."""
    said = git(root, "cat-file", "--batch", data="".join(f"{blob}\n" for blob in wanted).encode(),
               environment=environment)
    contents, at = {}, 0
    while at < len(said):
        end = said.index(b"\n", at)
        name, kind, size = said[at:end].decode().split()
        contents[name] = said[end + 1:end + 1 + int(size)]
        at = end + 1 + int(size) + 1
    return contents


def history(root, base, environment=None):
    """The findings in every version of `base..HEAD`: `(commit, path, line,
    what, found)` each."""
    written = versions(root, base, environment)
    contents = blobs(root, sorted({blob for _, _, blob in written}), environment)
    return len(written), [(commit, path, line, what, text)
                          for commit, path, blob in written
                          for line, what, text in scan_data(path, contents[blob])]


def allowed_rows(root):
    """The rows of ci/secrets-allowed.tsv, `{(path, digest): number}`, and
    what is wrong with any of them."""
    rows, wrong = {}, []
    with open(os.path.join(root, ALLOWED), encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            fields = line.split("\t")
            if len(fields) != 3 or not re.fullmatch(r"[0-9a-f]{16}", fields[1]) or not fields[2].strip():
                wrong.append(f"{ALLOWED}:{number}: a row is a path, the digest of a finding and why, a tab between each")
                continue
            if (fields[0], fields[1]) in rows:
                wrong.append(f"{ALLOWED}:{number}: the row of line {rows[(fields[0], fields[1])]} again; remove it")
                continue
            rows[(fields[0], fields[1])] = number
    return rows, wrong


# What the scan must answer, asked before it answers anything: the forms it
# finds, and the look-alikes it must pass over. A rule that stopped finding
# one would otherwise scan everything and find nothing, without a word. The
# keys and tokens here are made of their forms' shapes alone, and broken
# into parts so that this file holds none whole.
_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ" + "C7VJTUt9Us8cKj"


def _recovery_key(seed):
    """A recovery key of `seed` as atomos prints it, made here rather than
    written: this file holds none whole."""
    bits, value, data = 0, 0, []
    for byte in seed:
        value = value << 8 | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            data.append(value >> bits & 31)
    if bits:
        data.append(value << (5 - bits) & 31)
    check = bech32m_polymod(bech32m_expanded(RECOVERY_HRP) + data + [0] * 6) ^ 0x2BC830A3
    data += [check >> 5 * (5 - i) & 31 for i in range(6)]
    body = "".join(BECH32[d] for d in data).upper()
    groups = [body[i:i + 4] for i in range(0, len(body), 4)]
    lines = [" ".join(groups[i:i + 5]) for i in range(0, len(groups), 5)]
    return (RECOVERY_HRP + "1").upper() + "\n" + "\n".join(lines) + "\n"


_PRINTED = _recovery_key(bytes(range(32)))
FIXED = [
    ("key.pem", "-----BEGIN " + "PRIVATE KEY-----\n" + _BODY + "\n", ["a private key"]),
    ("key.rs", '"-----BEGIN OPENSSH ' + 'PRIVATE KEY-----\\n' + _BODY + '"', ["a private key"]),
    ("parse.rs", 'const BEGIN: &str = "-----BEGIN OPENSSH ' + 'PRIVATE KEY-----";', []),
    ("ci.yaml", "token: gh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8", ["a GitHub token", "a value given to 'token' that reads as a real one"]),
    ("aws.env", "id=AK" + "IAIOSFODNN7EXAMPLE", ["an AWS access key"]),
    ("app.toml", 'password = "' + "Zq8#vR2!mXp4tLw9" + '"', ["a value given to 'password' that reads as a real one"]),
    ("app.toml", 'password = "${PASSWORD_FROM_THE_VAULT}"', []),
    ("app.yaml", "password: vault:database-admin-secret", []),
    ("x.rs", "let token = next_token(input)?;", []),
    ("x.rs", "Token::Ident(name) => name,", []),
    ("unit.txt", "LoadCredential=secret:/run/atomos-keyring/give", []),
    ("x.vault", "secret\tnot sealed\n", ["a vault file that does not open with a vault's magic line, so not sealed"]),
    ("x.vault", "atomos vault\nentry\tAAAA\n", []),
    ("paper.txt", "keep this:\n" + _PRINTED, ["a project's recovery key"]),
    ("notes.md", _PRINTED.replace("\n", " ").lower(), ["a project's recovery key"]),
    # The documentation's example: the alphabet, whose checksum does not hold.
    ("recovery.rs", "//! ATOMOS-RECOVERY1\n//! QPZR Y9X8 GF2T VDW0 S3JN\n//! 54KH CE6M UA7L QPZR Y9X8\n"
     "//! GF2T VDW0 S3JN 54KH CE\n", []),
    ("notes.md", "atomos-recovery1" + BECH32 + BECH32[:26], []),
    ("key.rs", "".join("//! " + line + "\n" for line in _PRINTED.splitlines()), ["a project's recovery key"]),
    ("x.vault", "atomos project vault\nrecipient SHA256:AAAA AAAA AAAA\n", []),
    # The key of the pools' members by its name, and a digest of its shape
    # in any other file passed over.
    ("gw.keys/pool-members.key", "0123456789abcdef" * 4 + "\n",
     ["the key a machine's pools' members' GUIDs are derived with"]),
    ("SHA256SUMS", "0123456789abcdef" * 4 + "  gw.qcow2\n", []),
]

# The same, in files that are not text: a NUL among the bytes, or UTF-16.
FIXED_BYTES = [
    ("blob.bin", b"\0\0" + ("-----BEGIN " + "PRIVATE KEY-----\n" + _BODY + "\n").encode(), ["a private key"]),
    ("notes.txt", "\ufeffgh" + "p_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n", ["a GitHub token"]),
    ("blob.bin", b"\0\0password=Zq8#vR2!mXp4tLw9", []),
]


def selftest():
    """The FIXED cases this scan answers wrongly, as FAIL lines."""
    wrong = []
    for path, text, expected in FIXED:
        said = [what for _, what, _ in scan_text(path, text)]
        if said != expected:
            wrong.append(f"FAIL\tthe scan says {said} of {text!r} in {path}, where it must say {expected}")
    for path, content, expected in FIXED_BYTES:
        data = content if isinstance(content, bytes) else content.encode("utf-16")
        said = [what for _, what, _ in scan_text(path, readable(data), binary(data))]
        if said != expected:
            wrong.append(f"FAIL\tthe scan says {said} of {data!r} in {path}, where it must say {expected}")
    return wrong + breakers()


def breakers():
    """The scan's breakers, each run as a run is, through `report`: a key
    committed and taken out again in the next commit, which the tree at the
    end does not hold and the history must; and a row of the list that
    allows one key of a file, beside which a second must still be found.
    FAIL lines for what went unseen."""
    wrong = []
    key = "-----BEGIN " + "PRIVATE KEY-----\n" + _BODY + "\n"
    second = key.replace(_BODY[:20], "MIIEowIBAAKCAQEAwT8x")
    environment = {name: value for name, value in os.environ.items() if not name.startswith("GIT_")}
    environment.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)

    def run(root, *arguments):
        subprocess.run(["git", "-C", root, "-c", "user.name=breaker", "-c", "user.email=", *arguments],
                       env=environment, check=True, capture_output=True)

    def write(root, path, text):
        os.makedirs(os.path.dirname(os.path.join(root, path)), exist_ok=True)
        with open(os.path.join(root, path), "w", encoding="utf-8") as handle:
            handle.write(text)

    with tempfile.TemporaryDirectory() as root:
        run(root, "init", "-q")
        write(root, ALLOWED, "")
        run(root, "add", ALLOWED)
        run(root, "commit", "-q", "-m", "base")
        base = git(root, "rev-parse", "HEAD", environment=environment).decode().strip()
        write(root, "notes.txt", key)
        run(root, "add", "notes.txt")
        run(root, "commit", "-q", "-m", "a key")
        os.remove(os.path.join(root, "notes.txt"))
        run(root, "add", "-A")
        run(root, "commit", "-q", "-m", "the key taken out")
        said = [line.split(": ", 1)[1].rsplit(" [", 1)[0]
                for line in report(root, [], base, environment) if not line.startswith("scanned ")]
        if said != ["a private key"]:
            wrong.append(f"FAIL\tthe history's breaker: a key committed and taken out again was found as {said}")
    with tempfile.TemporaryDirectory() as root:
        allowed = digest(scan_text("fixture.pem", key)[0][2])
        write(root, ALLOWED, f"fixture.pem\t{allowed}\ta test's key\n")
        write(root, "fixture.pem", key + second)
        said = [line for line in report(root, ["fixture.pem"], None, environment)
                if not line.startswith("scanned ")]
        if len(said) != 1 or not said[0].startswith("fixture.pem:") or allowed in said[0]:
            wrong.append(f"FAIL\tthe list's breaker: a row that allows one key of a file left {said} of two")
    return wrong


def report(root, paths, base, environment=None):
    """What the scan says of `paths` in `root`, and of the history since
    `base` where it is given: one line a finding, a line a row of the list
    that is wrong, and last `scanned <n>`."""
    lines = []
    allowed, wrong = allowed_rows(root)
    lines += wrong
    used = set()
    for (path, _), number in allowed.items():
        if not os.path.exists(os.path.join(root, path)):
            lines.append(f"{ALLOWED}:{number}: {path} is no file; remove the line")
    scanned, read, said = 0, set(), set()
    for path in paths:
        if not path or not os.path.isfile(os.path.join(root, path)):
            continue
        scanned += 1
        read.add(path)
        for number, what, text in scan(root, path):
            if (path, digest(text)) in allowed:
                used.add((path, digest(text)))
                continue
            said.add((path, digest(text)))
            lines.append(f"{path}:{number}: {what} [finding {digest(text)}]")
    if base is not None:
        versions_read, found = history(root, base, environment)
        scanned += versions_read
        for commit, path, number, what, text in found:
            if (path, digest(text)) in allowed:
                used.add((path, digest(text)))
                continue
            if (path, digest(text)) in said:
                continue
            said.add((path, digest(text)))
            lines.append(f"{commit[:12]}:{path}:{number}: {what} [finding {digest(text)}]")
    for (path, value), number in allowed.items():
        if path in read and (path, value) not in used:
            lines.append(f"{ALLOWED}:{number}: {path} holds no finding {value}; remove the line")
    lines.append(f"scanned {scanned}")
    return lines


def main():
    arguments = sys.argv[1:]
    if not (len(arguments) == 1 or (len(arguments) == 3 and arguments[1] == "--history")):
        print("usage: secrets.py <root> [--history <base>]", file=sys.stderr)
        sys.exit(2)
    wrong = selftest()
    if wrong:
        print("\n".join(wrong))
        sys.exit(1)
    base = arguments[2] if len(arguments) == 3 else None
    print("\n".join(report(arguments[0], sys.stdin.read().splitlines(), base)))


if __name__ == "__main__":
    main()
