# SPDX-License-Identifier: Apache-2.0
"""Every socket of atomos's that is given a timeout is read through
atomos_cryptography::tls::Uninterrupted (CONTRIBUTING §5d rule 38,
2026-12-14).

Read: the repository root, the list of sockets still bounded by hand
(ci/timed-sockets.tsv), and the Rust sources to inspect, as arguments.
Written on standard output: one finding a line, `<kind>\t<where>\t<what>`,
and last a line `inspected <n>` with the number of files read. Before it
reads anything it asks itself the cases in FIXED, and answers with lines
starting FAIL instead where one is wrong.

A socket given a timeout is never restarted after a signal: a read on it
that a stop and a continue interrupt fails as interrupted, handler or
none. The standard library's whole-reads make it again; OpenSSL, ureq's
transport, and a loop of bare reads or receives that ends on any error do
not. So every file of a crate -- product, test and harness alike, a test
module of any form among them -- is read for one form:

- *TIMEOUT*: a call of `set_read_timeout`, `set_write_timeout` or
  atomos-syscall's `set_socket_timeout`, as a method or by its path.
  `Uninterrupted::new(socket, within)` sets them, read by read, to what is
  left of its bound.

- *AGENT*: a `ureq` agent made anywhere but atomos-https, or with a
  connector of `ureq`'s own anywhere at all. `ureq`'s connectors read a
  socket given a timeout bare -- the flaw -- and, with a TLS feature of
  `ureq`'s turned on, would speak TLS outside atomos-cryptography's
  policy; `ureq`'s default configuration takes a proxy from the
  environment, which atomos-https's agents never do. Read: `ureq`'s free
  functions (`ureq::get` and its kin, `ureq::run`, `ureq::agent`), its
  constructors (`Agent::new_with_defaults`, `Agent::new_with_config`,
  `Agent::with_parts`, `Config::new_agent`, `with_default_agent`), a
  configuration made an agent by `From` or `Into` (`Agent::from`,
  `.build().into()`, an `Agent` bound to or returned as `.into()`), and
  the names of `ureq`'s connectors -- its `TcpConnector`, which
  atomos-https's own shares a name with, only by `ureq`'s path there.
  That a TLS feature of `ureq`'s is never resolved is the cryptography
  dependents' check: it pulls in a TLS crate the crates table does not
  list.

A socket with no timeout is never interrupted by a stop -- the kernel
restarts the read -- so what OpenSSL is handed needs no form of its own:
a socket with a timeout was given it by one of these calls, here or in a
listed file.

A socket that cannot go through it -- one of a crate that may not depend
on atomos-cryptography, a socket the standard library has no type for, a
breaker that shows the flaw -- is a row of ci/timed-sockets.tsv: its
file, how many calls the file has, and why each is safe. The count must
be met exactly: one more is a new site, one fewer a row to lower, so that
the list only shrinks.

The module itself, crates/atomos-cryptography/src/tls/uninterrupted.rs,
is the one place the calls are written. Comments and literals are masked
first, so that a call a comment or a string shows is not one, and a
function's definition is not its call.
"""

import os
import re
import sys

HELPER = "crates/atomos-cryptography/src/tls/uninterrupted.rs"
HTTPS = "crates/atomos-https/"

TOKEN = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\"|b?'(?:[^'\\]|\\.)')", re.S)
TIMEOUT = re.compile(r"(\bfn\s+)?\bset_(?:read|write|socket)_timeout\s*\(")


def masked(text):
    """`text` with every comment and literal blanked, lines kept."""
    return TOKEN.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


# ureq's own connectors, by name; its TcpConnector by ureq's path, since
# atomos-https's TCP step is named so too.
CONNECTOR = re.compile(
    r"\b(?:DefaultConnector|RustlsConnector|NativeTlsConnector|SocksConnector"
    r"|ConnectProxyConnector|WarnOnNoSocksConnector|WarnOnMissingTlsProvider)\b"
    r"|\btransport\s*::\s*(?:\{[^}]*\b)?TcpConnector\b")
# An agent made: by ureq's free functions, its constructors, or a
# configuration turned into one.
MADE = re.compile(
    r"\bureq\s*::\s*(?:get|post|put|delete|head|options|connect|patch|trace|run|agent)\b(?!\s*::)"
    r"|\b(?:new_with_defaults|new_with_config|new_agent|with_parts|with_default_agent)\b"
    r"|\bAgent\s*>?\s*::\s*from\b"
    r"|\.build\(\)\s*\.into\(\)"
    r"|\bAgent\b[^;{}]*=[^;]*\.into\(\)"
    r"|->\s*(?:ureq\s*::\s*)?Agent\s*\{[^{}]*\.into\(\)\s*\}")


def findings(where, text):
    """Each finding in `text`, the file at `where`: its kind and line."""
    code = masked(text)
    line = lambda m: code.count("\n", 0, m.start()) + 1
    found = []
    if where != HELPER:
        found += [("TIMEOUT", line(m)) for m in TIMEOUT.finditer(code) if not m.group(1)]
    agents = [CONNECTOR] if where.startswith(HTTPS) else [CONNECTOR, MADE]
    for pattern in agents:
        found += [("AGENT", line(m)) for m in pattern.finditer(code)]
    return sorted(found, key=lambda kind_line: kind_line[1])


FIXED = [
    # A socket bounded by hand: in product code, a crate's tests, a test
    # module of any form, the harness -- a method, a path, atomos-syscall's.
    ("crates/x/src/a.rs", "fn product(s: &TcpStream) {\n    s.set_read_timeout(Some(d)).ok();\n}", [("TIMEOUT", 2)]),
    ("crates/x/tests/a.rs", "fn t(s: TcpStream) {\n    s\n        .set_write_timeout(None)\n        .unwrap();\n}", [("TIMEOUT", 3)]),
    ("crates/x/src/a.rs",
     "#[cfg(test)]\npub(crate) mod tests {\n    fn t(s: &TcpStream) {\n        s.set_read_timeout(Some(d)).ok();\n    }\n}",
     [("TIMEOUT", 4)]),
    ("crates/x/src/a.rs", "#[cfg(test)]\n#[allow(x)]\nmod checks { fn t(s: &UdpSocket) { s.set_read_timeout(None).ok(); } }",
     [("TIMEOUT", 3)]),
    ("crates/x/src/a.rs", "fn t(s: &TcpStream) { TcpStream::set_read_timeout(s, None).ok(); }", [("TIMEOUT", 1)]),
    ("crates/x/src/a.rs",
     "fn t(l: &UnixListener) {\n    atomos_syscall::net::sockopt::set_socket_timeout(\n        l, Timeout::Recv, Some(d))?;\n}",
     [("TIMEOUT", 2)]),
    ("crates/atomos-testkit/src/served.rs", "fn serve(s: &TcpStream) { s.set_read_timeout(None).ok(); }", [("TIMEOUT", 1)]),
    # A definition is no call; the helper itself is not read.
    ("crates/x/src/a.rs", "impl Socket for X {\n    fn set_read_timeout(&self, d: Option<Duration>) {}\n}", []),
    (HELPER, "fn retried(s: &TcpStream) { s.set_read_timeout(left).ok(); }", []),
    # Shown in a comment or a literal: not code.
    ("crates/x/tests/a.rs", "// s.set_read_timeout(Some(d));\nlet x = \"s.set_write_timeout(None)\";", []),
    # An agent made outside atomos-https, in any of ureq's ways.
    ("crates/x/src/a.rs", "fn f() -> R {\n    ureq::get(url).call()\n}", [("AGENT", 2)]),
    ("crates/x/tests/a.rs", "use ureq::post;\nlet r = ureq::run(request);", [("AGENT", 1), ("AGENT", 2)]),
    ("crates/x/src/a.rs", "let a = ureq::Agent::new_with_defaults();\nlet b = Agent::new_with_config(c);",
     [("AGENT", 1), ("AGENT", 2)]),
    ("crates/x/src/a.rs", "let a = config.new_agent();\nlet b = Agent::with_parts(c, k, r);", [("AGENT", 1), ("AGENT", 2)]),
    ("crates/x/src/a.rs", "let r = request.with_default_agent().run();", [("AGENT", 1)]),
    ("crates/x/src/a.rs", "let a = ureq::Agent::from(config);\nlet b = <Agent>::from(c);", [("AGENT", 1), ("AGENT", 2)]),
    ("crates/x/tests/a.rs",
     "fn agent() -> ureq::Agent {\n    ureq::Agent::config_builder()\n        .timeout_global(t)\n        .build()\n        .into()\n}",
     [("AGENT", 1)]),
    ("crates/x/src/a.rs", "let a: ureq::Agent = config.into();", [("AGENT", 1)]),
    ("crates/x/src/a.rs", "fn a(c: Config) -> Agent { c.into() }", [("AGENT", 1)]),
    ("crates/x/src/a.rs", "let k = ureq::unversioned::transport::DefaultConnector::default();", [("AGENT", 1)]),
    # ureq's own TCP step, even in atomos-https, which has one of its own;
    # its own, and its own agents, are no finding there.
    ("crates/atomos-https/src/lib.rs",
     "use ureq::unversioned::transport::{Buffers, TcpConnector};\nlet t = transport::TcpConnector::default();",
     [("AGENT", 1), ("AGENT", 2)]),
    ("crates/atomos-https/src/lib.rs", "let k = RustlsConnector::default();", [("AGENT", 1)]),
    ("crates/atomos-https/src/lib.rs",
     "use tcp::TcpConnector;\nureq::Agent::with_parts(config.proxy(None).build(), TcpConnector.chain(t), r)", []),
    # What is no agent: an agent handed in, a configuration begun, a
    # string's into, a name like one, said in a comment.
    ("crates/x/src/a.rs",
     "fn f(agent: &ureq::Agent) -> Configuration {\n    let s: String = name.into();\n    ureq::Agent::config_builder()\n}",
     []),
    ("crates/x/src/a.rs", "let a = atomos_https::agent(config);\nlet h = ureq::http::Uri::from_static(u);", []),
    ("crates/x/src/a.rs", "// ureq::get(url) would read bare\nlet x = \"Agent::new_with_defaults()\";", []),
]


def selftest():
    """The FIXED cases this reading answers wrongly, as FAIL lines."""
    return [f"FAIL\tthe reading says {findings(where, source)} of {source!r} in {where}, "
            f"where it must say {expected}"
            for where, source, expected in FIXED if findings(where, source) != expected]


def listed(path):
    """The rows of ci/timed-sockets.tsv, by file: its count; a malformed
    row as a ROW finding."""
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
            for kind, line in findings(where, handle.read()):
                if kind == "TIMEOUT" and where in rows:
                    counted[where] = counted.get(where, 0) + 1
                    continue
                print(f"{kind}\t{where}:{line}\t")
    for where, count in sorted(rows.items()):
        if counted.get(where, 0) != count:
            print(f"COUNT\t{where}\t{counted.get(where, 0)} where the row says {count}")
    print(f"inspected {inspected}")


if __name__ == "__main__":
    main()
