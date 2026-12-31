# SPDX-License-Identifier: Apache-2.0
"""No port found free and given up (CONTRIBUTING §5d rule 37, QA 2026-12-14):
a server's port is drawn by atomos_testkit_network::listening::candidate, which binds
nothing, and proven the server's own by listening::started.

Read: the repository root and the Rust sources to inspect, as arguments.
Written on standard output: one finding a line, `<path>:<line>: <form>`, and
last a line `inspected <n>` with the number of files read. Before it reads
anything it asks itself the cases in FIXED, and answers with lines starting
FAIL instead where one is wrong.

A port found free is a socket bound to port 0, its port read, and the socket
given up: free only while it is read, since the kernel may hand it to anybody
before a server binds it. The socket is given up in one of three ways, each
a form found here:

- *a temporary*: the socket is never named; its port is read in the chain of
  the bind itself -- `bind(..)?.local_addr()`, or a closure that reads it
  and returns nothing else, `.and_then(|s| s.local_addr())` -- and it is
  dropped at the end of the statement;
- *dropped, its port used after*: `drop(socket)`, and a name the port was
  read into is used after it;
- *its port leaves the block, the socket does not*: the block the socket is
  named in -- a function body that returns a value, a block that is one, a
  closure's -- ends with, or returns, the port, and the socket is moved
  nowhere: it ends with the block.

A bind to port 0 is one whose address ends in `:0"`, or whose last number is
a 0 closing a tuple or a constructor -- `(Ipv4Addr::LOCALHOST, 0)`,
`SocketAddr::from((Ipv4Addr::LOCALHOST, 0))` -- written there or in the
`let` of the name handed to it. Comments and literals are masked before the
code is read, so that a form a comment shows is not one.

A server told port 0 that says the port it got -- `openssl s_server -accept
127.0.0.1:0` and its `ACCEPT` line -- binds it itself and keeps it: the form
rule 37 prefers, race-free by construction, and no finding. The address is
an argument to a program, never handed to a `bind` here, and a FIXED case
holds it so. So is a server in a network namespace of its own (`unshare
--net`), which no other test shares: nothing else binds a port there, and a
fixed one -- `interface: 10.0.0.53@853`, `dig -p 853` -- is the server's,
race-free by construction (the Kea and Unbound oracles of
crates/atomos-modules/tests/networks.rs). Its port is written in a script,
never bound here, and a FIXED case holds that so too.

This is a reading of the source, not of its types: a socket passed to a
function by value, put in a struct or captured by a `move` closure is kept,
whatever that does with it after. It catches the forms the tree has had and
the ones a review named; a form it does not know is a case for FIXED.
"""

import os
import re
import sys

TOKEN = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\"|b?'(?:[^'\\]|\\.)')", re.S)
BIND = re.compile(r"(?:\b(?:TcpListener|UdpSocket)\s*::\s*|\.\s*)bind\s*\(")
PORT_ZERO = re.compile(r":0\"|,\s*0\s*\)")
NAMED = re.compile(r"&?\s*(?:mut\s+)?([A-Za-z_]\w*)\s*$")
LET = re.compile(r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=;]+)?=\s*$")

TEMPORARY = "a temporary socket's port is read: the socket ends with the statement"
DROPPED = "the socket is dropped and its port used after"
LEAVES = "its port leaves the block, the socket does not"


def masked(text):
    """`text` with every comment and literal blanked, lines kept."""
    return TOKEN.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def closing(code, start):
    """The index of the bracket that closes the one at `start`."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = []
    for index in range(start, len(code)):
        char = code[index]
        if char in pairs:
            stack.append(pairs[char])
        elif char in ")]}":
            if not stack or stack.pop() != char:
                return None
            if not stack:
                return index
    return None


def opening(code, end):
    """The index of the `{` of the block `end` is in, or None at the top."""
    depth = 0
    for index in range(end - 1, -1, -1):
        char = code[index]
        if char in ")]}":
            depth += 1
        elif char in "([{":
            if depth == 0:
                return index if char == "{" else opening(code, index)
            depth -= 1
    return None


def port_zero(original, code, argument, before):
    """Whether the address handed to bind is a port 0: written there, or in
    the `let` of the name handed."""
    if PORT_ZERO.search(original[argument[0]:argument[1]]):
        return True
    named = NAMED.fullmatch(code[argument[0]:argument[1]].strip())
    if not named:
        return False
    lets = list(re.finditer(r"\blet\s+(?:mut\s+)?" + re.escape(named.group(1)) + r"\b[^=;]*=([^;]*);",
                            code[:before]))
    if not lets:
        return False
    value = lets[-1].span(1)
    return bool(PORT_ZERO.search(original[value[0]:value[1]]))


def chain(code, index):
    """The calls and `?`s after a call that ends at `index`, as (name,
    arguments' span, end) each; `?` has the name "?"."""
    links = []
    while True:
        rest = re.compile(r"\s*(\?|\.\s*(\w+)\s*(?:::\s*<[^>]*>\s*)?(\()?)").match(code, index)
        if not rest:
            return links
        if rest.group(1) == "?":
            links.append(("?", None, rest.end()))
            index = rest.end()
            continue
        if rest.group(3) is None:
            # A field, or `.await`.
            links.append((rest.group(2), None, rest.end()))
            index = rest.end()
            continue
        end = closing(code, rest.end() - 1)
        if end is None:
            return links
        links.append((rest.group(2), (rest.end(), end), end + 1))
        index = end + 1


def released_in_closure(code, span):
    """Whether a closure handed to `and_then`, `map` and their kind reads
    its socket's port and returns nothing that is the socket."""
    text = code[span[0]:span[1]]
    parameter = re.match(r"\s*(?:move\s*)?\|\s*(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^|]*)?\|", text)
    if not parameter:
        return False
    name = re.escape(parameter.group(1))
    body = text[parameter.end():]
    if not re.search(r"\b" + name + r"\s*\.\s*local_addr\s*\(", body):
        return False
    rest = re.sub(r"\b" + name + r"\s*\.\s*local_addr\s*\(", "", body)
    return not re.search(r"\b" + name + r"\b", rest)


def words(text, name):
    return [m.start() for m in re.finditer(r"(?<![\w.])" + re.escape(name) + r"\b", text)]


def used(code, original, span, name):
    """Whether `name` is used in `span`: in the code, or as an argument a
    format string names inline, `{name}` or `{name:?}`."""
    return bool(words(code[span[0]:span[1]], name)
                or re.search(r"\{" + re.escape(name) + r"(?::[^{}]*)?\}", original[span[0]:span[1]]))


def kept(code, scope, name, after):
    """Whether the socket `name` is moved somewhere in the block after its
    `let`: by value to a call, into a struct, a tuple, or a `move` closure."""
    body = code[after:scope[1]]
    for move in re.finditer(r"\bmove\s*\|[^|]*\|", body):
        start = move.end()
        stripped = body[start:].lstrip()
        if stripped.startswith("{"):
            block = start + len(body[start:]) - len(stripped)
            end = closing(body, block) or len(body)
        else:
            end = start + len(re.match(r"[^,;)]*", body[start:]).group(0))
        if words(body[start:end], name):
            return True
    for at in words(body, name):
        before = body[:at].rstrip()
        following = body[at + len(name):].lstrip()
        if following.startswith(".") or following.startswith("::"):
            continue
        if before.endswith("&") or re.search(r"&\s*mut$", before) or re.search(r"\bdrop\s*\($", before):
            continue
        if re.search(r"\blet\s+(?:mut\s+)?$", before):
            # Named again: shadowed, not moved.
            continue
        return True
    return False


def yields(code, brace):
    """Whether the block opened at `brace` is a value: a function's body
    with a return type, a block assigned, or a closure's body."""
    before = code[:brace].rstrip()
    if before.endswith("="):
        return True
    if re.search(r"\|[^|;{}]*\|\s*(?:->\s*[^{;]+)?$", before):
        return True
    function = re.search(r"\bfn\s+\w+\s*(?:<[^{;]*>)?\s*\([^{;]*\)\s*(->\s*[^{;]+?)?\s*(?:where\b[^{;]*)?$", before)
    return bool(function and function.group(1) and function.group(1).replace(" ", "") != "->()")


def tail(code, scope):
    """The span of the expression a block ends with, if it ends with one."""
    depth, last = 0, scope[0] + 1
    for index in range(scope[0] + 1, scope[1]):
        char = code[index]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
            if depth == 0 and char == "}" and code[index + 1:scope[1]].lstrip()[:1] not in ("", ".", "?", ")"):
                last = index + 1
        elif char == ";" and depth == 0:
            last = index + 1
    return (last, scope[1]) if code[last:scope[1]].strip() else None


def released(original):
    """Each form in `original`, a Rust source, as (line, form)."""
    code = masked(original)
    found = []
    for bound in BIND.finditer(code):
        argument = (bound.end(), closing(code, bound.end() - 1))
        if argument[1] is None or not port_zero(original, code, argument, bound.start()):
            continue
        line = code.count("\n", 0, bound.start()) + 1
        links = chain(code, argument[1] + 1)
        if any(name == "local_addr" or (name in ("and_then", "map", "map_ok", "ok_then") and span
                                       and released_in_closure(code, span))
               for name, span, _ in links):
            found.append((line, TEMPORARY))
            continue
        start = bound.start()
        while start > 0 and re.match(r"[\w:\s]", code[start - 1]) and not code[:start].endswith("="):
            start -= 1
        named = LET.search(code[:start])
        if not named:
            continue
        name = named.group(1)
        statement = links[-1][2] if links else argument[1] + 1
        brace = opening(code, named.start())
        if brace is None:
            continue
        scope = (brace, closing(code, brace) or len(code))
        body = code[statement:scope[1]]
        ports = [m.group(1) for m in re.finditer(
            r"\blet\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=;]+)?=[^;]*?\b" + re.escape(name) + r"\s*\.\s*local_addr\s*\(",
            body)]
        read = r"\b" + re.escape(name) + r"\s*\.\s*local_addr\s*\("

        def mentions_port(span):
            return re.search(read, code[span[0]:span[1]]) or any(used(code, original, span, port) for port in ports)

        dropped = re.search(r"\bdrop\s*\(\s*" + re.escape(name) + r"\s*\)", body)
        if dropped and any(used(code, original, (statement + dropped.end(), scope[1]), port) for port in ports):
            found.append((line, DROPPED))
            continue
        if kept(code, scope, name, statement):
            continue
        ends = tail(code, scope)
        leaving = [(statement + m.end(), code.find(";", statement + m.end()) % (len(code) + 1))
                   for m in re.finditer(r"\breturn\b", body)]
        if ends and yields(code, brace):
            leaving.append(ends)
        if any(mentions_port(span) for span in leaving):
            found.append((line, LEAVES))
    return found


FIXED = [
    # The one-statement forms: a closure, typed or not, by and_then or map;
    # the chain itself; an address of two levels of parentheses.
    ("let port = TcpListener::bind(\"127.0.0.1:0\").and_then(|l| l.local_addr())?.port();", [(1, TEMPORARY)]),
    ("let p = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).map(|s: UdpSocket| s.local_addr());", [(1, TEMPORARY)]),
    ("let p = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?.local_addr()?.port();",
     [(1, TEMPORARY)]),
    ("let p = std::net::TcpListener::bind(\"[::1]:0\")\n    .expect(\"a port\")\n    .local_addr()\n    .unwrap();",
     [(1, TEMPORARY)]),
    # The multi-statement form the tree had (crates/atomos-oci/src/archive.rs,
    # crates/atomos-testkit-network/src/prefaced.rs).
    ("fn t() {\n    let l = TcpListener::bind(\"127.0.0.1:0\").expect(\"a port\");\n"
     "    let port = l.local_addr().expect(\"its address\").port();\n    drop(l);\n    connect(port);\n}",
     [(2, DROPPED)]),
    # The same, the port used only in a format string, as archive.rs had it.
    ("fn t() {\n    let nobody = TcpListener::bind(\"127.0.0.1:0\").expect(\"a port\");\n"
     "    let at = nobody.local_addr().expect(\"its address\");\n    drop(nobody);\n"
     "    assert!(fetch(&format!(\"http://{at}/\"), 64).is_err());\n}", [(2, DROPPED)]),
    ("fn t() -> String {\n    let l = TcpListener::bind(\"127.0.0.1:0\").unwrap();\n"
     "    let at = l.local_addr().unwrap();\n    format!(\"http://{at:?}/\")\n}", [(2, LEAVES)]),
    # A helper whose port outlives its socket, and a block that is one.
    ("fn free() -> u16 {\n    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();\n"
     "    l.local_addr().unwrap().port()\n}", [(2, LEAVES)]),
    ("fn free() -> std::io::Result<u16> {\n    let at = (Ipv4Addr::LOCALHOST, 0);\n"
     "    let l = TcpListener::bind(at)?;\n    let port = l.local_addr()?.port();\n    Ok(port)\n}",
     [(3, LEAVES)]),
    ("let port = {\n    let l = UdpSocket::bind(\"127.0.0.1:0\")?;\n    l.local_addr()?.port()\n};",
     [(2, LEAVES)]),
    ("fn free() -> u16 {\n    let l = TcpListener::bind(\"127.0.0.1:0\").unwrap();\n"
     "    let port = l.local_addr().unwrap().port();\n    if port > 0 {\n        return port;\n    }\n    0\n}",
     [(2, LEAVES)]),
    # Kept: handed on, returned with it, moved into a thread, its port used
    # while it lives, or a port that is not 0.
    ("fn t() -> (TcpListener, u16) {\n    let l = TcpListener::bind(\"127.0.0.1:0\").unwrap();\n"
     "    let port = l.local_addr().unwrap().port();\n    (l, port)\n}", []),
    ("fn t() -> Server {\n    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();\n"
     "    let port = listener.local_addr().unwrap().port();\n"
     "    std::thread::spawn(move || serve(listener.incoming()));\n    Server { port }\n}", []),
    ("fn t() -> Server {\n    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();\n"
     "    let port = listener.local_addr().unwrap().port();\n    Server { port, inner: Inner::new(listener) }\n}", []),
    ("fn t() {\n    let l = TcpListener::bind(\"127.0.0.1:0\").unwrap();\n"
     "    let port = l.local_addr().unwrap().port();\n    assert!(connect(port).is_ok());\n    drop(l);\n}", []),
    ("let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 8080)).and_then(|l| l.local_addr());", []),
    ("let kept = TcpListener::bind(\"127.0.0.1:0\").map(|l| (l.local_addr(), l));", []),
    # A server told port 0, which binds and keeps it itself, the port read
    # from what it says (crates/atomos-cryptography/src/tls/mod.rs).
    ("fn start(at: &Path) -> Server {\n    let mut child = Command::new(\"openssl\")\n"
     "        .args([\"s_server\", \"-accept\", \"127.0.0.1:0\", \"-www\"])\n"
     "        .stdout(Stdio::piped())\n        .spawn()\n        .expect(\"openssl s_server\");\n"
     "    let port = accepted(child.stdout.take().expect(\"its output\"));\n    Server { child, port }\n}",
     []),
    # A server in a network namespace of its own, on a fixed port, asked
    # from that namespace (crates/atomos-modules/tests/networks.rs): nothing
    # else binds there, and nothing is bound here.
    ("fn contained(script: &str) -> Output {\n    Command::new(\"unshare\")\n"
     "        .args([\"--user\", \"--map-root-user\", \"--net\", \"--fork\", \"sh\", \"-c\"])\n"
     "        .arg(format!(\"ip link set lo up && unbound -d -c up.conf & dig -p 853 @10.0.0.53 {script}\"))\n"
     "        .output()\n        .expect(\"unshare runs\")\n}", []),
    # Shown in a comment or a literal: not code.
    ("// TcpListener::bind(\"127.0.0.1:0\")?.local_addr()\nlet s = \"UdpSocket::bind(x).and_then(|s| s.local_addr())\";",
     []),
]


def selftest():
    """The FIXED cases this reading answers wrongly, as FAIL lines."""
    return [f"FAIL\tthe reading says {released(source)} of {source!r}, where it must say {expected}"
            for source, expected in FIXED if released(source) != expected]


def main():
    wrong = selftest()
    if wrong:
        print("\n".join(wrong))
        sys.exit(1)
    root, paths = sys.argv[1], sys.argv[2:]
    inspected = 0
    for path in paths:
        where = os.path.relpath(path, root)
        inspected += 1
        with open(path, encoding="utf-8") as handle:
            for line, form in released(handle.read()):
                print(f"{where}:{line}: {form}")
    print(f"inspected {inspected}")


if __name__ == "__main__":
    main()
