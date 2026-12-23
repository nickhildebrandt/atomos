#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
"""Turn bindgen's output into src/raw/ffi.rs, deterministically; run by
generate.sh beside it, never alone.

usage: ffi.py BODY INDEX DEFINES HEADER SAFETY OUT

BODY     bindgen's output for bindings.list
INDEX    `c-index-test -index-file bindings.h` (which header declares what)
DEFINES  `clang -E -dD bindings.h` (which header defines which macro)
HEADER   the comment block ffi.rs starts with
SAFETY   the link attributes and SAFETY comment above the extern block
OUT      the file written

The steps, each a pure function of the inputs:
1. before every item a `///` naming the C declaration and its header;
2. bindgen's `#[allow(..)]` on a layout assertion becomes an `#[expect]`
   of exactly the lint that fires there, with the reason, or goes;
3. a C parameter named `e` or `err` is named by its type;
4. the callback SAFETY line above each `unsafe extern "C" fn` type and the
   SAFETY block above the one `unsafe extern "C"` block;
5. each derive's traits in std's documented order, as section 5d rule 24
   holds every file to (atomos-conformance's `order::derives`): bindgen
   derives std's traits alone, and writes `Copy` before `Clone`.
rustfmt runs on OUT afterwards (generate.sh).
"""

import re
import sys

body_path, index_path, defines_path, header_path, safety_path, out_path = sys.argv[1:]

# --- which header holds which C name ------------------------------------

declared = {}  # name -> (header, definition?)
for line in open(index_path, encoding="utf-8"):
    if not line.startswith("[indexDeclaration]:"):
        continue
    fields = dict(
        part.split(": ", 1) for part in line.rstrip("\n").split(" | ") if ": " in part
    )
    name = fields.get("name")
    location = fields.get("loc", "")
    if not name or name == "<anon-tag>" or not location:
        continue
    path = location.rsplit(":", 2)[0]
    definition = fields.get("isDef") == "1"
    known = declared.get(name)
    if known is None or (definition and not known[1]):
        declared[name] = (path, definition)

defined = {}  # macro -> header
current = None
marker = re.compile(r'^# \d+ "([^"]+)"')
define = re.compile(r"^#define ([A-Za-z_][A-Za-z0-9_]*)")
for line in open(defines_path, encoding="utf-8"):
    m = marker.match(line)
    if m:
        current = m.group(1)
        continue
    m = define.match(line)
    if m and current and current.startswith("/"):
        defined[m.group(1)] = current


def include(path):
    for prefix in ("/usr/include/x86_64-linux-gnu/", "/usr/include/"):
        if path.startswith(prefix):
            return "<" + path[len(prefix):] + ">"
    raise SystemExit(f"ffi.py: {path} is outside /usr/include")


def owner(path):
    return "OpenSSL's" if path.startswith("/usr/include/openssl/") else "The C library's"


# --- the items -----------------------------------------------------------

item = re.compile(
    r"^(\s*)pub (type|struct|union|const|fn|static(?: mut)?) ([A-Za-z_][A-Za-z0-9_]*)"
)
lines = open(body_path, encoding="utf-8").read().split("\n")
aliases = {}  # opaque struct tag -> the typedef naming it
for line in lines:
    m = re.match(r"^pub type ([A-Za-z_0-9]+) = ([A-Za-z_0-9]+);$", line)
    if m:
        aliases.setdefault(m.group(2), m.group(1))
opaque = set()
for number, line in enumerate(lines):
    m = item.match(line)
    if m and m.group(2) in ("struct", "union") and number + 1 < len(lines):
        if lines[number + 1].strip() == "_unused: [u8; 0],":
            opaque.add(m.group(3))


def doc(kind, name):
    if name.startswith("__BindgenOpaqueArray"):
        align = name[len("__BindgenOpaqueArray"):]
        return f"bindgen's own: the storage of an opaque C type, `T` aligned to {align} bytes."
    if kind == "const":
        if name in defined:
            path = defined[name]
            return f"{owner(path)} `{name}`, defined in `{include(path)}`."
        # An enumerator, which bindgen names after its enum's typedef:
        # `point_conversion_form_t_POINT_CONVERSION_UNCOMPRESSED`.
        for cut in range(len(name)):
            if name[cut] != "_":
                continue
            parent, child = name[:cut], name[cut + 1:]
            if parent in declared and child in declared:
                path = declared[child][0]
                return f"{owner(path)} `{child}`, an enumerator of `{parent}`, defined in `{include(path)}`."
        raise SystemExit(f"ffi.py: no header defines the macro or enumerator {name}")
    if name in declared and name not in opaque:
        path, definition = declared[name]
        verb = "defined" if definition and kind in ("struct", "union") else "declared"
        return f"{owner(path)} `{name}`, {verb} in `{include(path)}`."
    if name in opaque:
        # An opaque tag: declared where the typedef naming it is, if one does.
        if aliases.get(name) in declared:
            path = declared[aliases[name]][0]
        elif name in declared:
            path = declared[name][0]
        else:
            raise SystemExit(f"ffi.py: no header declares the struct {name}")
        return f"{owner(path)} `struct {name}`, declared (opaque) in `{include(path)}`."
    m = re.match(r"^(.+)__bindgen_ty_\d+$", name)
    if m and m.group(1) in declared:
        path = declared[m.group(1)][0]
        return f"The anonymous {kind} inside {owner(path)} `{m.group(1)}`, defined in `{include(path)}`."
    for cut in range(len(name)):
        if name[cut] != "_":
            continue
        parent, child = name[:cut], name[cut + 1:]
        if parent in declared and child in declared:
            path = declared[child][0]
            return f"The {kind} `{child}` inside {owner(path)} `{parent}`, defined in `{include(path)}`."
    raise SystemExit(f"ffi.py: no header declares {name}")


# --- a parameter named `e` or `err`, named by its type ---------------------

renamed = {
    "ENGINE": "engine",  # an ENGINE, which OpenSSL 3 ignores but still takes
    "BIGNUM": "exponent",  # the RSA public exponent, the only BIGNUM called e
    "::std::os::raw::c_ulong": "code",  # an error code of the error queue
}
parameter = re.compile(r"(?<![A-Za-z0-9_])(e|err): ((?:\*(?:mut|const) )*)([A-Za-z_:][A-Za-z0-9_:]*)")


def rename(line):
    def by_type(m):
        if m.group(3) not in renamed:
            raise SystemExit(f"ffi.py: a parameter {m.group(1)} of type {m.group(3)} has no name")
        return f"{renamed[m.group(3)]}: {m.group(2)}{m.group(3)}"

    return parameter.sub(by_type, line)


# --- the layout assertions -------------------------------------------------


def assertion_expect(block):
    # Inside a const block clippy's unnecessary_operation does not fire;
    # identity_op fires on a subtraction of 0, the expected offset of a
    # struct's first field.
    if not re.search(r"- 0usize\]", block):
        return []
    tested = re.search(r'\["Size of ([A-Za-z_0-9]+)"\]', block).group(1)
    reason = (
        f"bindgen's layout assertion of {tested}: it subtracts the expected offset 0"
        " as it does every other, so that the index fails the build on a mismatch"
    )
    return [f'#[expect(clippy::identity_op, reason = "{reason}")]']


# The traits std derives, in the order std documents them (section 5d
# rule 24).
STD = ["Debug", "Clone", "Copy", "PartialEq", "Eq", "PartialOrd", "Ord", "Hash", "Default"]


def derived(line):
    """A derive's line, its traits in std's order; a trait std does not
    derive stops the run, as no rule of this script places it."""
    head, rest = line.split("#[derive(", 1)
    names = [name.strip() for name in rest.removesuffix(")]").split(",")]
    unknown = [name for name in names if name not in STD]
    if unknown:
        raise SystemExit(f"ffi.py: a derive of a trait std does not derive: {unknown}")
    return head + "#[derive(" + ", ".join(sorted(names, key=STD.index)) + ")]"


out = []
pending = []  # attribute lines waiting for their item
number = 0
callback = '// SAFETY: OS-1: a function OpenSSL calls back, typed as its header declares it.'
while number < len(lines):
    line = rename(lines[number])
    stripped = line.strip()
    if stripped == "#[allow(clippy::unnecessary_operation, clippy::identity_op)]":
        end = number + 1
        while lines[end] != "};":
            end += 1
        block = "\n".join(lines[number + 1:end + 1])
        if not lines[number + 1].startswith("const _: () = {"):
            raise SystemExit(f"ffi.py: an allow on something else than a layout assertion: {lines[number + 1]}")
        out.extend(assertion_expect(block))
        out.extend(lines[number + 1:end + 1])
        number = end + 1
        continue
    if stripped.startswith("#[allow"):
        raise SystemExit(f"ffi.py: an allow this script does not know: {stripped}")
    if stripped.startswith("#[derive("):
        line = derived(line)
    if stripped.startswith("#["):
        pending.append(line)
        number += 1
        continue
    m = item.match(line)
    if m:
        out.append(f"{m.group(1)}/// {doc(m.group(2).split()[0], m.group(3))}")
    out.extend(pending)
    pending = []
    if 'unsafe extern "C" fn' in line:
        indent = line[: len(line) - len(line.lstrip())]
        out.append(indent + callback)
    out.append(line)
    number += 1
assert not pending

text = "\n".join(out)
safety = open(safety_path, encoding="utf-8").read()
assert text.count('unsafe extern "C" {') == 1
text = text.replace('unsafe extern "C" {', safety + 'unsafe extern "C" {', 1)
open(out_path, "w", encoding="utf-8").write(open(header_path, encoding="utf-8").read() + text)
