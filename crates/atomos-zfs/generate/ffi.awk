# SPDX-License-Identifier: Apache-2.0
#
# generate.sh's fixed changes to bindgen's output (see src/raw/ffi.rs's
# header): a `///` above every item that carries no documentation, naming
# its C declaration; the `SAFETY:` comment above the one `unsafe extern
# "C"` block -- and no link attribute: the build script is the one way the
# libraries are linked, from the project's sysroot; the `SAFETY:` comment
# above every callback's type; the reason of each layout assertion's
# `allow`; and bindgen's derives in §5d rule 24's order.
function named(line,    rest) {
    rest = line
    sub(/^ *pub (unsafe )?(fn|type|struct|union|const|static|enum) (mut )?/, "", rest)
    sub(/[^A-Za-z0-9_].*$/, "", rest)
    return rest
}
/^ *#\[doc/ { documented = 1 }
/^unsafe extern "C" \{/ {
    print "// SAFETY: ZF-1: the declarations are OpenZFS 2.4.5's, generated from its headers,"
    print "// and the libraries linked are that release's, from the project's sysroot at build"
    print "// time and the image's atomos-openzfs package at run time, held to the pin by"
    print "// `atomos_zfs::Zfs::open` before anything else is called."
    print
    next
}
/unsafe extern "C" fn/ {
    print "// SAFETY: ZF-1: a function libzfs calls back, typed as its header declares it."
    print
    next
}
/^ *pub (unsafe )?(fn|type|struct|union|const|static|enum) / {
    if (!documented && !inside_struct) {
        match($0, /^ */)
        # `free` is the C library's, which OpenZFS's headers include.
        origin = named($0) == "free" ? "glibc's" : "OpenZFS 2.4.5's"
        print substr($0, 1, RLENGTH) "/// `" named($0) "`, " origin " C declaration of that name."
    }
}
/^#\[allow\(clippy::unnecessary_operation, clippy::identity_op\)\]$/ {
    print "#[allow("
    print "    clippy::unnecessary_operation,"
    print "    clippy::identity_op,"
    print "    reason = \"bindgen's layout assertion: each line indexes a one-element array by the C size or offset less Rust's, which compiles only where they agree; an offset of nought is written `- 0usize`\""
    print ")]"
    next
}
/^ *#\[derive\(Debug, Copy, Clone\)\]$/ {
    sub(/Copy, Clone/, "Clone, Copy")
    print
    next
}
/^ *#\[/ { print; next }
{ documented = 0; print }
/^pub struct .*\{$/ { inside_struct = 1 }
/^\}$/ { inside_struct = 0 }
