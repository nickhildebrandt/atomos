// SPDX-License-Identifier: Apache-2.0

//! The recorder of `tests/recorded.rs`'s fixtures: a seeded corpus of
//! request heads, response heads and chunk lines, each given to httparse
//! 1.10.1 -- the reader of hyper and of ureq's protocol crate -- and what it
//! answered written beside it: `requests.tsv`, `responses.tsv` and
//! `chunk-lines.tsv` here. No test runs it, and httparse is no dependency
//! of atomos's: it is built as the one source of a package of its own,
//! outside the workspace, whose one dependency is that release.
//!
//! Made again on a build VM (cargo and the crates.io registry are all it
//! needs), from this directory, so that the repository's
//! `rust-toolchain.toml` chooses the compiler the header names. The
//! package's `Cargo.toml`:
//!
//! ```toml
//! [package]
//! name = "make-fixtures"
//! version = "0.0.0"
//! edition = "2024"
//! publish = false
//!
//! [dependencies]
//! httparse = "=1.10.1"
//!
//! [workspace]
//! ```
//!
//! and the commands, the `grep` checking that the lock holds the release
//! recorded before, by its SHA-256:
//!
//! ```text
//! work=$(mktemp -d) && mkdir "$work/src"
//! cp make-fixtures.rs "$work/src/main.rs"
//! # write the Cargo.toml above to "$work/Cargo.toml", then:
//! cargo generate-lockfile --manifest-path "$work/Cargo.toml"
//! grep -q '^checksum = "6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87"$' "$work/Cargo.lock"
//! CARGO_TARGET_DIR="$work/target" cargo run --locked --release \
//!     --manifest-path "$work/Cargo.toml" -- "$PWD" \
//!     "release build, $(rustc --version | cut -d' ' -f1-2), on $(date -u +%Y-%m-%d)"
//! rm -r "$work"
//! ```
//!
//! The corpus is atomos's own and the same at every run, drawn from one
//! seed: of each kind, a quarter drawn as the property tests that asked
//! httparse itself drew theirs (bytes of a head, its line ends and
//! separators often, after one of three beginnings; a size of hexadecimal
//! digits and what an extension is made of) and three quarters shaped by
//! RFC 9112's grammar -- methods, targets, versions, statuses, reasons,
//! fields, chunk sizes and extensions -- each with one production broken
//! at most (three in five are), then one in four edited by a byte or two
//! that matter to the grammar and one in ten cut short. A row is the input
//! and httparse's answer, never a judgement: the test judges.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::path::Path;

/// The seed every input is drawn from.
const SEED: u64 = 0x0336_0395_2026_1228;

/// How many inputs of each kind are drawn as the former property tests
/// drew theirs.
const DRAWN: usize = 1024;

/// How many inputs of each kind are shaped by the grammar.
const SHAPED: usize = 3072;

/// How many fields httparse is given room for: more than atomos-http's
/// standard limits let its reader take.
const ROOM: usize = 128;

/// The bytes after a chunk's line, as the test gives the line to both
/// readers: its end, an empty trailer section, and more data than any size
/// the line may say.
fn after_chunk_line() -> Vec<u8> {
    [&b"\r\n\r\n"[..], &vec![b'x'; 1 << 16]].concat()
}

/// SplitMix64: a small generator whose sequence a seed fixes.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// A number below `bound`.
    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound).unwrap_or(u64::MAX)).unwrap_or(0)
    }

    /// Whether a chance of `part` in `whole` came.
    fn chance(&mut self, part: usize, whole: usize) -> bool {
        self.below(whole) < part
    }

    /// The index of one of `weights`, drawn in their proportion.
    fn weighted(&mut self, weights: &[usize]) -> usize {
        let mut draw = self.below(weights.iter().sum());
        for (index, weight) in weights.iter().enumerate() {
            if draw < *weight {
                return index;
            }
            draw -= weight;
        }
        weights.len() - 1
    }

    /// One of `items`.
    fn pick<'a, T: ?Sized>(&mut self, items: &[&'a T]) -> &'a T {
        items[self.below(items.len())]
    }

    /// Any byte.
    fn byte(&mut self) -> u8 {
        self.next().to_le_bytes()[0]
    }

    /// A byte from `low` to `high`, both included.
    fn within(&mut self, low: u8, high: u8) -> u8 {
        low + u8::try_from(self.below(usize::from(high - low) + 1)).unwrap_or(0)
    }
}

/// The characters of a token (RFC 9110 section 5.6.2).
const TCHAR: &[u8] =
    b"!#$%&'*+-.^_`|~0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

/// A token of one to `most` characters.
fn token(random: &mut Random, most: usize) -> Vec<u8> {
    (0..=random.below(most))
        .map(|_| TCHAR[random.below(TCHAR.len())])
        .collect()
}

/// Bytes of a head, as the former property test drew them after one of
/// its beginnings: visible ASCII mostly, its line ends and separators
/// often, now and then any byte.
fn drawn_head(random: &mut Random, beginnings: [&[u8]; 3]) -> Vec<u8> {
    let mut out = random.pick(&beginnings).to_vec();
    for _ in 0..random.below(160) {
        let byte = match random.weighted(&[6, 2, 1, 3, 3, 2, 1]) {
            0 => random.within(0x21, 0x7e),
            1 => b' ',
            2 => b'\t',
            3 => b'\r',
            4 => b'\n',
            5 => b':',
            _ => random.byte(),
        };
        out.push(byte);
    }
    out
}

/// A hexadecimal digit, of the digits, the small letters or the capitals
/// alike often.
fn hex_digit(random: &mut Random) -> u8 {
    match random.below(3) {
        0 => random.within(b'0', b'9'),
        1 => random.within(b'a', b'f'),
        _ => random.within(b'A', b'F'),
    }
}

/// A chunk's line as the former property test drew it: a size of
/// hexadecimal digits often, then anything of what an extension and its
/// faults are made of.
fn drawn_chunk_line(random: &mut Random) -> Vec<u8> {
    let mut out = Vec::new();
    for _ in 0..random.below(6) {
        out.push(hex_digit(random));
    }
    for _ in 0..random.below(24) {
        let byte = match random.weighted(&[3, 3, 2, 1, 1, 2, 1, 3, 1, 1, 1]) {
            0 => hex_digit(random),
            1 => b';',
            2 => b'=',
            3 => b'"',
            4 => b'\\',
            5 => b' ',
            6 => b'\t',
            7 => random.within(b'g', b'z'),
            8 => b'\r',
            9 => b'\n',
            _ => random.byte(),
        };
        out.push(byte);
    }
    out
}

/// The one fault a shaped head carries, if any: each a production of RFC
/// 9112's grammar broken once, or a form one reader takes and another
/// refuses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fault {
    /// None: the head reads.
    None,
    /// A line ended by a line feed alone.
    BareLineFeed,
    /// A carriage return that no line feed follows.
    BareCarriageReturn,
    /// A field folded over lines.
    Folded,
    /// White space between a field's name and its colon.
    SpaceBeforeColon,
    /// A field's name of a character no token holds, or none.
    Name,
    /// A field's value holding a control character.
    Value,
    /// A field line without a colon.
    Colonless,
    /// A start line's separator other than one space.
    Separator,
    /// The start line's first part broken: a method or a version.
    First,
    /// The start line's middle broken: a target or a status.
    Middle,
    /// The start line's last part broken: a version or a reason.
    Last,
    /// Empty lines before the start line, more than one.
    EmptyLines,
    /// The empty line that ends the head left out.
    Unended,
}

/// A fault for a shaped head: none in about two of five.
fn fault(random: &mut Random) -> Fault {
    [
        Fault::None,
        Fault::BareLineFeed,
        Fault::BareCarriageReturn,
        Fault::Folded,
        Fault::SpaceBeforeColon,
        Fault::Name,
        Fault::Value,
        Fault::Colonless,
        Fault::Separator,
        Fault::First,
        Fault::Middle,
        Fault::Last,
        Fault::EmptyLines,
        Fault::Unended,
    ][random.weighted(&[18, 2, 2, 2, 2, 2, 2, 1, 2, 3, 3, 3, 1, 1])]
}

/// A request's method: a token.
fn method(random: &mut Random) -> Vec<u8> {
    if random.chance(1, 3) {
        return token(random, 10);
    }
    random
        .pick(&[
            &b"GET"[..],
            b"POST",
            b"PUT",
            b"HEAD",
            b"OPTIONS",
            b"CONNECT",
            b"DELETE",
            b"PATCH",
            b"TRACE",
            b"M-SEARCH",
            b"get",
        ])
        .to_vec()
}

/// A method broken: of a character no token holds, or empty.
fn broken_method(random: &mut Random) -> Vec<u8> {
    random
        .pick(&[
            &b""[..],
            b"G@T",
            b"GET/",
            b"GE\"T",
            b"G(E)T",
            b"GET\x7f",
            b"G\xc3\x89T",
            b"GE,T",
        ])
        .to_vec()
}

/// The characters of a path segment and a query (RFC 3986 section 3.3):
/// unreserved, sub-delims, `:` and `@`, and `/` and `?`.
const PCHAR: &[u8] =
    b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._~!$&'()*+,;=:@/?";

/// A request's target, in each form RFC 9112 section 3.2 names.
fn target(random: &mut Random) -> Vec<u8> {
    if random.chance(1, 3) {
        let mut out = vec![b'/'];
        for _ in 0..random.below(24) {
            if random.chance(1, 12) {
                out.extend_from_slice(random.pick(&[&b"%20"[..], b"%7E", b"%c3%a9", b"%2F"]));
            } else {
                out.push(PCHAR[random.below(PCHAR.len())]);
            }
        }
        return out;
    }
    random
        .pick(&[
            &b"/"[..],
            b"/index.html",
            b"/a/b?c=d&e=%20f",
            b"/%7Euser/",
            b"/a;b=c/d",
            b"*",
            b"http://a.test/x?y",
            b"http://[::1]:8080/",
            b"http://user@a.test/",
            b"a.test:443",
            b"[2001:db8::1]:443",
            b"//a.test/x",
        ])
        .to_vec()
}

/// A target broken: a character no URI holds, a fragment, beyond ASCII, a
/// control character, or empty.
fn broken_target(random: &mut Random) -> Vec<u8> {
    let broken: &[u8] = random.pick(&[
        &b"\""[..],
        b"<",
        b">",
        b"\\",
        b"^",
        b"`",
        b"{",
        b"|",
        b"}",
        b"#",
        b"\x7f",
        b"\x01",
        b"\xc3\xa9",
        b"\x80",
    ]);
    if random.chance(1, 10) {
        return Vec::new();
    }
    [&b"/a"[..], broken, b"b"].concat()
}

/// A version broken: another version, another spelling, or none.
fn broken_version(random: &mut Random) -> Vec<u8> {
    random
        .pick(&[
            &b"HTTP/1.0"[..],
            b"HTTP/2.0",
            b"HTTP/0.9",
            b"HTTP/1.10",
            b"HTTP/11",
            b"http/1.1",
            b"HTTP/1.",
            b"HTTP/1.1x",
            b"HTTP/1.1 ",
            b"HTPT/1.1",
            b"",
        ])
        .to_vec()
}

/// A separator broken: two spaces, a tab, or none.
fn broken_separator(random: &mut Random) -> &'static [u8] {
    random.pick(&[&b"  "[..], b"\t", b"", b" \t"])
}

/// A field's name: a token.
fn header_field_name(random: &mut Random) -> Vec<u8> {
    if random.chance(1, 2) {
        return token(random, 16);
    }
    random
        .pick(&[
            &b"Host"[..],
            b"Content-Length",
            b"Transfer-Encoding",
            b"Connection",
            b"Accept",
            b"X-Forwarded-For",
            b"Set-Cookie",
            b"host",
        ])
        .to_vec()
}

/// A field's name broken: of a character no token holds, or empty.
fn broken_name(random: &mut Random) -> Vec<u8> {
    random
        .pick(&[
            &b""[..],
            b"Bad Name",
            b"Na\"me",
            b"N\x7fame",
            b"N\xc3\xa4me",
            b"Na(me)",
            b"Na/me",
            b"Na\x00me",
        ])
        .to_vec()
}

/// A field's value: visible text and the white space within it,
/// obsolete text, the framing values, white space around it, or none.
fn field_value(random: &mut Random) -> Vec<u8> {
    let value = match random.weighted(&[8, 1, 2, 3]) {
        0 => {
            let mut out: Vec<u8> = (0..random.below(28))
                .map(|_| match random.weighted(&[16, 1, 1]) {
                    0 => random.within(0x21, 0x7e),
                    1 => b' ',
                    _ => b'\t',
                })
                .collect();
            out = out.trim_ascii().to_vec();
            out
        }
        1 => Vec::new(),
        2 => [&b"caf"[..], &[random.within(0x80, 0xff)], b"!"].concat(),
        _ => random
            .pick(&[
                &b"5"[..],
                b"05",
                b"5, 5",
                b"18446744073709551616",
                b"chunked",
                b"gzip, chunked",
                b"chunked, gzip",
                b"close",
                b"keep-alive",
                b"\"quoted \\\" string\"",
                b"a.test",
            ])
            .to_vec(),
    };
    if random.chance(1, 4) {
        let space = random.pick(&[&b" "[..], b"\t", b"  ", b" \t"]);
        [space, &value[..], space].concat()
    } else {
        value
    }
}

/// A field's value broken: a control character within it.
fn broken_value(random: &mut Random) -> Vec<u8> {
    let control = *random.pick(&[&0_u8, &1, &0x0b, &0x0c, &0x1f, &0x7f]);
    [&b"a"[..], &[control], b"b"].concat()
}

/// A head's lines -- `start` and fields -- written with their ends, the
/// one `fault` given carried into them.
fn head(random: &mut Random, start: Vec<u8>, fault: Fault) -> Vec<u8> {
    let mut lines = vec![start];
    let count = random.weighted(&[2, 4, 4, 3, 2, 1, 1]);
    let count = if matches!(
        fault,
        Fault::Folded | Fault::SpaceBeforeColon | Fault::Name | Fault::Value | Fault::Colonless
    ) {
        count.max(1)
    } else {
        count
    };
    let broken = 1 + random.below(count.max(1));
    for index in 1..=count {
        let mut line = if index == broken && fault == Fault::Name {
            broken_name(random)
        } else {
            header_field_name(random)
        };
        if index == broken && fault == Fault::SpaceBeforeColon {
            line.extend_from_slice(random.pick(&[&b" "[..], b"\t"]));
        }
        if !(index == broken && fault == Fault::Colonless) {
            line.extend_from_slice([&b": "[..], b":"][random.weighted(&[4, 1])]);
        }
        if index == broken && fault == Fault::Value {
            line.extend_from_slice(&broken_value(random));
        } else {
            line.extend_from_slice(&field_value(random));
        }
        lines.push(line);
        if index == broken && fault == Fault::Folded {
            lines.push(b" folded".to_vec());
        }
    }
    let ended = lines.len();
    let at = random.below(ended);
    let mut out = Vec::new();
    match fault {
        Fault::EmptyLines => out.extend_from_slice(b"\r\n\r\n"),
        Fault::None if random.chance(1, 10) => out.extend_from_slice(b"\r\n"),
        _ => {}
    }
    for (index, line) in lines.iter().enumerate() {
        out.extend_from_slice(line);
        out.extend_from_slice(match fault {
            Fault::BareLineFeed if index == at => b"\n",
            Fault::BareCarriageReturn if index == at => b"\r",
            _ => b"\r\n",
        });
    }
    if fault != Fault::Unended {
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// `bytes` after up to two edits of a byte -- one inserted, replaced or
/// taken out -- in one of four, and, where `cut`, cut short in one of ten.
fn edited(random: &mut Random, mut bytes: Vec<u8>, cut: bool) -> Vec<u8> {
    if random.chance(1, 4) {
        for _ in 0..=random.below(2) {
            let byte = edit_byte(random);
            match random.weighted(&[2, 2, 1]) {
                0 => {
                    let at = random.below(bytes.len() + 1);
                    bytes.insert(at, byte);
                }
                1 if !bytes.is_empty() => {
                    let at = random.below(bytes.len());
                    bytes[at] = byte;
                }
                _ if !bytes.is_empty() => {
                    let at = random.below(bytes.len());
                    bytes.remove(at);
                }
                _ => bytes.push(byte),
            }
        }
    }
    if cut && random.chance(1, 10) {
        let kept = random.below(bytes.len() + 1);
        bytes.truncate(kept);
    }
    bytes
}

/// A byte that matters to the grammar, for an edit.
fn edit_byte(random: &mut Random) -> u8 {
    match random.weighted(&[3, 3, 2, 1, 2, 1, 1, 1, 1, 1, 1, 2, 1]) {
        0 => b'\r',
        1 => b'\n',
        2 => b' ',
        3 => b'\t',
        4 => b':',
        5 => 0,
        6 => 0x7f,
        7 => 0x80,
        8 => 0xff,
        9 => b'"',
        10 => b'/',
        11 => random.within(0x21, 0x7e),
        _ => random.byte(),
    }
}

/// A request head shaped by the grammar with one fault at most, a content
/// after it in one of four, then edited now and then.
fn shaped_request(random: &mut Random) -> Vec<u8> {
    let fault = fault(random);
    let mut start = if fault == Fault::First {
        broken_method(random)
    } else {
        method(random)
    };
    start.extend_from_slice(if fault == Fault::Separator && random.chance(1, 2) {
        broken_separator(random)
    } else {
        b" "
    });
    start.extend_from_slice(&if fault == Fault::Middle {
        broken_target(random)
    } else {
        target(random)
    });
    start.extend_from_slice(if fault == Fault::Separator {
        broken_separator(random)
    } else {
        b" "
    });
    start.extend_from_slice(&if fault == Fault::Last {
        broken_version(random)
    } else {
        b"HTTP/1.1".to_vec()
    });
    let mut out = head(random, start, fault);
    if random.chance(1, 4) {
        out.extend_from_slice(b"hello\r\n");
    }
    edited(random, out, true)
}

/// A response head shaped by the grammar with one fault at most, a content
/// after it in one of four, then edited now and then.
fn shaped_response(random: &mut Random) -> Vec<u8> {
    let fault = fault(random);
    let mut start = Vec::new();
    start.extend_from_slice(&if fault == Fault::First {
        broken_version(random)
    } else {
        b"HTTP/1.1".to_vec()
    });
    start.extend_from_slice(if fault == Fault::Separator {
        broken_separator(random)
    } else {
        b" "
    });
    if fault == Fault::Middle {
        start.extend_from_slice(random.pick(&[
            &b"600"[..],
            b"099",
            b"000",
            b"20",
            b"2000",
            b"abc",
            b"2O0",
            b"-20",
            b"",
        ]));
    } else if random.chance(1, 3) {
        start.extend_from_slice(random.pick(&[
            &b"100"[..],
            b"101",
            b"103",
            b"199",
            b"200",
            b"204",
            b"304",
            b"404",
            b"599",
        ]));
    } else {
        let status = 100 + random.below(500);
        start.extend_from_slice(status.to_string().as_bytes());
    }
    if fault == Fault::Last {
        start.extend_from_slice(random.pick(&[
            &b" x\x01y"[..],
            b" x\x7fy",
            b" x\x00y",
            b"x",
            b"\tOK",
        ]));
    } else {
        match random.weighted(&[10, 2, 2, 1, 1, 3]) {
            0 => start.extend_from_slice(b" OK"),
            1 => start.push(b' '),
            2 => {}
            3 => start.extend_from_slice(b" Not\tFound"),
            4 => start.extend_from_slice(b" Ori\xc3\xabntatie"),
            _ => {
                start.push(b' ');
                start.extend_from_slice(&token(random, 12));
            }
        }
    }
    let mut out = head(random, start, fault);
    if random.chance(1, 4) {
        out.extend_from_slice(b"hello");
    }
    edited(random, out, true)
}

/// A chunk's line shaped by RFC 9112 section 7.1's grammar -- a size, its
/// extensions with the white space around their parts, a quoted value --
/// and its end, with one fault at most, then edited now and then.
fn shaped_chunk_line(random: &mut Random) -> Vec<u8> {
    let faulty = random.chance(1, 2);
    let fault = random.below(12);
    let mut out = Vec::new();
    if random.chance(1, 5) {
        out.resize(1 + random.below(3), b'0');
    }
    let digits = match fault {
        0 if faulty => 0,
        1 if faulty => 17,
        _ => [1, 2, 3, 4, 16][random.weighted(&[10, 6, 4, 2, 1])],
    };
    for _ in 0..digits {
        out.push(b"0123456789abcdefABCDEF"[random.below(22)]);
    }
    if faulty && fault == 2 {
        out.extend_from_slice(random.pick(&[&b"g"[..], b" 1", b"x", b"+", b"-", b"."]));
    }
    if faulty && fault == 3 {
        out = [random.pick(&[&b" "[..], b"+", b"0x", b"\t"]), &out[..]].concat();
    }
    for extension in 0..random.weighted(&[6, 3, 1, 1]) {
        if random.chance(1, 5) {
            out.extend_from_slice(random.pick(&[&b" "[..], b"\t", b"  "]));
        }
        out.push(b';');
        if random.chance(1, 5) {
            out.push(b' ');
        }
        if faulty && fault == 4 && extension == 0 {
            out.push(*random.pick(&[&b'@', &b'"', &b',', &b'\x01']));
        } else {
            out.extend_from_slice(&token(random, 6));
        }
        if random.chance(1, 2) {
            if random.chance(1, 6) {
                out.push(b' ');
            }
            out.push(b'=');
            if random.chance(1, 6) {
                out.push(b' ');
            }
            if faulty && fault == 5 && extension == 0 {
                out.extend_from_slice(random.pick(&[&b"\"unended"[..], b"", b"\"a\x01\"", b"a b"]));
            } else if random.chance(1, 2) {
                out.extend_from_slice(&token(random, 6));
            } else {
                out.extend_from_slice(random.pick(&[
                    &b"\"a \\\" b\""[..],
                    b"\"\"",
                    b"\"caf\xc3\xa9\"",
                ]));
            }
        }
    }
    if faulty && fault == 6 {
        out.extend_from_slice(random.pick(&[&b" "[..], b"\t"]));
    }
    out.extend_from_slice(match fault {
        7 if faulty => b"\n",
        8 if faulty => b"\r",
        9 if faulty => b"",
        _ => b"\r\n",
    });
    edited(random, out, false)
}

/// `bytes` as a row writes them: printable ASCII as it is but the
/// backslash, the backslash, a tab, a carriage return and a line feed as
/// `\\`, `\t`, `\r` and `\n`, every other byte as `\xHH`.
fn tsv_escaped(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        match byte {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\r' => out.push_str("\\r"),
            b'\n' => out.push_str("\\n"),
            0x20..=0x7e => out.push(char::from(byte)),
            _ => {
                let _ = write!(out, "\\x{byte:02x}");
            }
        }
    }
    out
}

/// The fields httparse read, as a row's columns go on.
fn fields_written(out: &mut String, fields: &[httparse::Header<'_>]) {
    for field in fields {
        let _ = write!(
            out,
            "\t{}\t{}",
            tsv_escaped(field.name.as_bytes()),
            tsv_escaped(field.value)
        );
    }
}

/// What httparse answers of a request head.
fn request_answer(input: &[u8]) -> String {
    let mut fields = [httparse::EMPTY_HEADER; ROOM];
    let mut request = httparse::Request::new(&mut fields);
    match request.parse(input) {
        Ok(httparse::Status::Partial) => "partial".to_owned(),
        Ok(httparse::Status::Complete(length)) => {
            let mut out = format!(
                "taken\t{length}\t{}\t{}\t{}",
                tsv_escaped(request.method.unwrap_or_default().as_bytes()),
                tsv_escaped(request.path.unwrap_or_default().as_bytes()),
                request.version.unwrap_or_default(),
            );
            fields_written(&mut out, request.headers);
            out
        }
        Err(error) => format!("refused\t{error:?}"),
    }
}

/// What httparse answers of a response head.
fn response_answer(input: &[u8]) -> String {
    let mut fields = [httparse::EMPTY_HEADER; ROOM];
    let mut response = httparse::Response::new(&mut fields);
    match response.parse(input) {
        Ok(httparse::Status::Partial) => "partial".to_owned(),
        Ok(httparse::Status::Complete(length)) => {
            let mut out = format!(
                "taken\t{length}\t{}\t{}\t{}",
                response.code.unwrap_or_default(),
                response.version.unwrap_or_default(),
                tsv_escaped(response.reason.unwrap_or_default().as_bytes()),
            );
            fields_written(&mut out, response.headers);
            out
        }
        Err(error) => format!("refused\t{error:?}"),
    }
}

/// What httparse answers of a chunk's line, given with what follows it in
/// the test.
fn chunk_line_answer(line: &[u8]) -> String {
    let input = [line, &after_chunk_line()].concat();
    match httparse::parse_chunk_size(&input) {
        Ok(httparse::Status::Partial) => "partial".to_owned(),
        Ok(httparse::Status::Complete((taken, size))) => format!("taken\t{taken}\t{size}"),
        Err(httparse::InvalidChunkSize) => "refused".to_owned(),
    }
}

/// `DRAWN` inputs drawn and `SHAPED` shaped, none twice, in that order.
fn corpus(
    random: &mut Random,
    mut drawn: impl FnMut(&mut Random) -> Vec<u8>,
    mut shaped: impl FnMut(&mut Random) -> Vec<u8>,
) -> Vec<Vec<u8>> {
    let mut seen = HashSet::new();
    let mut inputs = Vec::with_capacity(DRAWN + SHAPED);
    while inputs.len() < DRAWN {
        let input = drawn(random);
        if seen.insert(input.clone()) {
            inputs.push(input);
        }
    }
    while inputs.len() < DRAWN + SHAPED {
        let input = shaped(random);
        if seen.insert(input.clone()) {
            inputs.push(input);
        }
    }
    inputs
}

/// The file of one kind: its header and a row an input.
fn recording_written(
    directory: &Path,
    name: &str,
    head: &str,
    inputs: &[Vec<u8>],
    answer: impl Fn(&[u8]) -> String,
) -> std::io::Result<()> {
    let mut out = String::from(head);
    for input in inputs {
        // A row never begins with the `#` of a line of the header.
        let row = tsv_escaped(input);
        let row = match row.strip_prefix('#') {
            Some(rest) => format!("\\x23{rest}"),
            None => row,
        };
        let _ = writeln!(out, "{row}\t{}", answer(input));
    }
    std::fs::write(directory.join(name), out)
}

/// The header every file begins with: what it holds, its origin, how it is
/// made again, and how its rows read.
fn header(what: &str, asked: &str, recorded: &str, rows: &str) -> String {
    format!(
        "# {what}\n\
         #\n\
         # Origin: httparse 1.10.1 (https://github.com/seanmonstar/httparse,\n\
         # crates.io's release of SHA-256\n\
         # 6dbf3de79e51f3d586ab4cb9d5c3e2c14aa28ed23d180cf89b4df0454a69cc87,\n\
         # MIT OR Apache-2.0), {asked}.\n\
         # Recorded by make-fixtures.rs beside this file, built against that\n\
         # release alone ({recorded}). The inputs are\n\
         # atomos's own, drawn from the seed {SEED:#x}: the first {DRAWN} as the\n\
         # property tests that asked httparse itself drew theirs, the next\n\
         # {SHAPED} shaped by RFC 9112's grammar, each with one fault at most,\n\
         # some edited. Only what httparse answered is taken of it, no line of\n\
         # its code.\n\
         #\n\
         # Made again by the recipe in make-fixtures.rs's header, from this\n\
         # directory, on a build VM (cargo and the crates.io registry); the\n\
         # same seed draws the same inputs.\n\
         #\n\
         # Rows: {count}. A row: tab-separated, the input first, every byte of\n\
         # it and of each answered part escaped -- printable ASCII as it is but\n\
         # the backslash; \\\\, \\t, \\r and \\n; \\xHH for every other byte --\n\
         # then what httparse answered:\n\
         {rows}",
        count = DRAWN + SHAPED,
    )
}

fn main() -> std::io::Result<()> {
    let mut arguments = std::env::args().skip(1);
    let (Some(directory), Some(recorded)) = (arguments.next(), arguments.next()) else {
        eprintln!("usage: make-fixtures <directory> <how and when it was recorded>");
        std::process::exit(2);
    };
    let directory = Path::new(&directory);
    let mut random = Random(SEED);

    let requests = corpus(
        &mut random,
        |random| drawn_head(random, [b"GET /", b"POST /a HTTP/1.1\r\n", b""]),
        shaped_request,
    );
    recording_written(
        directory,
        "requests.tsv",
        &header(
            "Request heads, and what httparse 1.10.1 read of each: tests/recorded.rs\n\
             # holds atomos-http's reader of heads to it (decision 0336).",
            "its `Request::parse` with room for 128 fields",
            &recorded,
            "#   partial                    it waits for more\n\
             #   refused <error>            its error's name\n\
             #   taken <length> <method> <target> <minor version> [<name> <value>]...\n",
        ),
        &requests,
        request_answer,
    )?;

    let responses = corpus(
        &mut random,
        |random| {
            drawn_head(
                random,
                [b"HTTP/1.1 200", b"HTTP/1.0 404 Not Found\r\n", b""],
            )
        },
        shaped_response,
    );
    recording_written(
        directory,
        "responses.tsv",
        &header(
            "Response heads, and what httparse 1.10.1 read of each: tests/recorded.rs\n\
             # holds atomos-http's reader of heads to it (decision 0336).",
            "its `Response::parse` with room for 128 fields",
            &recorded,
            "#   partial                    it waits for more\n\
             #   refused <error>            its error's name\n\
             #   taken <length> <status> <minor version> <reason> [<name> <value>]...\n",
        ),
        &responses,
        response_answer,
    )?;

    let lines = corpus(&mut random, drawn_chunk_line, shaped_chunk_line);
    recording_written(
        directory,
        "chunk-lines.tsv",
        &header(
            "Chunk lines, and what httparse 1.10.1 read of each: tests/recorded.rs\n\
             # holds atomos-http's decoder of chunks to it (decision 0395).",
            "its `parse_chunk_size`, each line given with \\r\\n\\r\\n and\n\
             # 65,536 bytes of x after it, as the test gives it",
            &recorded,
            "#   partial                    it waits for more\n\
             #   refused                    it refused the line\n\
             #   taken <bytes of the line> <size>\n",
        ),
        &lines,
        chunk_line_answer,
    )
}
