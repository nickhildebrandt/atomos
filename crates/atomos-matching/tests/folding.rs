// SPDX-License-Identifier: Apache-2.0

//! The one folding held to Python's: Unicode's compatibility caseless
//! match (D146) as Python's `unicodedata` and `str.casefold` compute it
//! over their own tables, every stacking mark then removed -- for every
//! character Python's Unicode version assigns, and for texts that mix
//! them. The folding's own tables may be of a later version (Debian 13's
//! Python 3.13 is of Unicode 15.1): a character assigned since is not
//! compared, and one assigned before folds alike in both, as Unicode's
//! stability policy holds case folding, normalization and the combining
//! classes of an assigned character.

use std::io::Write as _;
use std::process::Stdio;

/// D146, its stacking marks removed, of every assigned character and of a few
/// texts: one line each, the code points in hexadecimal, a tab, and the
/// folding's code points.
const PROGRAM: &str = r#"
import sys, unicodedata as u
def folded(text):
    once = u.normalize("NFKD", u.normalize("NFD", text).casefold())
    twice = u.normalize("NFKD", once.casefold())
    return "".join(c for c in twice if u.combining(c) in (0, 7, 9))
def line(text):
    return " ".join("%X" % ord(c) for c in text) + "\t" + " ".join("%X" % ord(c) for c in folded(text))
print(u.unidata_version)
for code in range(0x110000):
    character = chr(code)
    if u.category(character) in ("Cn", "Cs", "Co"):
        continue
    print(line(character))
for text in sys.stdin.read().split("\n"):
    if text:
        print(line(text))
"#;

/// Texts of several characters, where marks and letters meet.
const TEXTS: [&str; 9] = [
    "Stra\u{DF}e",
    "S\u{E3}o Paulo",
    "e\u{301}\u{327}\u{300}x",
    "\u{1F80}\u{345}\u{3A3}",
    "\u{FB03}\u{FF21}\u{2126}",
    "\u{D55C}\u{AE00} \u{65E5}\u{672C}",
    "\u{915}\u{93F}\u{924}\u{93E}\u{92C} \u{915}\u{93E}\u{924}\u{93F}\u{92C}",
    "\u{B95}\u{BCA}\u{BB2}\u{BCD} \u{E01}\u{E31}\u{E48}",
    "\u{91C}\u{93C}\u{94D}\u{915}",
];

/// The characters of a line's field, by their code points in hexadecimal.
fn characters(field: &str) -> String {
    field
        .split(' ')
        .filter(|code| !code.is_empty())
        .map(|code| {
            char::from_u32(u32::from_str_radix(code, 16).expect("hexadecimal"))
                .expect("a character")
        })
        .collect()
}

#[test]
#[ignore = "an oracle: needs python3, and the mechanism stage runs it"]
fn the_folding_is_python_s_compatibility_caseless_match_without_stacking_marks() {
    let mut python = atomos_testkit::run::command("python3")
        .args(["-I", "-c", PROGRAM])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("python3 runs");
    python
        .stdin
        .take()
        .expect("its input")
        .write_all(TEXTS.join("\n").as_bytes())
        .expect("written");
    let output = python.wait_with_output().expect("it ends");
    assert!(output.status.success(), "{:?}", output.status);
    let text = String::from_utf8(output.stdout).expect("UTF-8");
    let mut lines = text.lines();
    let version = lines.next().expect("Python's Unicode version");
    assert!(version.split('.').count() == 3, "{version}");
    let mut compared = 0;
    let mut differing = Vec::new();
    for line in lines {
        let (from, to) = line.split_once('\t').expect("two fields");
        let (from, to) = (characters(from), characters(to));
        if atomos_matching::folded(&from) != to {
            differing.push(format!("{from:?} -> {to:?}"));
        }
        compared += 1;
    }
    assert!(compared > 140_000, "{compared}");
    assert!(
        differing.is_empty(),
        "{} differ: {:?}",
        differing.len(),
        &differing[..differing.len().min(20)]
    );
}
