// SPDX-License-Identifier: Apache-2.0

//! The one folding held to Python's: Unicode's compatibility caseless
//! match (D146) as Python's `unicodedata` and `str.casefold` compute it
//! over their own tables, every default-ignorable code point but the two
//! joiners dropped first and every stacking mark removed last -- for every
//! character Python's Unicode version assigns, and for texts that mix
//! them. The folding's own tables may be of a later version (Debian 13's
//! Python 3.13 is of Unicode 15.1): a character assigned since is not
//! compared, and one assigned before folds alike in both, as Unicode's
//! stability policy holds case folding, normalization and the combining
//! classes of an assigned character.
//!
//! Python has no `Default_Ignorable_Code_Point`, so the oracle derives it
//! as the Unicode Character Database does (UAX #44; the derivation heads
//! its section of `DerivedCoreProperties.txt`): from Python's own general
//! category Cf and the contributory properties of `PropList.txt`, where
//! the folding reads the derived property itself.

use std::io::Write as _;
use std::process::Stdio;

/// D146, its default-ignorable code points but the joiners dropped and its
/// stacking marks removed, of every assigned character and of a few texts:
/// one line each, the code points in hexadecimal, a tab, and the folding's
/// code points.
const PROGRAM: &str = r#"
import sys, unicodedata as u
# PropList.txt's contributory properties, the same in Unicode 15.1 and 18.0.
OTHER_DEFAULT_IGNORABLE = [(0x34F, 0x34F), (0x115F, 0x1160), (0x17B4, 0x17B5),
    (0x2065, 0x2065), (0x3164, 0x3164), (0xFFA0, 0xFFA0), (0xFFF0, 0xFFF8),
    (0xE0000, 0xE0000), (0xE0002, 0xE001F), (0xE0080, 0xE00FF), (0xE01F0, 0xE0FFF)]
VARIATION_SELECTOR = [(0x180B, 0x180D), (0x180F, 0x180F), (0xFE00, 0xFE0F),
    (0xE0100, 0xE01EF)]
PREPENDED_CONCATENATION_MARK = [(0x600, 0x605), (0x6DD, 0x6DD), (0x70F, 0x70F),
    (0x890, 0x891), (0x8E2, 0x8E2), (0x110BD, 0x110BD), (0x110CD, 0x110CD)]
# Shown format characters: the interlinear annotation's, Egyptian's.
SHOWN = [(0xFFF9, 0xFFFB), (0x13430, 0x13440)]
JOINERS = ("\u200c", "\u200d")
def within(code, runs):
    return any(first <= code <= last for first, last in runs)
# For a format character (Cf) isspace() is White_Space: it adds U+001C..U+001F
# alone, which are Cc.
def ignorable(c):
    code = ord(c)
    if within(code, OTHER_DEFAULT_IGNORABLE) or within(code, VARIATION_SELECTOR):
        return True
    return (u.category(c) == "Cf" and not c.isspace() and not within(code, SHOWN)
            and not within(code, PREPENDED_CONCATENATION_MARK))
def folded(text):
    text = "".join(c for c in text if c in JOINERS or not ignorable(c))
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

/// Texts of several characters, where marks, letters and default-ignorable
/// code points meet.
const TEXTS: [&str; 14] = [
    "Stra\u{DF}e",
    "S\u{E3}o Paulo",
    "e\u{301}\u{327}\u{300}x",
    "\u{1F80}\u{345}\u{3A3}",
    "\u{FB03}\u{FF21}\u{2126}",
    "\u{D55C}\u{AE00} \u{65E5}\u{672C}",
    "\u{915}\u{93F}\u{924}\u{93E}\u{92C} \u{915}\u{93E}\u{924}\u{93F}\u{92C}",
    "\u{B95}\u{BCA}\u{BB2}\u{BCD} \u{E01}\u{E31}\u{E48}",
    "\u{91C}\u{93C}\u{94D}\u{915}",
    "Bild\u{AD}schirm \u{200B}\u{2060}\u{FEFF}x",
    "\u{645}\u{6CC}\u{200C}\u{62E}\u{648}\u{627}\u{647}\u{645}",
    "\u{915}\u{94D}\u{200D}\u{937} \u{1F469}\u{200D}\u{1F4BB}",
    "\u{2764}\u{FE0F}\u{845B}\u{E0100}\u{1F3F4}\u{E0067}\u{E0062}\u{E007F}",
    "\u{202B}A\u{301}\u{34F}\u{FFA0}\u{FFF9}\u{600}\u{202C}",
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
fn the_folding_is_python_s_compatibility_caseless_match_without_ignorables_and_stacking_marks() {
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
    let output = atomos_testkit::run::finished(python, atomos_testkit::timeout::Timeout::Answer)
        .expect("it ends");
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
