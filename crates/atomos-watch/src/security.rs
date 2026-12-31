// SPDX-License-Identifier: Apache-2.0

//! Whether a line an upstream changed speaks of security, so that its
//! release is urgent (decision 0125 §6, changed 2026-12-22; measurement
//! 0178, amended 2026-12-30): by its words, by a comment that justifies
//! unsafe code, and by "undefined behaviour" where it is a statement of the
//! project's or code beside unsafe code.

/// The words, as whole words in any case, that make a changed line speak of
/// security: decision 0125 §6's three, the names of an advisory -- RustSec
/// and GitHub's identifiers, a CVE -- and of the memory errors advisories
/// name, each a run of words (measurement 0178).
const SECURITY: &[&[&str]] = &[
    &["security"],
    &["soundness"],
    &["unsound"],
    &["unsoundness"],
    &["use", "after", "free"],
    &["out", "of", "bounds"],
    &["double", "free"],
    &["memory", "safety"],
    &["buffer", "overflow"],
    &["data", "race"],
    &["cve"],
    &["rustsec"],
    &["ghsa"],
];

/// Undefined behaviour, as RustSec words it: a fault of unsafe code
/// (measurement 0178, as amended 2026-12-30). A template engine's undefined
/// values behave by a setting of the same words (`MiniJinja`'s
/// `UndefinedBehavior`), so in code they speak of security only beside
/// unsafe code ([`Said`]).
const UNDEFINED: &[&[&str]] = &[&["undefined", "behaviour"], &["undefined", "behavior"]];

/// What a line is, for whether it speaks of security.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    /// The project's own statement: a line of its changelog, a commit's
    /// subject.
    Statement,
    /// A line of code it changed.
    Code {
        /// Whether the same release or step changed a line of `unsafe` code
        /// in a file followed.
        beside_unsafe: bool,
    },
}

/// Whether the file at `path` is of a language with no safe subset -- C,
/// C++ or assembly, by its name's ending -- every line of which is as
/// unchecked as Rust's `unsafe`.
#[must_use]
pub fn is_unchecked(path: &str) -> bool {
    let Some((_, ending)) = path.rsplit_once('.') else {
        return false;
    };
    [
        "c", "h", "cc", "cpp", "cxx", "hh", "hpp", "hxx", "s", "S", "asm",
    ]
    .contains(&ending)
}

/// Whether `line` holds the word `unsafe`, a name of code joined by `_`
/// one word.
#[must_use]
pub fn is_unsafe(line: &str) -> bool {
    words(&line.to_ascii_lowercase()).contains(&"unsafe")
}

/// The words of `lower`, a line in lower case: a name of code joined by
/// `_` one word, as `undefined_behavior()`, a template engine's setting of
/// how an undefined value behaves.
fn words(lower: &str) -> Vec<&str> {
    lower
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|word| !word.is_empty())
        .collect()
}

/// Whether `line`, said as `said`, speaks of security: a word of the list
/// `SECURITY`, a word that begins `vulnerab`, undefined behaviour where it
/// is a statement or code changed beside unsafe code, or a comment that
/// justifies unsafe code (`// SAFETY:`, `// Safety:`, a `# Safety`
/// section) -- a soundness fix changes the reasoning beside the unsafe code
/// it fixes, whether or not its author says the word (measurement 0178).
#[must_use]
pub fn speaks_of_security(line: &str, said: Said) -> bool {
    let lower = line.to_ascii_lowercase();
    let words = words(&lower);
    let holds = |runs: &[&[&str]]| {
        runs.iter()
            .any(|run| words.windows(run.len()).any(|window| window == *run))
    };
    let undefined =
        said != Said::Code {
            beside_unsafe: false,
        } && holds(UNDEFINED);
    holds(SECURITY)
        || undefined
        || words.iter().any(|word| word.starts_with("vulnerab"))
        || safety_comment(&lower)
}

/// Whether `lower`, a line in lower case, holds a comment that begins with
/// the word `safety`, a `#` before it allowed: `// safety:`, `/// # safety`,
/// `/* safety: ... */`.
fn safety_comment(lower: &str) -> bool {
    let mut rest = lower;
    while let Some(at) = rest.find("//").or_else(|| rest.find("/*")) {
        let after = &rest[at + 2..];
        let after = after
            .strip_prefix(['/', '!', '*'])
            .unwrap_or(after)
            .trim_start();
        let after = after.strip_prefix('#').map_or(after, str::trim_start);
        if let Some(tail) = after.strip_prefix("safety")
            && !tail.starts_with(|character: char| {
                character.is_ascii_alphanumeric() || character == '_'
            })
        {
            return true;
        }
        rest = &rest[at + 2..];
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{Said, is_unsafe, speaks_of_security};

    /// Verifies: REQ-DEP-271.
    /// Technique: partition -- the words that make a line urgent, as words,
    /// in any case, and none within another word or a name of code (the
    /// smoke run's `undefined_behavior()`, a template engine's setting); a
    /// comment that justifies unsafe code as each upstream spells it, and
    /// the word elsewhere not (the Python watch's cases, measurement 0178);
    /// undefined behaviour as RustSec words it, a statement's or beside
    /// unsafe code, and not in code apart from it (`MiniJinja`'s comments of
    /// 3.0.0 and 3.1.0, read by the router's run of 2026-12-29).
    #[test]
    fn a_line_speaks_of_security_by_its_words_or_a_safety_comment() {
        let code = Said::Code {
            beside_unsafe: false,
        };
        for line in [
            "// Fixes a SOUNDNESS hole",
            "Fixes CVE-2026-1234.",
            "See RUSTSEC-2026-0486 and GHSA-jh2m-fhpj-3vr7.",
            "// was unsound",
            "Fix a vulnerability: use-after-free in Foo::drop",
            "An out-of-bounds read, a double free",
            "a data race and a buffer overflow, memory safety",
            "unsoundness",
            "        // SAFETY: `getxattr` behaves",
            "// Safety: normalized_op2 lives long enough",
            "/// # Safety",
            "/* safety: held */",
            "//! safety",
            "x // y // SAFETY: z",
        ] {
            for said in [code, Said::Statement] {
                assert!(speaks_of_security(line, said), "{line}");
            }
        }
        for line in [
            "let secure = 1; // insecurities, cvec, sound, overflowing_add",
            "let safety_margin = 2; // the margin",
            "/// Thread safety",
            "// safety_net",
            "/ safety",
            "let iter = ok!(state.undefined_behavior().try_iter(value));",
            "UndefinedBehavior::Strict",
        ] {
            for said in [code, Said::Statement] {
                assert!(!speaks_of_security(line, said), "{line}");
            }
        }
        for line in [
            "    /// with strict undefined behavior.",
            "    // undefined behavior is used.",
            "undefined behaviour",
        ] {
            assert!(!speaks_of_security(line, code), "{line}");
            assert!(
                speaks_of_security(
                    line,
                    Said::Code {
                        beside_unsafe: true
                    }
                ),
                "{line}"
            );
            assert!(speaks_of_security(line, Said::Statement), "{line}");
        }
        assert!(is_unsafe("    unsafe { libc::free(p) }"));
        assert!(is_unsafe("pub UNSAFE fn"));
        assert!(!is_unsafe("#![forbid(unsafe_code)]"));
    }
}
