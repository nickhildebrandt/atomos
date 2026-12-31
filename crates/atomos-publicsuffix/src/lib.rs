// SPDX-License-Identifier: Apache-2.0

//! The Public Suffix List (publicsuffix.org), as every image carries it
//! ([`LIST`]): which names are namespaces of somebody else's, and in which
//! registrable domain a name lies. One reader, for the two that ask it,
//! each of a job of its own:
//!
//! - **the DHCP client** (`atomos-dhcp`, roadmap M21.8) refuses a public
//!   suffix as a search domain. A search domain is appended to a name of
//!   one label the machine looks up; a network that hands `com` or `co.uk`
//!   as one turns a lookup of `intranet` into one of `intranet.com` -- a
//!   name of whoever registered it, who then answers for the machine's own.
//! - **the time service** (`atomos-time`, decision 0207) counts agreement
//!   per operator, and an operator is the registrable domain its servers
//!   are named in ([`SuffixList::registrable`]).
//!
//! A leaf: it depends on nothing of this project, so that neither of its
//! users inherits the other's through it. A name is asked of it as text --
//! labels of letters, digits and hyphens (RFC 1123), held in lower case as
//! DNS compares them (RFC 4343); a name of any other form is no public
//! suffix and lies in no registrable domain.
//!
//! The list's rules are read as publicsuffix.org's algorithm reads them: a
//! name is a public suffix where a rule names it, or a wildcard rule names
//! its parent and no exception rule names it. Both of the list's sections
//! count -- the ICANN domains and the private ones (`github.io`), each a
//! namespace of somebody else's. The algorithm's implicit rule `*` counts
//! for a top-level domain the list knows -- `ck`, which only `*.ck` names --
//! and not for one it does not: a name of one label no rule ends in --
//! `lan`, `home`, `internal` -- is no namespace anyone registers in, and a
//! network's own search domain (as libpsl's `PSL_TYPE_NO_STAR_RULE` reads
//! it).
//!
//! Internationalised rules are held in their ASCII form (RFC 3492's
//! Punycode, RFC 5891's `xn--` prefix), the form a name arrives in on the
//! wire.

#![forbid(unsafe_code)]

use std::collections::HashSet;

/// Where every image carries the list: laid by the base line's libpsl
/// recipe from its signed release, the list the library compiles in, on an
/// image laid from the recipes; by Debian's `publicsuffix` package, at the
/// same path, on one still laid from Debian's packages (D-20261229-0227).
pub const LIST: &str = "/usr/share/publicsuffix/public_suffix_list.dat";

/// The rules of the Public Suffix List.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SuffixList {
    /// The names a rule names.
    names: HashSet<String>,
    /// The parents a wildcard rule names the children of.
    wildcards: HashSet<String>,
    /// The names an exception rule takes out of a wildcard.
    exceptions: HashSet<String>,
    /// The top-level domains any rule ends in.
    tops: HashSet<String>,
}

impl SuffixList {
    /// Whether `name`, written as text, is a public suffix.
    #[must_use]
    pub fn is_public_suffix(&self, name: &str) -> bool {
        let Some(labels) = labels(name) else {
            return false;
        };
        let written = labels.join(".");
        if self.exceptions.contains(&written) {
            return false;
        }
        if self.names.contains(&written) {
            return true;
        }
        let parent = labels[1..].join(".");
        if parent.is_empty() {
            // The implicit rule `*`, for a top-level domain the list knows.
            return self.tops.contains(&written);
        }
        self.wildcards.contains(&parent)
    }

    /// The registrable domain `name` lies in -- its public suffix and one
    /// label more, as publicsuffix.org's algorithm finds it: an exception
    /// rule that matches prevails, its suffix the rule less its first
    /// label; else the longest rule that matches, a wildcard matching any
    /// one label; else the implicit rule `*`, the name's last label. None
    /// where the name is a public suffix itself, and where its top-level
    /// domain is one the list does not know -- `lan`, `internal`: no
    /// namespace anyone registers in, as for [`Self::is_public_suffix`].
    #[must_use]
    pub fn registrable(&self, name: &str) -> Option<String> {
        let labels = labels(name)?;
        if !labels.last().is_some_and(|top| self.tops.contains(top)) {
            return None;
        }
        let ending = |count: usize| labels[labels.len() - count..].join(".");
        let mut public = 1;
        for count in 1..=labels.len() {
            let written = ending(count);
            if self.exceptions.contains(&written) {
                public = count - 1;
                break;
            }
            if self.names.contains(&written)
                || (count > 1 && self.wildcards.contains(&ending(count - 1)))
            {
                public = count;
            }
        }
        (labels.len() > public).then(|| labels[labels.len() - public - 1..].join("."))
    }

    /// How many rules it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.names.len() + self.wildcards.len() + self.exceptions.len()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Why text is no Public Suffix List.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A rule that names no domain.
    #[error("line {line}: {rule:?} is no rule of a domain's labels")]
    Rule {
        /// The line, from one.
        line: usize,
        /// The rule, as written.
        rule: String,
    },
    /// No rule at all.
    #[error("no rule")]
    Empty,
}

/// The list `input` holds: a rule a line, its first word; a line that is
/// empty or begins with `//` holds none.
///
/// # Errors
///
/// Where a rule names no domain's labels -- a wildcard anywhere but first,
/// a label empty or of what a domain's label is not -- or there is none.
pub fn read(input: &str) -> Result<SuffixList, Error> {
    let mut list = SuffixList::default();
    for (index, line) in input.lines().enumerate() {
        let Some(rule) = line.split_whitespace().next() else {
            continue;
        };
        if rule.starts_with("//") {
            continue;
        }
        let refused = || Error::Rule {
            line: index + 1,
            rule: rule.to_owned(),
        };
        let (set, rest) = if let Some(rest) = rule.strip_prefix('!') {
            (&mut list.exceptions, rest)
        } else if let Some(rest) = rule.strip_prefix("*.") {
            (&mut list.wildcards, rest)
        } else {
            (&mut list.names, rule)
        };
        let encoded = rest
            .split('.')
            .map(ascii)
            .collect::<Option<Vec<String>>>()
            .ok_or_else(refused)?;
        // A rule's labels are all written: a final dot ends no rule.
        let written = labels(&encoded.join("."))
            .filter(|_| !rest.ends_with('.'))
            .ok_or_else(refused)?
            .join(".");
        // Its top-level domain: what follows the last dot, or all of it.
        let top = written
            .rsplit_once('.')
            .map_or(written.as_str(), |(_, top)| top);
        list.tops.insert(top.to_owned());
        set.insert(written);
    }
    if list.is_empty() {
        return Err(Error::Empty);
    }
    Ok(list)
}

/// The longest a label is (RFC 1035, section 2.3.4).
const LABEL: usize = 63;

/// The longest a name is, written as text without its final dot.
const NAME: usize = 253;

/// The labels of `name`, written as text with a final dot or none, in
/// lower case; none where it is no name of letters, digits and hyphens --
/// a label empty, longer than 63 bytes or beginning or ending with a
/// hyphen, the name longer than 253 bytes.
fn labels(name: &str) -> Option<Vec<String>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let label = |label: &str| {
        (1..=LABEL).contains(&label.len())
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };
    (name.len() <= NAME && name.split('.').all(label))
        .then(|| name.split('.').map(str::to_ascii_lowercase).collect())
}

/// A label in its ASCII form: as it is where it is ASCII, its Punycode
/// after `xn--` where it is not (RFC 5891, section 4.4); none where it
/// cannot be encoded.
fn ascii(label: &str) -> Option<String> {
    if label.is_ascii() {
        return Some(label.to_owned());
    }
    Some(format!("xn--{}", punycode(label)?))
}

/// Punycode's parameters (RFC 3492, section 5).
const BASE: u32 = 36;
const T_MIN: u32 = 1;
const T_MAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;

/// `label` in Punycode (RFC 3492, section 6.3); none where a count
/// overflows, as the encoder fails there.
fn punycode(label: &str) -> Option<String> {
    let input: Vec<u32> = label.chars().map(u32::from).collect();
    let mut output: String = label.chars().filter(char::is_ascii).collect();
    let basic = u32::try_from(output.len()).ok()?;
    if basic > 0 {
        output.push('-');
    }
    let (mut n, mut delta, mut bias, mut handled) = (INITIAL_N, 0u32, INITIAL_BIAS, basic);
    let total = u32::try_from(input.len()).ok()?;
    while handled < total {
        // The smallest code point not handled yet; one is, as `handled` is
        // fewer than all.
        let next = input.iter().copied().filter(|&point| point >= n).min()?;
        delta = delta.checked_add((next - n).checked_mul(handled + 1)?)?;
        n = next;
        for &point in &input {
            if point < n {
                delta = delta.checked_add(1)?;
            }
            if point == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = threshold(k, bias);
                    if q < t {
                        break;
                    }
                    output.push(digit(t + (q - t) % (BASE - t)));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(digit(q));
                bias = adapt(delta, handled + 1, handled == basic);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta.checked_add(1)?;
        n += 1;
    }
    Some(output)
}

/// The threshold of a digit at `k` (RFC 3492, section 6.3).
fn threshold(k: u32, bias: u32) -> u32 {
    if k <= bias {
        T_MIN
    } else if k >= bias + T_MAX {
        T_MAX
    } else {
        k - bias
    }
}

/// The bias after a delta (RFC 3492, section 6.1).
fn adapt(delta: u32, points: u32, first: bool) -> u32 {
    let mut delta = if first { delta / DAMP } else { delta / 2 };
    delta += delta / points;
    let mut k = 0;
    while delta > ((BASE - T_MIN) * T_MAX) / 2 {
        delta /= BASE - T_MIN;
        k += BASE;
    }
    k + (BASE - T_MIN + 1) * delta / (delta + SKEW)
}

/// A digit's character: `a` to `z` for nought to 25, `0` to `9` for 26 to
/// 35.
fn digit(value: u32) -> char {
    // A digit is below 36, which the encoder's arithmetic holds.
    let value = u8::try_from(value).unwrap_or(0);
    char::from(if value < 26 {
        b'a' + value
    } else {
        b'0' + value - 26
    })
}
