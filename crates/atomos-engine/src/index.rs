// SPDX-License-Identifier: Apache-2.0

//! What the archive's package indexes say about each package (Q-084).
//!
//! A package's checksum worth recording is the SHA-256 of its `.deb` as
//! Debian's signed `Packages` index names it: the one anybody outside can
//! check against the archive or `snapshot.debian.org`. The verified
//! `InRelease` names each index by its hash, so an index is fetched by that
//! hash, checked against it twice -- compressed, and once unpacked -- and only
//! then read.
//!
//! Read once: the main suite's index is fifty-six megabytes unpacked, and
//! unpacking it takes longer than the rest of a warm build. What a build
//! needs of it -- each package's name, version, architecture, checksum, size
//! and file -- is kept in the step store under the index's hash, as atomos's
//! own derived output (§13), and a later build reads that.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read as _;

use atomos_modulekit::Step;

use crate::store::Cache;
use crate::upstream::Fetch;

/// One package index a verified release file names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Index {
    /// The archive's root, which a package's file is under:
    /// `http://deb.debian.org/debian`.
    pub archive: String,
    /// Where the release file named it from: `<archive>/dists/<suite>`.
    pub dists: String,
    /// Its path there: `main/binary-amd64/Packages`.
    pub path: String,
    /// Its SHA-256, unpacked, in hex.
    pub sha256: String,
    /// Its size, unpacked.
    pub size: u64,
    /// The SHA-256 of its xz-compressed form, which is what is fetched.
    pub xz_sha256: String,
    /// And that form's size.
    pub xz_size: u64,
}

/// A package as an index names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The SHA-256 of its `.deb`.
    pub sha256: String,
    /// Where the `.deb` is.
    pub url: String,
}

/// Every package the indexes name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalogue {
    entries: BTreeMap<(String, String, String), Entry>,
    names: BTreeSet<String>,
}

impl Catalogue {
    /// The package of this name, version and architecture, if an index names
    /// it.
    #[must_use]
    pub fn entry(&self, name: &str, version: &str, architecture: &str) -> Option<&Entry> {
        self.entries
            .get(&(name.to_owned(), version.to_owned(), architecture.to_owned()))
    }

    /// Whether any index names a package of this name.
    #[must_use]
    pub fn names(&self, name: &str) -> bool {
        self.names.contains(name)
    }

    /// Whether no index was read into it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    /// Every name these steps install that no index names, in the order the
    /// steps come, each once (Q-090).
    ///
    /// A virtual package is one of them: apt installs one only when a single
    /// package provides it, and which one that is belongs in the
    /// configuration rather than in apt's choice.
    #[must_use]
    pub fn unknown<'a>(&self, steps: impl IntoIterator<Item = &'a Step>) -> Vec<Unknown> {
        let mut seen = BTreeSet::new();
        let mut unknown = Vec::new();
        for step in steps {
            for name in &step.installs {
                if self.names.contains(name) || !seen.insert(name.as_str()) {
                    continue;
                }
                unknown.push(Unknown {
                    name: name.clone(),
                    asked: step.declared.as_ref().map_or_else(
                        || format!("the step `{}`", step.summary),
                        ToString::to_string,
                    ),
                    nearest: self.nearest(name),
                });
            }
        }
        unknown
    }

    /// The names an index does have that are nearest this one, if any is two
    /// edits or fewer away: what was probably meant. A few of them rather than
    /// one, because which of two names one letter away was meant is not
    /// something a count of letters can say.
    fn nearest(&self, name: &str) -> Vec<String> {
        let wanted: Vec<char> = name.chars().collect();
        let mut near: Vec<(usize, &String)> = self
            .names
            .iter()
            .filter(|candidate| candidate.len().abs_diff(name.len()) <= NEAR)
            .filter_map(|candidate| Some((edits(&wanted, candidate)?, candidate)))
            .collect();
        near.sort_unstable();
        let least = near.first().map(|(distance, _)| *distance);
        near.into_iter()
            .take_while(|(distance, _)| Some(*distance) == least)
            .take(SUGGESTED)
            .map(|(_, candidate)| candidate.clone())
            .collect()
    }
}

/// A package a step installs that the archive does not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown {
    /// The name, as the step gave it.
    pub name: String,
    /// Where it was asked for: the field and line, or the step.
    pub asked: String,
    /// The names the archive has that are nearest it, if any is near.
    pub nearest: Vec<String>,
}

impl std::fmt::Display for Unknown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "`{}`, which {} asks for", self.name, self.asked)?;
        match self.nearest.as_slice() {
            [] => Ok(()),
            [one] => write!(formatter, " (`{one}` is a package)"),
            [first @ .., last] => write!(
                formatter,
                " (`{}` and `{last}` are packages)",
                first
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join("`, `")
            ),
        }
    }
}

/// How many of the nearest names are said.
const SUGGESTED: usize = 3;

/// How many edits apart a name may be from the one it was probably meant to
/// be: one letter wrong, missing, extra or swapped with its neighbour, twice.
const NEAR: usize = 2;

/// How many single-letter edits turn one name into the other, if it is
/// [`NEAR`] or fewer -- a swap of two neighbours counting as one.
fn edits(wanted: &[char], candidate: &str) -> Option<usize> {
    let candidate: Vec<char> = candidate.chars().collect();
    let width = candidate.len() + 1;
    // Three rows of the table -- two back, one back, this one -- turned at the
    // start of each letter, so that the one before the first is the last.
    let mut rows = [vec![0; width], vec![0; width], (0..width).collect()];
    for (i, &letter) in wanted.iter().enumerate() {
        rows.rotate_left(1);
        rows[2][0] = i + 1;
        for j in 1..width {
            let substituted = rows[1][j - 1] + usize::from(letter != candidate[j - 1]);
            let mut best = substituted.min(rows[1][j] + 1).min(rows[2][j - 1] + 1);
            if i > 0 && j > 1 && letter == candidate[j - 2] && wanted[i - 1] == candidate[j - 1] {
                best = best.min(rows[0][j - 2] + 1);
            }
            rows[2][j] = best;
        }
        if rows[2].iter().min().is_some_and(|&least| least > NEAR) {
            return None;
        }
    }
    let distance = rows[2][width - 1];
    (distance <= NEAR).then_some(distance)
}

/// The largest an index may be unpacked: the main suite's is fifty-six
/// megabytes.
const LARGEST: u64 = 512 << 20;

/// Read every index into one catalogue, fetching an index only when the store
/// does not hold what was read of it before.
///
/// # Errors
///
/// Why an index could not be had: not fetched, not the bytes its hash says,
/// not unpacked, or not an index. A build says so rather than recording
/// packages without their checksums in silence (§6a).
pub fn read(indexes: &[Index], cache: &Cache, fetch: Fetch<'_>) -> Result<Catalogue, String> {
    let mut catalogue = Catalogue::default();
    for index in indexes {
        catalogue.add(&table(index, cache, fetch)?, &index.archive)?;
    }
    Ok(catalogue)
}

/// What is kept of one index: from the store, or fetched, read and kept.
fn table(index: &Index, cache: &Cache, fetch: Fetch<'_>) -> Result<Vec<u8>, String> {
    if let Some(table) = cache.index_table(&index.sha256) {
        return Ok(table);
    }
    let table = derived(&unpacked(index, fetch)?)
        .map_err(|why| format!("{}/{}: {why}", index.dists, index.path))?;
    // A store that cannot keep it costs the next build a download; this one
    // has what it needs.
    if let Err(why) = cache.keep_index_table(&index.sha256, &table) {
        tracing::warn!("{}/{} was not kept: {why}", index.dists, index.path);
    }
    Ok(table)
}

/// An index, fetched by its hash and held to it before and after unpacking.
fn unpacked(index: &Index, fetch: Fetch<'_>) -> Result<Vec<u8>, String> {
    let directory = index
        .path
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    let url = format!(
        "{}/{directory}/by-hash/SHA256/{}",
        index.dists, index.xz_sha256
    );
    let compressed = fetch(&url)?;
    if compressed.len() as u64 != index.xz_size || sha256(&compressed) != index.xz_sha256 {
        return Err(format!("{url} is not the file its release file names"));
    }
    if index.size > LARGEST {
        return Err(format!(
            "{}/{} is {} bytes unpacked, past what an index is",
            index.dists, index.path, index.size
        ));
    }
    let mut unpacked = Vec::new();
    lzma_rust2::XzReader::new(compressed.as_slice(), false)
        .take(index.size + 1)
        .read_to_end(&mut unpacked)
        .map_err(|error| format!("{url} does not unpack: {error}"))?;
    if unpacked.len() as u64 != index.size || sha256(&unpacked) != index.sha256 {
        return Err(format!(
            "{url} unpacks to something other than the index its release file names"
        ));
    }
    Ok(unpacked)
}

/// What is kept of an index: a line a package, its name, version,
/// architecture, checksum and file, between tabs.
fn derived(index: &[u8]) -> Result<Vec<u8>, String> {
    let text = std::str::from_utf8(index).map_err(|_| "an index that is not UTF-8".to_owned())?;
    let mut out = String::with_capacity(index.len() / 4);
    for stanza in text
        .split("\n\n")
        .filter(|stanza| !stanza.trim().is_empty())
    {
        let field = |name: &str| {
            stanza
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix(": "))
        };
        let (Some(name), Some(version), Some(architecture), Some(sha256), Some(file)) = (
            field("Package"),
            field("Version"),
            field("Architecture"),
            field("SHA256"),
            field("Filename"),
        ) else {
            return Err(
                "a package without its name, version, architecture, SHA256 or file".to_owned(),
            );
        };
        let plain = |value: &str| !value.is_empty() && !value.contains(['\t', ' ']);
        if ![name, version, architecture, file].into_iter().all(plain)
            || sha256.len() != 64
            || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(format!("{name}: a field that is not one value"));
        }
        for value in [
            name,
            version,
            architecture,
            &sha256.to_ascii_lowercase(),
            file,
        ] {
            out.push_str(value);
            out.push('\t');
        }
        out.pop();
        out.push('\n');
    }
    Ok(out.into_bytes())
}

impl Catalogue {
    /// Add what a kept table says, its files under this archive's root.
    fn add(&mut self, table: &[u8], archive: &str) -> Result<(), String> {
        let text =
            std::str::from_utf8(table).map_err(|_| "a kept index that is not text".to_owned())?;
        for line in text.lines() {
            let fields: Vec<&str> = line.split('\t').collect();
            let [name, version, architecture, sha256, file] = fields.as_slice() else {
                return Err("a kept index that is not one".to_owned());
            };
            self.names.insert((*name).to_owned());
            self.entries
                .entry((
                    (*name).to_owned(),
                    (*version).to_owned(),
                    (*architecture).to_owned(),
                ))
                .or_insert_with(|| Entry {
                    sha256: (*sha256).to_owned(),
                    url: format!("{archive}/{file}"),
                });
        }
        Ok(())
    }
}

fn sha256(bytes: &[u8]) -> String {
    crate::keys::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    use super::{Catalogue, Unknown, derived, edits};

    #[test]
    fn several_names_as_near_are_all_said() {
        let unknown = |nearest: &[&str]| {
            Unknown {
                name: "vimm".to_owned(),
                asked: "`packages` at line 4, column 5".to_owned(),
                nearest: nearest.iter().map(|name| (*name).to_owned()).collect(),
            }
            .to_string()
        };
        assert_eq!(
            unknown(&["vifm", "vim", "vimb"]),
            "`vimm`, which `packages` at line 4, column 5 asks for (`vifm`, `vim` and `vimb` are \
             packages)"
        );
        assert_eq!(
            unknown(&["vifm", "vim"]),
            "`vimm`, which `packages` at line 4, column 5 asks for (`vifm` and `vim` are packages)"
        );
    }

    #[test]
    fn a_name_two_edits_away_is_near_and_three_is_not() {
        let near = |wanted: &str, candidate| edits(&wanted.chars().collect::<Vec<_>>(), candidate);
        assert_eq!(near("vim", "vim"), Some(0));
        assert_eq!(near("vimm", "vim"), Some(1), "one extra");
        assert_eq!(near("vimm", "neovim"), None);
        assert_eq!(
            near("tcpdmup", "tcpdump"),
            Some(1),
            "two neighbours swapped"
        );
        assert_eq!(near("ngnix", "nginx"), Some(1));
        assert_eq!(near("postgress", "postgresql"), Some(2));
        assert_eq!(near("emacs", "vim"), None);
        assert_eq!(near("", "ab"), Some(2));
        assert_eq!(near("", "abc"), None);
    }

    /// The whole table, the way a textbook writes it: what the three rows
    /// above have to agree with.
    fn by_the_book(wanted: &[char], candidate: &[char]) -> usize {
        let (rows, columns) = (wanted.len() + 1, candidate.len() + 1);
        let mut table = vec![vec![0; columns]; rows];
        for (i, row) in table.iter_mut().enumerate() {
            row[0] = i;
        }
        for (j, cell) in table[0].iter_mut().enumerate() {
            *cell = j;
        }
        for i in 1..rows {
            for j in 1..columns {
                let cost = usize::from(wanted[i - 1] != candidate[j - 1]);
                let mut best = (table[i - 1][j - 1] + cost)
                    .min(table[i - 1][j] + 1)
                    .min(table[i][j - 1] + 1);
                if i > 1
                    && j > 1
                    && wanted[i - 1] == candidate[j - 2]
                    && wanted[i - 2] == candidate[j - 1]
                {
                    best = best.min(table[i - 2][j - 2] + 1);
                }
                table[i][j] = best;
            }
        }
        table[rows - 1][columns - 1]
    }

    proptest::proptest! {
        #[test]
        fn the_distance_is_the_textbooks_wherever_it_is_near(
            wanted in "[abc]{0,7}",
            candidate in "[abc]{0,7}",
        ) {
            let wanted: Vec<char> = wanted.chars().collect();
            let expected = by_the_book(&wanted, &candidate.chars().collect::<Vec<_>>());
            proptest::prop_assert_eq!(
                edits(&wanted, &candidate),
                (expected <= super::NEAR).then_some(expected)
            );
        }
    }

    #[test]
    fn what_is_kept_of_a_package_is_its_five_facts() {
        let index = b"Package: busybox\nVersion: 1:1.37.0-6+b9\nArchitecture: amd64\n\
                      Description: a shell\n and more\nFilename: pool/main/b/busybox/b.deb\n\
                      Size: 400\nSHA256: ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n\n\
                      Package: vim\nVersion: 2:9.1\nArchitecture: amd64\n\
                      Filename: pool/main/v/vim/v.deb\n\
                      SHA256: 0000000000000000000000000000000000000000000000000000000000000000\n";
        let table = derived(index).expect("an index");
        let mut catalogue = Catalogue::default();
        catalogue
            .add(&table, "http://deb.debian.org/debian")
            .expect("a table");
        let busybox = catalogue
            .entry("busybox", "1:1.37.0-6+b9", "amd64")
            .expect("named");
        assert_eq!(
            busybox.sha256,
            "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        );
        assert_eq!(
            busybox.url,
            "http://deb.debian.org/debian/pool/main/b/busybox/b.deb"
        );
        assert!(catalogue.names("vim"));
        assert!(!catalogue.names("emacs"));
        assert!(catalogue.entry("busybox", "1:1.36", "amd64").is_none());
    }

    #[test]
    fn an_index_that_is_not_one_is_refused() {
        assert!(derived(b"Package: a\nVersion: 1\n").is_err(), "no checksum");
        assert!(
            derived(b"Package: a\nVersion: 1\nArchitecture: all\nFilename: f\nSHA256: 12\n")
                .is_err(),
            "a checksum that is not one"
        );
        assert!(derived(&[0xff, 0xfe]).is_err(), "not text");
        assert!(Catalogue::default().add(b"a\tb\n", "x").is_err());
    }
}
