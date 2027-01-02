// SPDX-License-Identifier: Apache-2.0

//! A file a module downloads at build time from a publisher that signs
//! nothing, pinned by its SHA-256 in the project's lock list ([a pinned
//! download](../../../docs/build/packages.md#a-download-pinned-in-the-lock-list)).
//!
//! What a module says is what it wants ([`Wanted`], given to a step by
//! [`crate::step::Step::laying`]): a name, an HTTPS address that may
//! name the month, and how large the file may be. What it is given is the
//! engine's to decide, once, after every module planned and before any step
//! is keyed: the file the lock list pins under that name, or -- for a build
//! that keeps the lock list -- the file the publisher serves now, fetched,
//! kept by its SHA-256 and pinned ([`Pin`]). The pin is one of the step's
//! inputs, `download.<name>` ([`input`]), so the key covers it: a step whose
//! file changed runs again, and one whose file is the same is taken from the
//! cache. The module has the bytes from the build it is handed only by
//! laying them ([`crate::build::Build::lay`]), held to the pin.
//!
//! Nothing here reads the clock. A step records the address as its module
//! wrote it, the placeholder [`MONTH`] unexpanded, so that what is planned is
//! the same in every month, and only the pin moves.
//!
//! A file a project publishes in its Git repository alone -- noto-emoji's
//! vector font, in no release asset and no archive but the tag's whole
//! source -- is one object of the repository ([`GitObject`]): the module
//! names the repository's address, the tag, the tag's commit, the file's
//! path and the object's Git name, and pins its size and SHA-256 itself. The
//! engine walks the path from the tag once, when it pins the file, and
//! fetches the object by its name alone after (D-20261230-2239).
//!
//! **A download is laid into the image, a component of its bill** (decision
//! 0047's promise, decision 0162's inventory; roadmap M4.82, M15.69). A
//! module downloads a file only to lay it as it is -- a program, a packed
//! list -- and says where at the plan ([`crate::step::Step::laying`]: the place and
//! the mode, [`Laying`]) and lays it by the one call that does
//! ([`crate::build::Build::lay`]); the engine names it in the build's record
//! from the plan -- its place, the SHA-256 pinned, which the finished tree
//! must hold there, the version and the publisher's package URL its module
//! names ([`Wanted::version`], [`Wanted::purl`]) and the address -- so that
//! a step taken from the cache is named as one that ran. It is the one call
//! that hands a module a download's bytes: the build's [`Downloads`] is
//! asked only with what the module kit alone makes ([`Laid`]), as it lays.
//! A module that makes something else of them -- the countries list
//! unpacked -- lays them first. A download that is an archive its publisher
//! releases a file in is laid the same way, file by file: the step says at
//! the plan which file of it it lays where ([`crate::step::Step::laying_entry`],
//! [`Entry`]), and lays it by the one call that does
//! ([`crate::build::Build::lay_entry`]); the record names that file, by its
//! own SHA-256, and the archive it came from. A program the image holds that
//! no record names stops the build (the engine's check that every ELF file
//! has one owner).

use std::fmt;

use crate::sandbox::Refusal;

/// The placeholder an address names the month with: filled with the month
/// in UTC, `YYYY-MM`, as a publisher that posts monthly names its files.
pub const MONTH: &str = "{month}";

/// The scheme every download is fetched over: a publisher that signs
/// nothing is believed for no more than being the host its certificate
/// names.
const HTTPS: &str = "https://";

/// The input a step records its download `name` under: `download.<name>`.
#[must_use]
pub fn input(name: &str) -> String {
    format!("download.{name}")
}

/// A file a module's step downloads, as the module wants it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Wanted {
    /// The name it is pinned under in the lock list, the same in every
    /// build: lower-case letters, digits and hyphens, `dbip-country-lite`.
    pub name: &'static str,
    /// Where it is published: an HTTPS address, which may hold [`MONTH`]
    /// once, for a publisher that posts a file each month.
    pub template: &'static str,
    /// The most bytes it may be: what is read of an answer, and no more.
    pub most: u64,
    /// The SHA-256 its module pins itself, in lower-case hexadecimal, for a
    /// release the module names by its address and has been reviewed as
    /// (decision 0148): what is fetched, and what the lock list pins, are
    /// held to it, so that a lock list kept anew never pins another file
    /// at that address. None for a file its publisher replaces -- a list
    /// posted each month -- which the lock list alone pins.
    pub sha256: Option<&'static str>,
    /// The object of a Git repository it is, where it is one: its address
    /// is then the repository's, and its module pins its SHA-256.
    pub git: Option<GitObject>,
    /// The release it is, as its publisher names it (`v1.37.4+k3s1`), for
    /// a release its module pins by its SHA-256: what the bill names its
    /// version. None for a file its publisher replaces, whose version is
    /// the month its pin names ([`Wanted::month`]).
    pub version: Option<&'static str>,
    /// Its publisher's package URL without a version, for a release its
    /// publisher publishes in a kind of package a package URL has a type of
    /// (`pkg:github/k3s-io/k3s`): the bill names it at [`Wanted::version`].
    /// None where there is none: the bill names the file as a generic
    /// package of its name, version, SHA-256 and address.
    pub purl: Option<&'static str>,
    /// What the file carries that no reader of the build opens, said in the
    /// bill beside it so that what is missing from it is said rather than
    /// silent: k3s's programs it unpacks at its first start, until they are
    /// built from recipes of their own (roadmap M24.74). None for a file
    /// that carries nothing more than what is read of it.
    pub carried: Option<&'static str>,
    /// The Go module a downloaded Go program is built as, its main module
    /// (`github.com/k3s-io/k3s`), for a release named by its version: a
    /// program built outside its version control says no version of it
    /// (`(devel)`), and the bill names it at [`Wanted::version`] so that
    /// the scan holds it to its ecosystem's records. None for a file that
    /// is no Go program.
    pub module: Option<&'static str>,
}

/// A file that is one object of a Git repository, as its module pins it:
/// the tag it is released at, the tag's commit, its path in the commit's
/// tree and its object's name -- Git's SHA-1 names, which find it and never
/// protect it; its SHA-256 protects it (the cryptography standard of
/// 2026-12-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GitObject {
    /// The tag, as the repository names it under `refs/tags/`.
    pub tag: &'static str,
    /// The commit the tag names, forty lower-case hexadecimal digits.
    pub commit: &'static str,
    /// Its path in the commit's tree, its directories apart by `/`.
    pub path: &'static str,
    /// Its object's name, forty lower-case hexadecimal digits.
    pub object: &'static str,
}

impl GitObject {
    /// Whether it can be pinned: a tag that is one name of a reference, a
    /// commit and an object that are names, and a path of names that are
    /// none of empty, `.` and `..`, without a control character.
    #[must_use]
    pub fn is_pinnable(&self) -> bool {
        let named = |text: &str| {
            text.len() == 40
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        let tag = !self.tag.is_empty()
            && !self.tag.starts_with(['-', '.'])
            && !self.tag.contains("..")
            && self
                .tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte));
        let path = self
            .path
            .split('/')
            .all(|name| !matches!(name, "" | "." | ".."))
            && !self.path.chars().any(char::is_control);
        tag && path && named(self.commit) && named(self.object)
    }
}

/// Where a step lays a download as it is, or one file of it, and with which
/// mode ([`crate::step::Step::laying`], [`crate::step::Step::laying_entry`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Laying {
    /// The absolute path in the image.
    pub path: String,
    /// Its mode.
    pub mode: u32,
    /// The file of the download laid there, where the download is an
    /// archive and the step lays one file of it: none where it lays the
    /// download whole.
    pub entry: Option<Entry>,
}

atomos_error::error! {
    /// Why a [`Wanted`] can be no download.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Flaw {
        /// A name that is no word of lower-case letters, digits and hyphens.
        #[error("a name that is not lower-case letters, digits and hyphens, beginning with either")]
        Name,
        /// An address that is not HTTPS, or holds white space.
        #[error("an address that is not https://, or holds white space or a control character")]
        Address,
        /// A brace that is not the one placeholder, or the placeholder twice.
        #[error("an address whose braces are not {{month}} once")]
        Placeholder,
        /// No byte may be read of it.
        #[error("a file of at most no bytes")]
        Nothing,
        /// A SHA-256 of its module's that is not 64 lower-case hexadecimal
        /// digits, or one beside an address that names the month.
        #[error("a SHA-256 that is not 64 lower-case hexadecimal digits of one file at one address")]
        Digest,
        /// An object of a Git repository whose tag, commit, path or name cannot
        /// be pinned, or whose module pins no SHA-256 of it.
        #[error(
            "an object of a Git repository whose tag, commit, path or name is none, or whose SHA-256 \
             its module does not pin"
        )]
        Object,
        /// A version that is none, holds white space, or stands beside an
        /// address that names the month, or no SHA-256 of its module's; a
        /// package URL that is not `pkg:<type>/<name>` of no version, qualifier
        /// or subpath of its own, or one with no version beside it; or a Go
        /// module that is empty, holds white space, or has no version beside
        /// it.
        #[error(
            "a version or a package URL that is not one release's: a version beside a SHA-256 of \
             the module's and no month, a package URL pkg:<type>/<name> with no @, ? or # beside a \
             version"
        )]
        Release,
    }
}

impl Wanted {
    /// What its input holds until the engine pinned it -- and in a plan
    /// `atomos validate` makes, which fetches nothing: `unresolved`, the
    /// address as the module wrote it, and the most bytes it may be.
    #[must_use]
    pub fn unresolved(&self) -> String {
        format!("unresolved {} {}", self.template, self.most)
    }

    /// Whether its address names the month.
    #[must_use]
    pub fn monthly(&self) -> bool {
        self.template.contains(MONTH)
    }

    /// The month `url`, an address it admits ([`Self::admits`]), names in
    /// its placeholder: none where its address names no month, or `url` is
    /// none of its addresses.
    #[must_use]
    pub fn month<'a>(&self, url: &'a str) -> Option<&'a str> {
        let (before, after) = self.template.split_once(MONTH)?;
        url.strip_prefix(before)
            .and_then(|rest| rest.strip_suffix(after))
            .filter(|month| is_month(month))
    }

    /// The version of the file `url` pins, as the bill names it: the
    /// release's ([`Self::version`]), or the month its address names.
    #[must_use]
    pub fn version_at<'a>(&self, url: &'a str) -> Option<&'a str> {
        self.version.or_else(|| self.month(url))
    }

    /// Its address in `month`, `YYYY-MM`: the placeholder filled with it --
    /// the address as it is, where it names no month.
    #[must_use]
    pub fn address(&self, month: &str) -> String {
        self.template.replacen(MONTH, month, 1)
    }

    /// Whether `url` is an address it can be published at: its address,
    /// with a month in the placeholder where it names one. A pin at any
    /// other is a pin of another file than the module wants.
    #[must_use]
    pub fn admits(&self, url: &str) -> bool {
        match self.template.split_once(MONTH) {
            None => url == self.template,
            Some((before, after)) => url
                .strip_prefix(before)
                .and_then(|rest| rest.strip_suffix(after))
                .is_some_and(is_month),
        }
    }

    /// Whether `pin` pins a file it takes: at an address it can be
    /// published at ([`Self::admits`]), and of the SHA-256 its module pins,
    /// where it pins one.
    #[must_use]
    pub fn takes(&self, pin: &Pin) -> bool {
        self.admits(&pin.url) && self.sha256.is_none_or(|sha256| sha256 == pin.sha256)
    }

    /// Whether it can be a download at all: a name that is a word, an
    /// address over HTTPS whose braces are the placeholder once, room for
    /// a byte, a SHA-256 of its module's that is one, of a file at one
    /// address, and -- for an object of a Git repository -- an object that
    /// can be pinned, whose SHA-256 its module pins.
    ///
    /// # Errors
    ///
    /// The [`Flaw`] it has, the first of these.
    pub fn checked(&self) -> Result<(), Flaw> {
        if !is_name(self.name) {
            return Err(Flaw::Name);
        }
        if !is_address(self.template) {
            return Err(Flaw::Address);
        }
        let months = self.template.matches(MONTH).count();
        if months > 1 || self.template.matches(['{', '}']).count() != 2 * months {
            return Err(Flaw::Placeholder);
        }
        if self.most == 0 {
            return Err(Flaw::Nothing);
        }
        if let Some(sha256) = self.sha256 {
            let hexadecimal = sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
            if !hexadecimal || months > 0 {
                return Err(Flaw::Digest);
            }
        }
        let released = self.version.is_none_or(|version| {
            !version.is_empty()
                && !version.chars().any(|character| {
                    character.is_whitespace() || character.is_control() || character == '/'
                })
                && self.sha256.is_some()
        });
        let packaged = self.purl.is_none_or(|purl| {
            purl.strip_prefix("pkg:")
                .and_then(|rest| rest.split_once('/'))
                .is_some_and(|(kind, name)| {
                    !kind.is_empty()
                        && kind.bytes().all(|byte| {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || b".+-".contains(&byte)
                        })
                        && !name.is_empty()
                        && !name.ends_with('/')
                        && !name.chars().any(|character| {
                            "@?#".contains(character) || !character.is_ascii_graphic()
                        })
                })
                && self.version.is_some()
        });
        let moduled = self.module.is_none_or(|module| {
            !module.is_empty()
                && module.chars().all(|character| character.is_ascii_graphic())
                && self.version.is_some()
        });
        if !released || !packaged || !moduled {
            return Err(Flaw::Release);
        }
        match self.git {
            Some(object) if !object.is_pinnable() || self.sha256.is_none() => Err(Flaw::Object),
            _ => Ok(()),
        }
    }
}

/// Whether `text` is a download's name: lower-case letters, digits and
/// hyphens, beginning with a letter or a digit.
#[must_use]
pub fn is_name(text: &str) -> bool {
    text.bytes()
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `text` is an address a download is fetched from: HTTPS, with no
/// white space and no control character in it.
#[must_use]
pub fn is_address(text: &str) -> bool {
    text.len() > HTTPS.len()
        && text.starts_with(HTTPS)
        && !text
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
}

/// Whether `text` is a month as the placeholder is filled: `YYYY-MM`, its
/// month one of twelve.
#[must_use]
pub fn is_month(text: &str) -> bool {
    match text.as_bytes() {
        [year @ .., b'-', tens, ones] if year.len() == 4 => {
            year.iter().chain([tens, ones]).all(u8::is_ascii_digit)
                && (1..=12).contains(&((tens - b'0') * 10 + (ones - b'0')))
        }
        _ => false,
    }
}

/// A file pinned: where it is, its SHA-256 and its size -- what a step is
/// given, and what the lock list keeps under the download's name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pin {
    /// Its HTTPS address.
    pub url: String,
    /// Its SHA-256, sixty-four lower-case hexadecimal digits.
    pub sha256: String,
    /// Its size, in bytes.
    pub size: u64,
}

impl fmt::Display for Pin {
    /// As the step's input holds it: the address, the SHA-256 and the size,
    /// apart by spaces, none of which a field holds.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} {} {}", self.url, self.sha256, self.size)
    }
}

/// A download of a step: as its module wants it, and the file the engine
/// pinned for it -- none until it did, and none in a plan `atomos validate`
/// makes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Download {
    /// What the module wants.
    pub wanted: Wanted,
    /// The file pinned for it.
    pub pin: Option<Pin>,
    /// Where the step lays it as it is, or each file of it it lays: one at
    /// the least, as a step downloads nothing it does not lay.
    pub layings: Vec<Laying>,
}

/// What lets the build's [`Downloads`] be asked for a download's bytes, or
/// a file of one: made by the module kit alone, which asks only as it lays
/// them ([`crate::build::Build::lay`], [`crate::build::Build::lay_entry`]) --
/// so that a module that holds the sandbox
/// cannot take a download's bytes past the call that lays them, and every
/// download the image holds is one the record names.
///
/// No module makes one, by its field or by its maker:
///
/// ```compile_fail
/// let _ = atomos_modulekit::download::Laid(());
/// ```
///
/// ```compile_fail
/// let _ = atomos_modulekit::download::Laid::new();
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Laid(());

impl Laid {
    /// The module kit's maker of it, [`crate::build::Build::lay`]'s and
    /// [`crate::build::Build::lay_entry`]'s, and [`Laid::realised`]'s.
    pub(crate) const fn new() -> Self {
        Self(())
    }

    /// What `step`'s realisers ask the bytes of its download `name` with,
    /// where it is a module's declared action and one of its resources is a
    /// file of those bytes, which the realiser lays at its path (roadmap
    /// M15.79) and the engine names in the build's record from the plan, as
    /// it names a download a module lays; none otherwise -- a legacy step's
    /// downloads are laid by [`crate::build::Build::lay`] alone, and a
    /// download no file of a step holds gives it no byte.
    #[must_use]
    pub fn realised(step: &crate::step::Step, name: &str) -> Option<Self> {
        step.realised_files()
            .any(|(download, _)| download == name)
            .then(Self::new)
    }
}

/// Where a step takes the bytes of its downloads from while it runs: the
/// engine's, handed through the sandbox ([`crate::sandbox::Sandbox::downloads`]).
pub trait Downloads: Sync {
    /// The bytes of the step's download `name`: kept where an earlier build
    /// kept them, or fetched again from the address pinned -- and held to
    /// the pin's SHA-256 and size either way.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: a name the step does not download, a download nothing
    /// pinned, one that could not be fetched, or bytes that are not the file
    /// pinned.
    fn downloaded(&self, name: &str, laid: Laid) -> Result<Vec<u8>, Refusal>;

    /// The bytes of `entry`, one file of the step's download `name`, an
    /// archive its publisher releases the file in -- a ZIP, or a tar in a
    /// gzip stream --: the archive read from
    /// where the build keeps it, held to the pin's SHA-256 and size before
    /// any entry of it is read, the entry found by its whole name -- never
    /// used as a path -- and streamed out held to its size, then to its own
    /// SHA-256 ([`Entry`]). A build that keeps no archive gives none.
    ///
    /// # Errors
    ///
    /// [`Refusal`]: what [`Downloads::downloaded`] refuses, an archive that
    /// does not read, holds no entry of that name, or one that is not the
    /// file pinned.
    fn entry(&self, name: &str, entry: &Entry, _: Laid) -> Result<Vec<u8>, Refusal> {
        Err(Refusal(format!(
            "this build reads no archive, and the step asks for {} of its download {name}",
            entry.name
        )))
    }
}

/// One file of a download that is an archive -- a release's ZIP or its
/// gzipped tar, of which a module wants a single file -- as its module pins
/// it: the file is
/// reviewed, not the archive around it (decision 0148).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Its name in the archive, as the archive spells it: compared whole
    /// with each entry's, never taken as a path.
    pub name: &'static str,
    /// Its size, in bytes: what its entry must say, and what is read of it.
    pub size: u64,
    /// Its SHA-256, in lower-case hexadecimal.
    pub sha256: &'static str,
}

#[cfg(test)]
mod tests {
    use super::{Flaw, GitObject, Pin, Wanted, input, is_address, is_month, is_name};

    /// DB-IP's country list, as its module would want it.
    const COUNTRIES: Wanted = Wanted {
        name: "dbip-country-lite",
        template: "https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz",
        most: 64 << 20,
        sha256: None,
        git: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    };

    #[test]
    fn a_wanted_download_is_recorded_unresolved_and_filled_with_a_month() {
        assert_eq!(input(COUNTRIES.name), "download.dbip-country-lite");
        assert_eq!(
            COUNTRIES.unresolved(),
            "unresolved https://download.db-ip.com/free/dbip-country-lite-{month}.csv.gz 67108864"
        );
        assert!(COUNTRIES.monthly());
        assert_eq!(
            COUNTRIES.address("2026-12"),
            "https://download.db-ip.com/free/dbip-country-lite-2026-12.csv.gz"
        );
        let fixed = Wanted {
            template: "https://example.org/list.csv",
            ..COUNTRIES
        };
        assert!(!fixed.monthly());
        assert_eq!(fixed.address("2026-12"), "https://example.org/list.csv");
    }

    #[test]
    fn a_pin_is_admitted_only_at_an_address_the_module_can_want() {
        assert!(COUNTRIES.admits(&COUNTRIES.address("2026-11")));
        for not in [
            "https://download.db-ip.com/free/dbip-country-lite-2026-13.csv.gz",
            "https://download.db-ip.com/free/dbip-country-lite-latest.csv.gz",
            "https://download.db-ip.com/free/dbip-city-lite-2026-11.csv.gz",
            "https://download.db-ip.com/free/dbip-country-lite-2026-11.csv",
            "https://example.org/list.csv",
        ] {
            assert!(!COUNTRIES.admits(not), "{not}");
        }
        let fixed = Wanted {
            template: "https://example.org/list.csv",
            ..COUNTRIES
        };
        assert!(fixed.admits("https://example.org/list.csv"));
        assert!(!fixed.admits("https://example.org/list.csv.gz"));
    }

    #[test]
    fn a_wanted_download_that_no_build_could_pin_says_its_flaw() {
        assert_eq!(COUNTRIES.checked(), Ok(()));
        let flawed = |name, template, most| {
            Wanted {
                name,
                template,
                most,
                sha256: None,
                git: None,
                version: None,
                purl: None,
                carried: None,
                module: None,
            }
            .checked()
        };
        let address = COUNTRIES.template;
        assert_eq!(flawed("DB-IP", address, 1), Err(Flaw::Name));
        assert_eq!(flawed("-db", address, 1), Err(Flaw::Name));
        assert_eq!(flawed("", address, 1), Err(Flaw::Name));
        assert_eq!(flawed("db", "http://example.org/a", 1), Err(Flaw::Address));
        assert_eq!(
            flawed("db", "https://example.org/a b", 1),
            Err(Flaw::Address)
        );
        assert_eq!(
            flawed("db", "https://example.org/{year}", 1),
            Err(Flaw::Placeholder)
        );
        assert_eq!(
            flawed("db", "https://example.org/{month}/{month}", 1),
            Err(Flaw::Placeholder)
        );
        assert_eq!(
            flawed("db", "https://example.org/a}", 1),
            Err(Flaw::Placeholder)
        );
        assert_eq!(flawed("db", address, 0), Err(Flaw::Nothing));
        assert_eq!(
            Flaw::Placeholder.to_string(),
            "an address whose braces are not {month} once"
        );
    }

    #[test]
    fn a_release_its_module_pins_is_taken_only_at_that_sha_256() {
        let digest = "a1".repeat(32);
        let release = Wanted {
            name: "k3s",
            template: "https://example.org/v1/k3s",
            most: 1 << 20,
            sha256: Some(Box::leak(digest.clone().into_boxed_str())),
            git: None,
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        assert_eq!(release.checked(), Ok(()));
        let pin = |url: &str, sha256: &str| Pin {
            url: url.to_owned(),
            sha256: sha256.to_owned(),
            size: 1,
        };
        assert!(release.takes(&pin(release.template, &digest)));
        assert!(!release.takes(&pin(release.template, &"f".repeat(64))));
        assert!(!release.takes(&pin("https://example.org/v2/k3s", &digest)));
        // One the module does not pin is taken at any SHA-256.
        assert!(COUNTRIES.takes(&pin(&COUNTRIES.address("2026-11"), &"f".repeat(64))));
        // A SHA-256 that is none, or one beside a monthly address.
        for (sha256, template) in [
            ("0123", release.template),
            (&*"A1".repeat(32), release.template),
            (&*"g".repeat(64), release.template),
            (&*digest, COUNTRIES.template),
        ] {
            let flawed = Wanted {
                sha256: Some(Box::leak(sha256.to_owned().into_boxed_str())),
                template,
                ..release
            };
            assert_eq!(flawed.checked(), Err(Flaw::Digest), "{sha256} {template}");
        }
        assert_eq!(
            Flaw::Digest.to_string(),
            "a SHA-256 that is not 64 lower-case hexadecimal digits of one file at one address"
        );
    }

    #[test]
    fn an_object_of_a_git_repository_is_pinned_by_its_module_whole() {
        let object = GitObject {
            tag: "v2026-09-24-unicode18_0",
            commit: "e20cbc2bbec1926686be9f9bee7d1d2cfa1fea0e",
            path: "2D/fonts/Noto-COLRv1.ttf",
            object: "d1c82373d26e6949d81bbaefa4323f1e19f77262",
        };
        let emoji = Wanted {
            name: "noto-color-emoji",
            template: "https://github.com/googlefonts/noto-emoji.git",
            most: 5_038_236,
            sha256: Some("b8e25ea68db82f9e4d0aee921f4420be2be39887bd5c893a2ad98710531f9d0c"),
            git: Some(object),
            version: None,
            purl: None,
            carried: None,
            module: None,
        };
        assert_eq!(emoji.checked(), Ok(()));
        let flawed = |git| {
            Wanted {
                git: Some(git),
                ..emoji
            }
            .checked()
        };
        for not in [
            GitObject { tag: "", ..object },
            GitObject {
                tag: "-v1",
                ..object
            },
            GitObject {
                tag: ".v1",
                ..object
            },
            GitObject {
                tag: "v1..2",
                ..object
            },
            GitObject {
                tag: "v 1",
                ..object
            },
            GitObject {
                commit: "e20cbc2b",
                ..object
            },
            GitObject {
                object: "D".repeat(40).leak(),
                ..object
            },
            GitObject { path: "", ..object },
            GitObject {
                path: "2D//Noto-COLRv1.ttf",
                ..object
            },
            GitObject {
                path: "2D/../fonts/x.ttf",
                ..object
            },
            GitObject {
                path: "./x.ttf",
                ..object
            },
            GitObject {
                path: "2D/fonts/x\n.ttf",
                ..object
            },
        ] {
            assert_eq!(flawed(not), Err(Flaw::Object), "{not:?}");
        }
        let unpinned = Wanted {
            sha256: None,
            ..emoji
        };
        assert_eq!(unpinned.checked(), Err(Flaw::Object));
        assert_eq!(
            Flaw::Object.to_string(),
            "an object of a Git repository whose tag, commit, path or name is none, or whose \
             SHA-256 its module does not pin"
        );
        // Its address is the repository's, which a pin names.
        let pin = Pin {
            url: emoji.template.to_owned(),
            sha256: emoji.sha256.unwrap_or_default().to_owned(),
            size: 5_038_236,
        };
        assert!(emoji.takes(&pin));
    }

    #[test]
    fn a_release_is_named_by_its_version_and_package_url_and_a_list_by_its_month() {
        // Requirement: the bill names a download laid into the image by the
        // version and the package URL its module names, or by the month its
        // pin's address names (REQ-SEC-281). Technique: partition -- a
        // release with both, a monthly list, and each way a version or a
        // package URL is no release's. Oracle: the package URL
        // specification's form `pkg:<type>/<name>` (purl-spec, PURL.rst),
        // the version given alongside.
        let digest = "a1".repeat(32);
        let release = Wanted {
            name: "k3s",
            template: "https://example.org/v1/k3s",
            most: 1 << 20,
            sha256: Some(Box::leak(digest.into_boxed_str())),
            git: None,
            version: Some("v1.37.4+k3s1"),
            purl: Some("pkg:github/k3s-io/k3s"),
            carried: None,
            module: None,
        };
        assert_eq!(release.checked(), Ok(()));
        assert_eq!(release.version_at(release.template), Some("v1.37.4+k3s1"));
        assert_eq!(release.month(release.template), None);
        let pinned = COUNTRIES.address("2026-11");
        assert_eq!(COUNTRIES.month(&pinned), Some("2026-11"));
        assert_eq!(COUNTRIES.version_at(&pinned), Some("2026-11"));
        assert_eq!(COUNTRIES.version_at("https://example.org/list.csv"), None);
        assert_eq!(
            Wanted {
                module: Some("github.com/k3s-io/k3s"),
                ..release
            }
            .checked(),
            Ok(())
        );
        for module in ["", "github.com/k3s io"] {
            let flawed = Wanted {
                module: Some(module),
                ..release
            };
            assert_eq!(flawed.checked(), Err(Flaw::Release), "{module:?}");
        }
        // A Go module named of a file with no version.
        assert_eq!(
            Wanted {
                module: Some("example.org/list"),
                ..COUNTRIES
            }
            .checked(),
            Err(Flaw::Release)
        );
        for (version, purl) in [
            // A version with no SHA-256 of the module's, or none at all.
            (Some(""), None),
            (Some("v1 2"), None),
            (Some("v1/2"), None),
            // A package URL of no version beside it, or not one of a type
            // and a name of no version, qualifier or subpath.
            (None, Some("pkg:github/k3s-io/k3s")),
            (Some("v1"), Some("github/k3s-io/k3s")),
            (Some("v1"), Some("pkg:github")),
            (Some("v1"), Some("pkg:/k3s")),
            (Some("v1"), Some("pkg:GitHub/k3s")),
            (Some("v1"), Some("pkg:github/k3s@v1")),
            (Some("v1"), Some("pkg:github/k3s?arch=x")),
            (Some("v1"), Some("pkg:github/k3s#bin")),
            (Some("v1"), Some("pkg:github/k3s/")),
            (Some("v1"), Some("pkg:github/k 3s")),
        ] {
            let flawed = Wanted {
                version,
                purl,
                ..release
            };
            assert_eq!(flawed.checked(), Err(Flaw::Release), "{version:?} {purl:?}");
        }
        // A monthly list names no version of its own.
        let monthly = Wanted {
            version: Some("2026-11"),
            ..COUNTRIES
        };
        assert_eq!(monthly.checked(), Err(Flaw::Release));
    }

    #[test]
    fn names_addresses_and_months_are_what_a_lock_list_line_can_hold() {
        assert!(is_name("dbip-country-lite") && is_name("4x"));
        assert!(!is_name("a_b") && !is_name("A") && !is_name(""));
        assert!(is_address("https://a"));
        assert!(!is_address("https://") && !is_address("http://a") && !is_address("https://a\tb"));
        assert!(is_month("2026-01") && is_month("1999-12"));
        for not in [
            "2026-00", "2026-13", "2026-1", "202x-01", "2026/01", "2026-011",
        ] {
            assert!(!is_month(not), "{not}");
        }
    }

    #[test]
    fn a_pin_is_said_as_its_step_s_input_holds_it() {
        let pin = Pin {
            url: "https://example.org/list.csv".to_owned(),
            sha256: "a".repeat(64),
            size: 42,
        };
        assert_eq!(
            pin.to_string(),
            format!("https://example.org/list.csv {} 42", "a".repeat(64))
        );
    }
}
