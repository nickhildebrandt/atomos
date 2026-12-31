// SPDX-License-Identifier: Apache-2.0

//! The declared exceptions a machine applies (decision 0066 as amended by
//! D-20261227-2253-12, Q-412): what each server its clients ask, and each
//! site it serves, is allowed below the strict form, by the name the
//! project's file names it for -- and the file a machine keeps them in,
//! [`EXCEPTIONS`], which this module alone reads and writes (C-TECHNOLOGIES-1),
//! so that every client of the machine's ([`super::Client::machine`]) and
//! its servers apply the same, and no program a list of its own. A server
//! atomos itself fetches from below the strict form is no exception: it is
//! approved in the product ([`crate::approved`]), and a client fetching
//! for that need takes it beside these ([`Exceptions::approving`]); a time
//! server by NTS is asked at its category's minimum, which none changes.
//!
//! The file is one exception a line -- `server` or `site`, the name in
//! lower case, and the allowance's word ([`Allowance::word`]), apart by one
//! space -- beside comments and empty lines, as the build heads every file
//! it writes into `/etc`: written from the project's acknowledged
//! exceptions as the image is built, and never by hand.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_syscall_process::bounded;

use super::{Error, Offered, lacked, side};
use crate::approved::{APPROVED, Need, under};
use crate::policy::{Allowance, DeclaredException, Named};

/// Where a machine keeps its declared exceptions: absent where its project
/// declares none.
pub const EXCEPTIONS: &str = "/etc/atomos/cryptographic-exceptions";

/// The most of the file read: a project names an exception for a server
/// at a time, and a thousand lines are far more than one declares.
const MOST: u64 = 64 * 1024;

/// The declared exceptions a machine applies: what each server and each
/// site is allowed below the strict form, by the name it is named for.
/// Every name not here is asked, or served, as the policy says.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Exceptions {
    /// The servers its clients ask, by host name.
    servers: BTreeMap<String, Allowance>,
    /// The sites it serves, by the name a visitor asks for.
    sites: BTreeMap<String, Allowance>,
    /// The networks of mirrors atomos approves, by the domain each of
    /// their hosts is under ([`Exceptions::approving`]): never declared,
    /// and never written to the machine's file.
    mirrors: BTreeMap<String, Allowance>,
}

/// A line of [`EXCEPTIONS`] that is no exception: its number, from one,
/// and why.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line}: {why}")]
pub struct Unread {
    /// The line's number, the first one.
    pub line: usize,
    /// What is wrong with it.
    pub why: &'static str,
}

impl Exceptions {
    /// None: every server asked strictly, every visitor served so.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

    /// The exceptions `declared` names, each by its name in lower case --
    /// the project's file's, which its check holds to one exception a name.
    #[must_use]
    pub fn of(declared: &[DeclaredException]) -> Self {
        let mut exceptions = Self::none();
        for exception in declared {
            let (named, name) = match &exception.named {
                Named::Server(host) => (&mut exceptions.servers, host),
                Named::Site(site) => (&mut exceptions.sites, site),
            };
            named.insert(name.to_ascii_lowercase(), exception.allows);
        }
        exceptions
    }

    /// The machine's: those [`EXCEPTIONS`] holds, or none where there is no
    /// such file.
    ///
    /// # Errors
    ///
    /// [`Error::Unexcepted`] where the file cannot be read, is longer than
    /// any a project writes, or holds a line [`Exceptions::read`] refuses:
    /// no client is made by guess.
    pub fn machine() -> Result<Self, Error> {
        Self::kept(Path::new(EXCEPTIONS))
    }

    /// Those the file at `path` holds, as [`Exceptions::machine`] reads
    /// them: read through the one bounded read
    /// (`atomos_syscall_process::bounded`) to [`MOST`].
    fn kept(path: &Path) -> Result<Self, Error> {
        let unexcepted = |why: String| Error::Unexcepted { why };
        let file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Self::none()),
            Err(error) => return Err(unexcepted(atomos_error::said(&error))),
        };
        let text = bounded::read_text(file, MOST).map_err(|error| match error {
            bounded::Unreadable::Read(bounded::Error::Longer { .. }) => {
                unexcepted(format!("longer than {MOST} bytes"))
            }
            error => unexcepted(atomos_error::said(&std::io::Error::from(error))),
        })?;
        Self::read(&text).map_err(|unread| unexcepted(atomos_error::said(&unread)))
    }

    /// The exceptions `text` holds, in [`EXCEPTIONS`]'s form.
    ///
    /// # Errors
    ///
    /// [`Unread`] for the first line that is neither a comment, nor empty,
    /// nor one exception: its kind no `server` or `site`, its name no host
    /// name in lower case, its allowance none of [`Allowance::ALL`], a word
    /// more or fewer, or a name it names a second time.
    pub fn read(text: &str) -> Result<Self, Unread> {
        let mut exceptions = Self::none();
        for (index, line) in text.lines().enumerate() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let unread = |why| Unread {
                line: index + 1,
                why,
            };
            let mut words = line.split(' ');
            let (Some(kind), Some(name), Some(word), None) =
                (words.next(), words.next(), words.next(), words.next())
            else {
                return Err(unread("not three words apart by one space each"));
            };
            let named = match kind {
                "server" => &mut exceptions.servers,
                "site" => &mut exceptions.sites,
                _ => return Err(unread("its kind is neither `server` nor `site`")),
            };
            if !Self::nameable(name) {
                return Err(unread("its name is no host name in lower case"));
            }
            let Some(allows) = Allowance::named(word) else {
                return Err(unread("it allows nothing a declared exception allows"));
            };
            if named.insert(name.to_owned(), allows).is_some() {
                return Err(unread("its name is named a second time"));
            }
        }
        Ok(exceptions)
    }

    /// The file [`EXCEPTIONS`] for these exceptions, a line each: what
    /// [`Exceptions::read`] reads back the same. The build heads it with
    /// the comment every file it writes into `/etc` carries.
    #[must_use]
    pub fn written(&self) -> String {
        [("server", &self.servers), ("site", &self.sites)]
            .into_iter()
            .flat_map(|(kind, named)| {
                named
                    .iter()
                    .map(move |(name, allows)| format!("{kind} {name} {}\n", allows.word()))
            })
            .collect()
    }

    /// Whether `name` is one an exception may name: a host name in lower
    /// case (RFC 1123 section 2.1) -- labels of letters, digits and hyphens
    /// apart by dots, none longer than 63 bytes nor starting or ending with
    /// a hyphen, 253 bytes at most in all -- or an IPv4 address as it is
    /// written in dotted decimal, for a device reached by its address. A
    /// name whose last label is of digits alone is an address or nothing,
    /// as no top-level domain is (RFC 3696 section 2). No wildcard, no
    /// network: an exception names one server or one site.
    #[must_use]
    pub fn nameable(name: &str) -> bool {
        let numeric = name
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()));
        if numeric {
            return name
                .parse::<core::net::Ipv4Addr>()
                .is_ok_and(|address| address.to_string() == name);
        }
        name.len() <= 253
            && name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label.bytes().all(|byte| {
                        byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                    })
            })
    }

    /// What is allowed with the server `host`, where anything is.
    #[must_use]
    pub fn allowed(&self, host: &str) -> Option<Allowance> {
        let host = host.to_ascii_lowercase();
        let mirrored = self
            .mirrors
            .iter()
            .filter(|(domain, _)| **domain == host || under(&host, domain))
            .map(|(_, allows)| *allows)
            .max();
        self.servers.get(&host).copied().max(mirrored)
    }

    /// What is allowed to a visitor of the site `name`, where anything is.
    #[must_use]
    pub fn served(&self, name: &str) -> Option<Allowance> {
        self.sites.get(&name.to_ascii_lowercase()).copied()
    }

    /// These exceptions, and every server atomos approves for `need`
    /// ([`crate::approved`]) asked as it is approved -- or as the declared
    /// exception allows, where that allows less still.
    #[must_use]
    pub(crate) fn approving(&self, need: Need) -> Self {
        let mut approving = self.clone();
        for approved in APPROVED.iter().filter(|approved| approved.need == need) {
            let named = if approved.mirrors {
                &mut approving.mirrors
            } else {
                &mut approving.servers
            };
            named
                .entry(approved.host.to_owned())
                .and_modify(|declared| *declared = (*declared).max(approved.allows))
                .or_insert(approved.allows);
        }
        approving
    }

    /// Each allowance some server is given, once.
    pub(super) fn allowances(&self) -> BTreeSet<Allowance> {
        self.servers
            .values()
            .chain(self.mirrors.values())
            .copied()
            .collect()
    }
}

/// What a refusal of an older offer says: whom, what it offered, and the
/// declared exception to write where it is wanted.
pub(super) fn refusal(named: &Named, offered: Offered) -> String {
    let whom = side(named);
    // A server's exception says the protocol it is for -- a site's is TLS
    // alone -- so that one for a server's TLS never opens its SSH.
    let (field, name, protocol, form) = match named {
        Named::Server(host) => (
            "server",
            host,
            ", protocol: tls",
            "a server by its host name or its IPv4 address",
        ),
        Named::Site(site) => (
            "served",
            site,
            "",
            "a site by the host name its certificate is for",
        ),
    };
    let lacked = lacked(named, offered);
    if !Exceptions::nameable(name) {
        return format!(
            "{whom}: {lacked}. atomos agrees nothing older with it but by a declared exception \
             named for it and acknowledged, which names {form}: this one is not, so none can be \
             declared for it (D-20261227-2253-12)"
        );
    }
    format!(
        "{whom}: {lacked}. atomos agrees nothing older with it but by a declared exception named \
         for it and acknowledged: `cryptographic_exceptions: [{{{field}: {name}{protocol}, \
         allows: {}}}]` in the project's file (D-20261227-2253-12)",
        offered.allowance().word()
    )
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{EXCEPTIONS, Exceptions, Unread};
    use crate::policy::{Allowance, DeclaredException, Named};
    use crate::tls::Error;

    /// A declared exception for `named`, allowing `allows`.
    fn declared(named: Named, allows: Allowance) -> DeclaredException {
        DeclaredException { named, allows }
    }

    /// Requirement: the file a machine keeps its exceptions in is read back
    /// as written, each name in lower case, servers and sites apart, and
    /// nothing else is allowed. Technique: equivalence partitions of the
    /// two kinds and the two allowances. Oracle: the exceptions declared.
    #[test]
    fn the_exceptions_written_are_read_back_server_by_server_and_site_by_site() {
        let exceptions = Exceptions::of(&[
            declared(
                Named::Server("PTBtime1.ptb.de".to_owned()),
                Allowance::ClassicalKeyAgreement,
            ),
            declared(
                Named::Server("dynupdate.no-ip.com".to_owned()),
                Allowance::Tls12,
            ),
            declared(
                Named::Site("time.example.org".to_owned()),
                Allowance::ClassicalKeyAgreement,
            ),
        ]);
        let written = exceptions.written();
        assert_eq!(
            written,
            "server dynupdate.no-ip.com tls_1_2\nserver ptbtime1.ptb.de \
             classical_key_agreement\nsite time.example.org classical_key_agreement\n"
        );
        assert_eq!(Exceptions::read(&written), Ok(exceptions.clone()));
        assert_eq!(
            exceptions.allowed("ptbtime1.PTB.de"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        assert_eq!(exceptions.allowed("time.example.org"), None);
        assert_eq!(exceptions.allowed("ptbtime2.ptb.de"), None);
        assert_eq!(
            exceptions.served("time.example.org"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        assert_eq!(exceptions.served("ptbtime1.ptb.de"), None);
        assert_eq!(
            exceptions.allowances().into_iter().collect::<Vec<_>>(),
            Allowance::ALL
        );
        assert_ne!(exceptions, Exceptions::none());
        assert_eq!(Exceptions::read(""), Ok(Exceptions::none()));
        assert_eq!(Exceptions::none().written(), "");
    }

    /// Requirement: a line that is not one exception is refused, by its
    /// number, rather than guessed at -- no wildcard, no network, no IPv6
    /// address, no name twice; a server's IPv4 address is a name. Technique:
    /// one fault each, among good lines. Oracle: the form's rules.
    #[test]
    fn a_line_that_is_no_exception_is_refused_by_its_number() {
        for (line, why) in [
            (
                "server a.example",
                "not three words apart by one space each",
            ),
            (
                "server a.example tls_1_2 more",
                "not three words apart by one space each",
            ),
            (
                "server  a.example tls_1_2",
                "not three words apart by one space each",
            ),
            (
                "machine a.example tls_1_2",
                "its kind is neither `server` nor `site`",
            ),
            (
                "server *.example tls_1_2",
                "its name is no host name in lower case",
            ),
            (
                "server A.example tls_1_2",
                "its name is no host name in lower case",
            ),
            (
                "server a.example tls12",
                "it allows nothing a declared exception allows",
            ),
            (
                "server b.example tls_1_2",
                "its name is named a second time",
            ),
        ] {
            let text = format!("# a comment\n\nserver b.example classical_key_agreement\n{line}\n");
            assert_eq!(
                Exceptions::read(&text),
                Err(Unread { line: 4, why }),
                "{line}"
            );
        }
        // An IPv4 address names one server, written as it reads; an IPv6
        // address and a network name none.
        assert!(Exceptions::read("server 192.0.2.7 tls_1_2\n").is_ok());
        for unnamed in [
            "server 2001:db8::7 tls_1_2\n",
            "server 192.0.2.0/24 tls_1_2\n",
            "server 192.0.2.07 tls_1_2\n",
        ] {
            assert_eq!(
                Exceptions::read(unnamed),
                Err(Unread {
                    line: 1,
                    why: "its name is no host name in lower case"
                }),
                "{unnamed}"
            );
        }
        // The same name for a server and a site is two exceptions.
        assert!(Exceptions::read("server a.example tls_1_2\nsite a.example tls_1_2\n").is_ok());
        assert_eq!(
            Unread {
                line: 4,
                why: "its name is named a second time"
            }
            .to_string(),
            "line 4: its name is named a second time"
        );
    }

    /// Requirement: an exception names one host and nothing wider. Technique:
    /// boundary values of RFC 1123's lengths, and the forms that are not
    /// one host. Oracle: RFC 1123 section 2.1.
    #[test]
    fn a_name_is_one_host_name_in_lower_case_or_one_ipv4_address() {
        let label = "a".repeat(63);
        // 253 bytes, the most: three labels of 63 and one of 61.
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        for name in [
            "a",
            "ptbtime1.ptb.de",
            "x-1.example",
            "1.example",
            "a1",
            "192.0.2.1",
            label.as_str(),
            longest.as_str(),
        ] {
            assert!(Exceptions::nameable(name), "{name}");
        }
        let long = format!("{longest}a");
        for name in [
            "",
            ".",
            "a..b",
            "a.",
            "-a.example",
            "a-.example",
            "*.example",
            "a_b.example",
            "A.example",
            "192.0.2.01",
            "192.0.2.256",
            "1.2.3",
            "192.0.2.1/24",
            "1",
            "[2001:db8::1]",
            &format!("{label}a"),
            long.as_str(),
        ] {
            assert!(!Exceptions::nameable(name), "{name}");
        }
    }

    /// Requirement: a machine with no file applies none, one with a file
    /// applies what it holds, and a file it cannot take makes no client
    /// rather than one that guesses. Technique: the file absent, good,
    /// refused, too long, and a directory in its place. Oracle: what was
    /// written, and the error's words.
    #[test]
    fn the_machine_s_file_is_read_whole_or_refused() {
        let directory = crate::tls::tests::directory("exceptions");
        let path = directory.path().join("cryptographic-exceptions");
        assert_eq!(Exceptions::kept(&path).ok(), Some(Exceptions::none()));
        let kept = Exceptions::of(&[declared(
            Named::Server("a.example".to_owned()),
            Allowance::Tls12,
        )]);
        std::fs::write(&path, kept.written()).expect("written");
        assert_eq!(Exceptions::kept(&path).ok(), Some(kept));
        std::fs::write(&path, "server a.example\n").expect("written");
        let refused = Exceptions::kept(&path).map(|_| ()).expect_err("refused");
        assert_eq!(
            refused.to_string(),
            format!(
                "the machine's declared exceptions, {EXCEPTIONS}: line 1: not three words apart \
                 by one space each"
            )
        );
        std::fs::write(&path, "#".repeat(64 * 1024 + 1)).expect("written");
        assert!(matches!(
            Exceptions::kept(&path),
            Err(Error::Unexcepted { why }) if why == "longer than 65536 bytes"
        ));
        std::fs::write(&path, "#".repeat(64 * 1024)).expect("written");
        assert_eq!(Exceptions::kept(&path).ok(), Some(Exceptions::none()));
        assert!(matches!(
            Exceptions::kept(directory.path()),
            Err(Error::Unexcepted { .. })
        ));
        // A file that cannot be opened, but is not missing -- a path below
        // a file -- is refused, never taken for none.
        assert!(matches!(
            Exceptions::kept(&path.join("below")),
            Err(Error::Unexcepted { why }) if why.contains("Not a directory")
        ));
        // The machine of a test has none.
        assert!(Exceptions::machine().is_ok());
    }

    /// Requirement: a client fetching for a need asks each server atomos
    /// approves for it as approved, and a server a declared exception
    /// names as that allows where it allows less; the servers of another
    /// need, and the sites served, are not touched. Technique: equivalence
    /// partitions -- approved alone, declared alone, declared lower,
    /// declared higher, another need's. Oracle: the registry's entries.
    #[test]
    fn a_need_s_approved_servers_join_the_declared_and_the_lower_allowance_holds() {
        let declared = Exceptions::of(&[
            declared(Named::Server("github.com".to_owned()), Allowance::Tls12),
            declared(
                Named::Server("www.mpfr.org".to_owned()),
                Allowance::ClassicalKeyAgreement,
            ),
            declared(
                Named::Server("printer.example".to_owned()),
                Allowance::Tls12,
            ),
            declared(
                Named::Site("time.example.org".to_owned()),
                Allowance::ClassicalKeyAgreement,
            ),
        ]);
        let building = declared.approving(crate::approved::Need::Build);
        assert_eq!(building.allowed("github.com"), Some(Allowance::Tls12));
        assert_eq!(building.allowed("www.mpfr.org"), Some(Allowance::Tls12));
        assert_eq!(
            building.allowed("ftp.gnu.org"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        assert_eq!(building.allowed("printer.example"), Some(Allowance::Tls12));
        assert_eq!(building.allowed("urlhaus-api.abuse.ch"), None);
        assert_eq!(
            building.served("time.example.org"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        // A network of mirrors: each host under its domain, not the domain
        // itself's look-alikes.
        assert_eq!(
            building.allowed("Netix.dl.sourceforge.net"),
            Some(Allowance::ClassicalKeyAgreement)
        );
        assert_eq!(building.allowed("evil-dl.sourceforge.net"), None);
        assert_eq!(building.allowed("dl.sourceforge.net.example"), None);
        assert_eq!(
            building.allowances(),
            [Allowance::ClassicalKeyAgreement, Allowance::Tls12].into()
        );
        assert!(!building.written().contains("sourceforge"));
        let feeding = Exceptions::none().approving(crate::approved::Need::Feeds);
        assert_eq!(
            feeding.written(),
            "server urlhaus-api.abuse.ch classical_key_agreement\n"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: whatever a project declares is read back as
        /// written. Technique: property over generated names and
        /// allowances. Oracle: the exceptions declared.
        #[test]
        fn whatever_is_written_is_read_back(
            declared in proptest::collection::vec(
                ("([a-z0-9]([a-z0-9-]{0,8}[a-z0-9])?\\.){0,3}[a-z][a-z0-9]{0,5}", any::<bool>(), any::<bool>()),
                0..8,
            )
        ) {
            let declared: Vec<_> = declared
                .into_iter()
                .map(|(name, site, tls12)| DeclaredException {
                    named: if site { Named::Site(name) } else { Named::Server(name) },
                    allows: if tls12 { Allowance::Tls12 } else { Allowance::ClassicalKeyAgreement },
                })
                .collect();
            let exceptions = Exceptions::of(&declared);
            prop_assert_eq!(Exceptions::read(&exceptions.written()), Ok(exceptions));
        }

        /// Requirement: the reader answers or refuses, and never panics.
        /// Technique: property over arbitrary text. Oracle: the reader
        /// returns.
        #[test]
        fn any_text_is_read_or_refused(text in "\\PC{0,200}") {
            let _ = Exceptions::read(&text);
        }
    }
}
