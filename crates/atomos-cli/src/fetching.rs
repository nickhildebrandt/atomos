// SPDX-License-Identifier: Apache-2.0

//! The invocation's one fetch scheduler: every build an invocation runs
//! fetches through a fetcher of its, so that two builds asking for one file
//! fetch it once and the connections per host are counted across them, and
//! the proxy the build machine's environment names is the one it goes
//! through.
//!
//! atomos hosts no proxy and needs none; where the network a build machine
//! stands in reaches the internet only through one, the standard variables
//! name it, as they do for curl and apt: `http_proxy` for `http://`
//! addresses, `https_proxy` (or `HTTPS_PROXY`) for `https://` ones, and
//! `no_proxy` (or `NO_PROXY`) for the hosts reached directly. `HTTP_PROXY`
//! in capitals is not read, as curl does not: a CGI server sets it from a
//! request's `Proxy:` header (httpoxy). `ALL_PROXY` is not read either: a
//! proxy for every scheme at once is curl's alone, and SOCKS, which it most
//! often names, is one atomos does not speak. The build's summary says what
//! was fetched and through which proxy, without the credentials it may
//! carry.
//!
//! Where it reaches Debian's archives is the build machine's fact as well
//! ([decision 0357]): `ATOMOS_MIRROR` names a mirror of an archive, which
//! is then asked alone -- `debian=http://mirror.example/debian` -- and the
//! release's archive is otherwise raced between Debian's network and the
//! official mirror of the country the machine's time zone names, `TZ`'s
//! or the one `/etc/localtime` links to ([`reaching`]).
//!
//! [decision 0357]: ../../../docs/decisions/0357-the-archive-mirror-is-the-build-machine-s.md

use std::ffi::OsString;
use std::sync::OnceLock;

use anyhow::{Error, anyhow};
use atomos_gettext::Message;
use atomos_https::Proxy;
use atomos_oci::fetch::{Fetcher, Scheduler, Settings, Totals};
use atomos_quantity_notation::{Notation, Stored};

/// The one scheduler, made when the first build asks for it.
static SHARED: OnceLock<Scheduler> = OnceLock::new();

/// A fetcher of a build's own, of the invocation's fetch scheduler: made
/// from the environment the first time one is asked for.
///
/// # Errors
///
/// A proxy variable that names no proxy, or a `no_proxy` entry that names
/// no host, address or network, naming the variable.
pub(crate) fn shared() -> Result<Fetcher, Error> {
    if let Some(scheduler) = SHARED.get() {
        return Ok(scheduler.fetcher());
    }
    let settings = settings_from(|name| std::env::var_os(name))?;
    Ok(SHARED.get_or_init(|| Scheduler::new(settings)).fetcher())
}

/// Where this build machine reaches Debian's archives, as its environment
/// says: [`atomos_engine::mirror::race::VARIABLE`]'s mirrors, and the
/// country of its time zone.
///
/// # Errors
///
/// A variable that does not read, saying why without what it may hold of
/// credentials.
pub(crate) fn reaching() -> Result<atomos_engine::mirror::race::Setting, Error> {
    reaching_from(|name| std::env::var_os(name), localtime)
}

/// The zone this machine's C library takes where `TZ` names none: where
/// `/etc/localtime` links to.
fn localtime() -> Option<String> {
    std::fs::read_link("/etc/localtime")
        .ok()
        .map(|link| link.to_string_lossy().into_owned())
}

/// Where a build machine reaches Debian's archives, as the variables
/// `variable` reads say -- the mirrors it names, and the zone `TZ` names --
/// and, where `TZ` names none, as `linked` says: the zone the C library
/// would take, `/etc/localtime`'s.
fn reaching_from(
    variable: impl Fn(&str) -> Option<OsString>,
    linked: impl FnOnce() -> Option<String>,
) -> Result<atomos_engine::mirror::race::Setting, Error> {
    let named = first_named(&variable, &[atomos_engine::mirror::race::VARIABLE]);
    let zone = first_named(&variable, &["TZ"])
        .map(|(_, zone)| zone)
        .filter(|zone| zone != ":")
        .or_else(linked);
    atomos_engine::mirror::race::Setting::of(
        named.as_ref().map(|(_, text)| text.as_str()),
        zone.as_deref(),
    )
    .map_err(|error| anyhow!("{}", atomos_error::said(&error)))
}

/// What a build fetches with, with the proxies the variables `variable`
/// reads name, each sparing the hosts `no_proxy` names.
fn settings_from(variable: impl Fn(&str) -> Option<OsString>) -> Result<Settings, Error> {
    let exempt = first_named(&variable, &["no_proxy", "NO_PROXY"]);
    let proxy = |names: &[&str]| -> Result<Option<Proxy>, Error> {
        let Some((name, text)) = first_named(&variable, names) else {
            return Ok(None);
        };
        let proxy = Proxy::read(&text)
            .map_err(|error| anyhow!("{name}: {}", atomos_error::said(&error)))?;
        let Some((exempting, list)) = &exempt else {
            return Ok(Some(proxy));
        };
        let proxy = proxy
            .sparing(list)
            .map_err(|error| anyhow!("{exempting}: {}", atomos_error::said(&error)))?;
        Ok(Some(proxy))
    };
    Ok(Settings {
        http_proxy: proxy(&["http_proxy"])?,
        https_proxy: proxy(&["https_proxy", "HTTPS_PROXY"])?,
        ..Settings::default()
    })
}

/// The first of `names` set to something, and what it is set to.
fn first_named(
    variable: &impl Fn(&str) -> Option<OsString>,
    names: &[&str],
) -> Option<(String, String)> {
    names.iter().find_map(|name| {
        let value = variable(name)?;
        let text = value.to_string_lossy().trim().to_owned();
        (!text.is_empty()).then(|| ((*name).to_owned(), text))
    })
}

/// The summary's word on what a build fetched -- `totals` -- and through
/// which of the invocation's proxies.
pub(crate) fn summary(totals: Totals) -> String {
    said(totals, SHARED.get().map(Scheduler::settings))
}

/// The archive's release files asked as a build asks them, each with the
/// proxy it went through -- said without its credentials -- and why it did
/// not answer, where it did not: the requirement `build.network`
/// ([`atomos_engine::host`]).
///
/// # Errors
///
/// As [`shared`].
pub(crate) fn archive_reached() -> Result<Vec<atomos_engine::host::Reached>, Error> {
    /// The most a release file is read: Debian's is about 150 KB.
    const LIMIT: u64 = 1 << 20;
    let release = atomos_config::debian::RELEASE;
    let settings = settings_from(|name| std::env::var_os(name))?;
    let fetcher = shared()?;
    // Where this machine's build would reach each archive: a mirror it
    // names, else Debian's network, which stands behind every raced one.
    let mirrors = reaching()?.mirrors();
    Ok([
        format!(
            "{}/dists/{release}/InRelease",
            mirrors.base(atomos_modules::apt::ARCHIVE)
        ),
        format!(
            "{}/dists/{release}-security/InRelease",
            mirrors.base(atomos_modules::apt::SECURITY)
        ),
    ]
    .into_iter()
    .map(|address| atomos_engine::host::Reached {
        through: through(&settings, &address),
        refused: fetcher
            .bytes(&address, LIMIT)
            .err()
            .map(|error| atomos_error::said(&error)),
        address,
    })
    .collect())
}

/// The proxy `settings` ask `address` through, said without its
/// credentials: the one the fetcher takes for it, as
/// [`atomos_https::Proxies::taking`] chooses it -- none where they name none for its
/// scheme, or exempt its host, or the address is none.
fn through(settings: &Settings, address: &str) -> Option<String> {
    let proxies = atomos_https::Proxies {
        http: settings.http_proxy.clone(),
        https: settings.https_proxy.clone(),
    };
    // The address read by the client's one reader of its parts.
    let address = atomos_http_agent::Address::read(address).ok()?;
    let proxy = if address.scheme() == "https" {
        &proxies.https
    } else {
        &proxies.http
    };
    proxy
        .as_ref()
        .filter(|proxy| proxy.takes(address.host(), address.port()))
        .map(ToString::to_string)
}

/// A count of the files fetched.
const FILES: Message = Message::counted("%s file", "%s files");

/// A count of the connections open at once.
const CONNECTIONS: Message = Message::counted("%s connection", "%s connections");

/// What `totals` come to, and the proxies `settings` name: the files and
/// bytes a build's own, and apart from them the shared line's busy time and
/// its most connections at once, which no one build owns
/// ([`atomos_oci::fetch::Fetcher::totals`]) -- never a build's bytes "in"
/// the line's time, a rate no build had.
fn said(totals: Totals, settings: Option<&Settings>) -> String {
    let mut said = if totals.files == 0 {
        "nothing, every file at hand".to_owned()
    } else {
        format!(
            "{}, {}{}; the shared line busy {}, at most {} at once",
            FILES.english_counted(totals.files as u64),
            Stored(totals.bytes).written(&Notation::ENGLISH),
            match totals.resumed {
                0 => String::new(),
                resumed => format!(", {resumed} resumed"),
            },
            atomos_output::duration(totals.busy),
            CONNECTIONS.english_counted(totals.peak as u64),
        )
    };
    if let Some(settings) = settings {
        for (scheme, proxy) in [
            ("http", &settings.http_proxy),
            ("https", &settings.https_proxy),
        ] {
            if let Some(proxy) = proxy {
                said = format!("{said}; {scheme} through {proxy}");
            }
        }
    }
    said
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;

    use super::{
        Settings, localtime, reaching, reaching_from, said, settings_from, shared, summary, through,
    };

    fn environment(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: BTreeMap<String, OsString> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
            .collect();
        move |name| map.get(name).cloned()
    }

    /// Requirement: the doctor names the proxy an archive is asked through
    /// as the fetcher takes it (Q-568, M15.54 B3): one decision, one path.
    /// Technique: partition over the scheme, the port named or not, a host
    /// `no_proxy` spares, no proxy and no address. Oracle: the fetcher's own
    /// `atomos_https::Proxies::taking`, and the proxy said without its
    /// credentials.
    #[test]
    fn the_proxy_an_address_is_asked_through_is_the_fetcher_s() {
        let settings = settings_from(environment(&[
            ("http_proxy", "http://someone:pass@plain.example:3128"),
            ("https_proxy", "http://secure.example:8080"),
            ("no_proxy", "inside.example,spared.example:8443"),
        ]))
        .expect("settings");
        let said = |address: &str| through(&settings, address);
        assert_eq!(
            said("http://deb.debian.org/debian/dists/trixie/InRelease").as_deref(),
            Some("http://plain.example:3128")
        );
        assert_eq!(
            said("https://deb.debian.org/debian").as_deref(),
            Some("http://secure.example:8080")
        );
        assert_eq!(said("http://inside.example/x"), None);
        // Spared on the port named, and only there: the scheme's own port
        // where the address names none.
        assert_eq!(said("https://spared.example:8443/x"), None);
        assert_eq!(
            said("https://spared.example/x").as_deref(),
            Some("http://secure.example:8080")
        );
        assert_eq!(said("not an address"), None);
        let none = settings_from(environment(&[])).expect("settings");
        assert_eq!(through(&none, "http://deb.debian.org/debian"), None);
    }

    #[test]
    fn no_variable_set_fetches_without_a_proxy() {
        let settings = settings_from(environment(&[])).expect("settings");
        assert!(settings.http_proxy.is_none());
        assert!(settings.https_proxy.is_none());
    }

    #[test]
    fn the_lower_case_variables_name_each_schemes_proxy() {
        let settings = settings_from(environment(&[
            ("http_proxy", "http://plain.example:3128"),
            ("https_proxy", "secure.example:8080"),
            ("no_proxy", "inside.example"),
        ]))
        .expect("settings");
        let http = settings.http_proxy.expect("an http proxy");
        assert_eq!(http.to_string(), "http://plain.example:3128");
        assert!(!http.takes("inside.example", 80));
        assert!(http.takes("deb.debian.org", 80));
        let https = settings.https_proxy.expect("an https proxy");
        assert_eq!(https.to_string(), "http://secure.example:8080");
    }

    #[test]
    fn the_capitals_count_for_https_and_no_proxy_but_never_for_http() {
        let settings = settings_from(environment(&[
            ("HTTP_PROXY", "http://set-by-a-request.example:80"),
            ("HTTPS_PROXY", "http://secure.example:8080"),
            ("NO_PROXY", "inside.example"),
        ]))
        .expect("settings");
        assert!(settings.http_proxy.is_none(), "HTTP_PROXY is never read");
        let https = settings.https_proxy.expect("an https proxy");
        assert!(!https.takes("inside.example", 443));
    }

    #[test]
    fn an_empty_variable_counts_as_unset() {
        let settings = settings_from(environment(&[("https_proxy", " "), ("HTTPS_PROXY", "")]))
            .expect("settings");
        assert!(settings.https_proxy.is_none());
    }

    #[test]
    fn a_variable_naming_no_proxy_is_refused_by_its_name() {
        let error = settings_from(environment(&[("https_proxy", "socks5://elsewhere:1080")]))
            .expect_err("a SOCKS proxy is not taken");
        let said = atomos_error::said(error.as_ref());
        assert!(said.starts_with("https_proxy: "), "{said}");
    }

    #[test]
    fn a_no_proxy_entry_that_names_nothing_is_refused_by_the_variable_and_the_entry() {
        for (variable, entry, form) in [
            ("no_proxy", "10.0.0.0/33", "is no network in CIDR form"),
            ("NO_PROXY", "http://mirror.local", "names a scheme"),
            ("no_proxy", "[::1", "is no IPv6 address in brackets"),
        ] {
            let error = settings_from(environment(&[
                ("https_proxy", "http://proxy.example:3128"),
                (variable, &format!("inside.example, {entry}")),
            ]))
            .expect_err("refused");
            let said = atomos_error::said(error.as_ref());
            assert!(
                said.starts_with(&format!("{variable}: `{entry}` {form}")),
                "{said}"
            );
        }
        // Where no proxy is named, no_proxy spares nothing and is not read.
        let settings =
            settings_from(environment(&[("no_proxy", "10.0.0.0/33")])).expect("nothing to spare");
        assert!(settings.https_proxy.is_none() && settings.http_proxy.is_none());
        // A leading `*.`, as Go writes it, spares the name and those under it.
        let settings = settings_from(environment(&[
            ("http_proxy", "http://proxy.example:3128"),
            ("no_proxy", "*.inside.example"),
        ]))
        .expect("settings");
        let http = settings.http_proxy.expect("an http proxy");
        assert!(!http.takes("mirror.inside.example", 80));
        assert!(http.takes("outside.example", 80));
    }

    #[test]
    fn every_build_of_an_invocation_shares_one_scheduler() {
        let first = shared().expect("a fetcher");
        let second = shared().expect("another, of the same scheduler");
        assert_eq!(first.totals(), second.totals());
        let scheduler = super::SHARED.get().expect("made once");
        assert!(std::ptr::eq(
            scheduler,
            super::SHARED.get().expect("still the one")
        ));
        assert_eq!(scheduler.totals().files, 0);
    }

    #[test]
    fn the_summary_says_what_was_fetched_and_through_which_proxy() {
        let nothing = atomos_oci::fetch::Totals::default();
        assert_eq!(said(nothing, None), "nothing, every file at hand");
        let settings = settings_from(environment(&[(
            "https_proxy",
            "http://user:secret@proxy.example:3128",
        )]))
        .expect("settings");
        let proxied = said(nothing, Some(&settings));
        assert_eq!(
            proxied,
            "nothing, every file at hand; https through http://proxy.example:3128"
        );
        assert!(!proxied.contains("secret"));
        let one = atomos_oci::fetch::Totals {
            files: 1,
            bytes: 3,
            resumed: 0,
            busy: std::time::Duration::ZERO,
            peak: 1,
        };
        // The build's own files and bytes, and apart from them the shared
        // line's time and connections: never a rate of the build's.
        assert_eq!(
            said(one, None),
            "1 file, 3\u{a0}B; the shared line busy 0.0 s, at most 1 connection at once"
        );
        let more = atomos_oci::fetch::Totals {
            files: 366,
            bytes: 464_406_528,
            resumed: 2,
            peak: 16,
            ..one
        };
        assert_eq!(
            said(more, Some(&Settings::default())),
            "366 files, 464\u{a0}MB, 2 resumed; the shared line busy 0.0 s, at most 16 \
             connections at once"
        );
        assert_eq!(
            summary(nothing).split(';').next(),
            Some("nothing, every file at hand")
        );
    }

    // Requirement Q-635 Q2: the mirror is the build machine's -- its
    // environment's word, else the race among its zone's candidates.
    // Technique: partition over (variable set, TZ set, link only, nothing);
    // oracle: decision 0357.
    #[test]
    fn a_machine_names_its_mirror_and_its_zone_s_country_is_raced() {
        let linked = || Some("/usr/share/zoneinfo/Europe/Berlin".to_owned());
        let setting = reaching_from(
            environment(&[
                ("ATOMOS_MIRROR", "debian=http://mirror.test/debian"),
                ("TZ", "Europe/London"),
            ]),
            linked,
        )
        .expect("it reads");
        assert_eq!(setting.named["debian"], "http://mirror.test/debian");
        assert_eq!(setting.country.as_deref(), Some("GB"));
        let setting = reaching_from(environment(&[("TZ", ":")]), linked).expect("it reads");
        assert_eq!(setting.country.as_deref(), Some("DE"));
        assert!(setting.named.is_empty());
        let setting = reaching_from(environment(&[]), || None).expect("it reads");
        assert_eq!(setting.country, None);
        let refused = reaching_from(
            environment(&[(
                "ATOMOS_MIRROR",
                "debian=http://user:secret@mirror.test/debian",
            )]),
            || None,
        )
        .expect_err("refused")
        .to_string();
        assert!(refused.starts_with("ATOMOS_MIRROR: "), "{refused}");
        assert!(!refused.contains("secret"), "{refused}");
        // This machine's own environment reads: no gate names a mirror that
        // does not. Its link, where it has one, names a zone as the C
        // library reads it.
        assert!(reaching().is_ok());
        assert!(
            localtime().is_none_or(|zone| zone.contains("zoneinfo/")),
            "{:?}",
            localtime()
        );
    }
}
