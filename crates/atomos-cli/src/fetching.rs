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

use std::ffi::OsString;
use std::sync::OnceLock;

use anyhow::{Result, anyhow, bail};
use atomos_engine::mirror::choice::{self, Setting};
use atomos_https::Proxy;
use atomos_oci::fetch::{Fetcher, Scheduler, Settings, Totals};

/// The one scheduler, made when the first build asks for it.
static SHARED: OnceLock<Scheduler> = OnceLock::new();

/// Where the invocation reaches Debian's archives, once it is said.
static REACHING: OnceLock<Setting> = OnceLock::new();

/// Where every build of the invocation reaches Debian's archives (decision
/// 0155): the mirrors `said` names -- the command's `--mirror`s -- or
/// `ATOMOS_MIRROR`'s where it names none, each archive named taken from
/// there; the release's archive, where neither names it, raced among
/// Debian's network and the official mirror of the build machine's time
/// zone's country. The first word of an invocation stands.
///
/// # Errors
///
/// A word of either that does not read, naming where it was said.
pub(crate) fn reach_by(said: &[String]) -> Result<()> {
    let setting = setting_from(
        said,
        std::env::var_os(choice::VARIABLE),
        choice::countries_of_host(),
    )?;
    // A second command of one invocation says nothing new.
    let _ = REACHING.set(setting);
    Ok(())
}

/// Where the invocation's builds reach Debian's archives: as
/// [`reach_by`] was told, or the environment alone says where nothing was.
///
/// # Errors
///
/// As [`reach_by`].
pub(crate) fn reaching() -> Result<Setting> {
    if REACHING.get().is_none() {
        reach_by(&[])?;
    }
    Ok(REACHING.get().cloned().unwrap_or_default())
}

/// The setting `said` -- or, where it is empty, the variable's `variable`
/// -- names, the release's archive raced among `countries`' mirrors where
/// neither names it.
fn setting_from(
    said: &[String],
    variable: Option<OsString>,
    countries: Vec<String>,
) -> Result<Setting> {
    let named = if said.is_empty() {
        match variable {
            Some(text) => {
                // Named, not echoed: what the refusal shows of a word is
                // the reader's to say, credentials withheld.
                choice::read(&text.to_string_lossy()).map_err(|error| {
                    anyhow!("{}: {}", choice::VARIABLE, atomos_journal::said(&error))
                })?
            }
            None => std::collections::BTreeMap::new(),
        }
    } else {
        // Each one archive and its address, read here rather than by clap,
        // which would repeat a value it refuses whole -- credentials and all.
        if said.iter().any(|one| one.split_whitespace().count() != 1) {
            bail!(
                "--mirror: each is one `<archive>=<address>`: name each archive with a --mirror \
                 of its own"
            );
        }
        choice::read(&said.join(" "))
            .map_err(|error| anyhow!("--mirror: {}", atomos_journal::said(&error)))?
    };
    Ok(Setting {
        named,
        raced: Some(countries),
    })
}

/// A fetcher of a build's own, of the invocation's fetch scheduler: made
/// from the environment the first time one is asked for.
///
/// # Errors
///
/// A proxy variable that names no proxy, or a `no_proxy` entry that names
/// no host, address or network, naming the variable.
pub(crate) fn shared() -> Result<Fetcher> {
    if let Some(scheduler) = SHARED.get() {
        return Ok(scheduler.fetcher());
    }
    let settings = settings_from(|name| std::env::var_os(name))?;
    Ok(SHARED.get_or_init(|| Scheduler::new(settings)).fetcher())
}

/// What a build fetches with, with the proxies the variables `variable`
/// reads name, each sparing the hosts `no_proxy` names.
fn settings_from(variable: impl Fn(&str) -> Option<OsString>) -> Result<Settings> {
    let exempt = first_named(&variable, &["no_proxy", "NO_PROXY"]);
    let proxy = |names: &[&str]| -> Result<Option<Proxy>> {
        let Some((name, text)) = first_named(&variable, names) else {
            return Ok(None);
        };
        let proxy = Proxy::read(&text)
            .map_err(|error| anyhow!("{name}: {}", atomos_journal::said(&error)))?;
        let Some((exempting, list)) = &exempt else {
            return Ok(Some(proxy));
        };
        let proxy = proxy
            .sparing(list)
            .map_err(|error| anyhow!("{exempting}: {}", atomos_journal::said(&error)))?;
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

/// What `totals` come to, and the proxies `settings` name.
fn said(totals: Totals, settings: Option<&Settings>) -> String {
    let plural = |count: usize, one: &str, many: &str| {
        format!("{count} {}", if count == 1 { one } else { many })
    };
    let mut said = if totals.files == 0 {
        "nothing, every file at hand".to_owned()
    } else {
        format!(
            "{}, {} in {}, at most {} at once{}",
            plural(totals.files, "file", "files"),
            atomos_output::size(totals.bytes),
            atomos_output::duration(totals.busy),
            plural(totals.peak, "connection", "connections"),
            match totals.resumed {
                0 => String::new(),
                resumed => format!(", {resumed} resumed"),
            }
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

    use super::{Settings, reaching, said, setting_from, settings_from, shared, summary};

    fn environment(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let map: BTreeMap<String, OsString> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), OsString::from(value)))
            .collect();
        move |name| map.get(name).cloned()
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
        let said = atomos_journal::said(error.as_ref());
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
            let said = atomos_journal::said(error.as_ref());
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
        assert_eq!(
            said(one, None),
            "1 file, 3 B in 0.0 s, at most 1 connection at once"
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
            "366 files, 442.9 MiB in 0.0 s, at most 16 connections at once, 2 resumed"
        );
        assert_eq!(
            summary(nothing).split(';').next(),
            Some("nothing, every file at hand")
        );
    }

    #[test]
    fn the_command_s_mirrors_stand_over_the_variable_s_and_the_rest_is_raced() {
        let germany = || vec!["DE".to_owned()];
        let variable = Some(OsString::from("debian=http://variable.example/debian"));
        let said = ["debian-security=http://said.example/debian-security".to_owned()];
        let setting = setting_from(&said, variable.clone(), germany()).expect("read");
        assert_eq!(
            setting.named,
            BTreeMap::from([(
                "debian-security".to_owned(),
                "http://said.example/debian-security".to_owned()
            )])
        );
        assert_eq!(setting.raced, Some(germany()));
        let setting = setting_from(&[], variable, germany()).expect("read");
        assert_eq!(
            setting.named,
            BTreeMap::from([(
                "debian".to_owned(),
                "http://variable.example/debian".to_owned()
            )])
        );
        let setting = setting_from(&[], None, Vec::new()).expect("read");
        assert!(setting.named.is_empty());
        assert_eq!(
            setting.raced,
            Some(Vec::new()),
            "raced among the network alone"
        );
    }

    #[test]
    fn a_mirror_that_does_not_read_is_refused_naming_where_it_was_said() {
        let refused =
            setting_from(&[], Some(OsString::from("debian")), Vec::new()).expect_err("unpaired");
        assert_eq!(
            atomos_journal::said(refused.as_ref()),
            "ATOMOS_MIRROR: `debian` is no `<archive>=<address>`: \
             `debian=http://mirror.example/debian`"
        );
        let refused =
            setting_from(&["debian=ftp://x".to_owned()], None, Vec::new()).expect_err("no address");
        let said = atomos_journal::said(refused.as_ref());
        assert!(
            said.starts_with("--mirror: `ftp://x` is no mirror's address"),
            "{said}"
        );
        // One archive and its address to each, and an archive Debian's.
        let refused = |said: &[&str]| {
            let said: Vec<String> = said.iter().map(|one| (*one).to_owned()).collect();
            let refused = setting_from(&said, None, Vec::new()).expect_err("refused");
            atomos_journal::said(refused.as_ref())
        };
        let not_one = "--mirror: each is one `<archive>=<address>`: name each archive with a \
                       --mirror of its own";
        assert_eq!(
            refused(&["debian=http://a.example/debian debian-security=http://b.example/s"]),
            not_one
        );
        assert_eq!(refused(&[""]), not_one);
        assert_eq!(
            refused(&["ubuntu=http://x.example"]),
            "--mirror: `ubuntu` is none of Debian's archives atomos installs from: debian, \
             debian-security"
        );
        assert_eq!(
            refused(&[
                "debian=http://a.example/debian",
                "debian=http://b.example/debian"
            ]),
            "--mirror: the archive `debian` is named twice"
        );
        let setting = setting_from(
            &[" debian=http://ftp.de.debian.org/debian ".to_owned()],
            None,
            Vec::new(),
        )
        .expect("read");
        assert_eq!(
            setting.named,
            BTreeMap::from([(
                "debian".to_owned(),
                "http://ftp.de.debian.org/debian".to_owned()
            )])
        );
        // What the command line refuses, it refuses here, and does not
        // repeat: clap takes any value.
        let secret = "debian=https://user:secret@mirror.example/debian";
        let parsed = <atomos_cli::arguments::Cli as clap::Parser>::try_parse_from([
            "atomos", "build", "--mirror", secret,
        ]);
        assert!(parsed.is_ok(), "{parsed:?}");
        let said = refused(&[secret]);
        assert!(!said.contains("secret"), "{said}");
        // Whatever the variable holds besides is not shown.
        let refused = setting_from(
            &[],
            Some(OsString::from(
                "debian-security=http://mirror.example/ds debian=http://u:secret@m.example/d",
            )),
            Vec::new(),
        )
        .expect_err("credentials");
        assert_eq!(
            atomos_journal::said(refused.as_ref()),
            "ATOMOS_MIRROR: `http://***` is no mirror's address: `http://` or \
             `https://`, a host, and the path the archive is under, with no credentials, query \
             or fragment"
        );
    }

    #[test]
    fn an_invocation_told_nothing_reaches_as_its_environment_says() {
        let expected = setting_from(
            &[],
            std::env::var_os(atomos_engine::mirror::choice::VARIABLE),
            atomos_engine::mirror::choice::countries_of_host(),
        )
        .expect("this machine's setting reads");
        assert_eq!(reaching().expect("it reads"), expected);
        assert_eq!(reaching().expect("kept"), expected);
    }
}
