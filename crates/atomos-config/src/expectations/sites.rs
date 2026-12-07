// SPDX-License-Identifier: Apache-2.0

//! The sites (Q-161), claimed on the machine where they are served: each
//! answered through Caddy with a certificate that chains to the vault's root,
//! by the service behind it, with the headers every site has and no word of
//! what serves it; TLS 1.2 refused; port 80 sending the client to 443 -- and
//! Caddy's administrator's endpoint closed, no HTTP/3 offered, and the root
//! lasting longer than sixty days. From the networks the services' claims ask
//! the rest: 443 where a site may be reached, its own port nowhere. A site
//! whose clients show a certificate (Q-180) is asked by these claims with one,
//! as such a client asks it, and refused from outside without one.
//!
//! `openssl` is on every machine: `ca-certificates` depends on it, which the
//! clock's NTS needs (`time`).

use super::{Breaker, Check, Expectation, Level, Origin, SiteFrom, Speaks, TlsFrom, Why};
use crate::schema::sites::{ISSUER_CERTIFICATE, ISSUER_KEY};
use crate::schema::{Certificate, Config, Runs, Served};

/// Where Caddy's credential directory holds the root's certificate, which
/// root reads: what a site's chain is checked against.
const ROOT: &str = "/run/credentials/caddy.service/ca_root.pem";

/// Caddy's configuration, which a breaker changes and puts back.
const CADDYFILE: &str = "/etc/caddy/Caddyfile";

/// Caddy, restarted with what its file says now; reset first, as each
/// restart counts against its starts.
const RESTARTED: &str = "systemctl reset-failed caddy.service && systemctl restart caddy.service";

/// Caddy running: what a claim that nothing of Caddy's listens somewhere
/// asks first, or it would hold of a Caddy that never started.
const RUNNING: &str = "systemctl is-active --quiet caddy.service";

/// Every claim about the sites, where there are any.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(domain) = config.domain.as_ref().map(|domain| domain.value.as_str()) else {
        return Vec::new();
    };
    let sites: Vec<Served<'_>> = config.served().into_iter().filter(Served::site).collect();
    if sites.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<Expectation> = sites
        .iter()
        .flat_map(|site| one(site, &site.site_name(domain), &config.units_of(site)))
        .chain(
            sites
                .iter()
                .filter_map(|site| certified(config, site, &site.site_name(domain))),
        )
        .chain(
            sites
                .iter()
                .filter_map(|site| trusted(config, site, &site.site_name(domain))),
        )
        .chain(
            sites
                .iter()
                .filter_map(|site| audited(config, site, &site.site_name(domain))),
        )
        .chain(clients(config, &sites, domain))
        .chain(challenged(config))
        .chain(kept(config))
        .chain(asked_under(config))
        .collect();
    // 2019 in the kernel's hex, after an address and before the next column.
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: "systemd-run --quiet --unit=atomos-broken-admin \
                     /usr/lib/atomos/atomos-testd listen 127.0.0.1 tcp/2019"
                .to_owned(),
            mends: "systemctl stop atomos-broken-admin.service".to_owned(),
        },
        id: "sites:admin_closed".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("caddy"),
        check: shell(format!(
            "{RUNNING} && ! grep -qi ':07E3 ' /proc/net/tcp /proc/net/tcp6"
        )),
    });
    out.push(root_lasts());
    // No HTTP/3: nothing on UDP 443, which the firewall does not open.
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "sed -i 's/^\\t\\tprotocols h1 h2$/\\t\\tprotocols h1 h2 h3/' {CADDYFILE} && \
                 {RESTARTED}"
            ),
            mends: format!(
                "sed -i 's/^\\t\\tprotocols h1 h2 h3$/\\t\\tprotocols h1 h2/' {CADDYFILE} && \
                 {RESTARTED}"
            ),
        },
        id: "sites:no_http3".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("caddy"),
        // 443 in the kernel's hex, as the address's port.
        check: shell(format!(
            "{RUNNING} && ! grep -qi ':01BB ' /proc/net/udp /proc/net/udp6"
        )),
    });
    let Some(why) = unbuilt(config) else {
        return out;
    };
    out.into_iter()
        .map(|mut claim| {
            claim.check = Check::Unbuilt {
                why: why.to_owned(),
                claim: Box::new(claim.check),
            };
            claim
        })
        .collect()
}

/// The address the certificates every browser trusts are asked for under
/// (Q-247), as Caddy is told it -- once, among its global options, which
/// both its issuers take it from.
fn asked_under(config: &Config) -> Option<Expectation> {
    let email = &config.acme.as_ref()?.value.email;
    Some(Expectation {
        breaker: Breaker::OfItsKind,
        id: "sites:asked_under".to_owned(),
        level: Level::One,
        origin: Origin::declared("acme.email", email.defined.line()),
        check: Check::FileContains {
            path: CADDYFILE.to_owned(),
            needle: format!("\n\temail {}\n", email.value),
        },
    })
}

/// Why Caddy cannot serve the sites yet, where it cannot: the internal CA's
/// root is in the vault, and a vault a TPM opens is not opened at boot; and
/// what Let's Encrypt gives it is kept on the first pool, which on an
/// installation the installer makes -- Caddy starts once it is mounted.
pub(super) fn unbuilt(config: &Config) -> Option<&'static str> {
    if config
        .vault
        .as_ref()
        .is_some_and(|vault| !vault.value.unlock.value.opens_at_boot())
    {
        return Some(
            "Caddy is given the internal CA from the vault, which a TPM opens, and the \
             installer that seals it to the machine is not built",
        );
    }
    (config.target_or_default() == crate::schema::Target::Installation
        && config.sites_pool().is_some())
    .then_some(
        "Caddy keeps what Let's Encrypt gives it on the first pool, which the installer \
         makes, and the installer is not built",
    )
}

/// A request for `/` of `name`, over TLS to Caddy, and the lines of the
/// answer's head, without their carriage returns: `answer` in the claim's
/// script, empty where nothing answered. A site of the internal CA's is
/// checked against the vault's root; one of Let's Encrypt's is asked as it is,
/// as the root every browser trusts it by is not the machine's to have -- and
/// a test's ACME server's is the world's -- and the prober asks whether the
/// world trusts it.
fn asked(name: &str, site: &Served<'_>) -> String {
    let checked = match site.certificate() {
        Certificate::Internal => format!(" -verify_return_error -CAfile {ROOT}"),
        Certificate::Public => String::new(),
    };
    let (made, shows) = shown(site);
    format!(
        "{made}answer=$(printf 'GET / HTTP/1.1\\r\\nHost: {name}\\r\\nConnection: \
         close\\r\\n\\r\\n' | openssl s_client -quiet -connect 127.0.0.1:443 -servername \
         {name}{checked}{shows} 2>/dev/null | tr -d '\\r' | sed '/^$/q')"
    )
}

/// Where a site's clients show a certificate (Q-180), what a claim that asks
/// it as a client does first, and what it tells `openssl s_client`: a
/// certificate it makes itself, signed with the client intermediate the
/// keyring gives the app that issues -- as a device's is. Nothing, where its
/// clients show none.
fn shown(site: &Served<'_>) -> (String, &'static str) {
    let Some(clients) = site.clients else {
        return (String::new(), "");
    };
    let app = &clients.value;
    let at = format!("/run/credentials/{app}.service");
    (
        format!(
            "c=$(mktemp -d) && trap 'rm -rf \"$c\"' EXIT && printf \
             'basicConstraints=critical,CA:FALSE\\nextendedKeyUsage=clientAuth\\n' > \"$c/ext\" \
             && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj \
             /CN=atomos-test -keyout \"$c/key\" -out \"$c/req\" 2>/dev/null && openssl x509 \
             -req -in \"$c/req\" -CA {at}/{ISSUER_CERTIFICATE} -CAkey {at}/{ISSUER_KEY} -days 1 \
             -extfile \"$c/ext\" -out \"$c/crt\" 2>/dev/null || {{ echo 'no certificate to \
             show: {app} holds no client intermediate'; exit 1; }}; "
        ),
        " -cert \"$c/crt\" -key \"$c/key\"",
    )
}

/// What a site's claims point at: its fields, as the block it is declared in
/// names them.
struct Fields {
    port: &'static str,
    proxied: &'static str,
    certificate: &'static str,
    clients: &'static str,
}

/// [`Fields`] of a site.
fn fields(site: &Served<'_>) -> Fields {
    match site.runs {
        Runs::App => Fields {
            port: "apps.port",
            proxied: "apps.proxied",
            certificate: "apps.certificate",
            clients: "apps.clients",
        },
        Runs::Container => Fields {
            port: "containers.port",
            proxied: "containers.proxied",
            certificate: "containers.certificate",
            clients: "containers.clients",
        },
        Runs::Pod => Fields {
            port: "pods.port",
            proxied: "pods.proxied",
            certificate: "pods.certificate",
            clients: "pods.clients",
        },
    }
}

/// The line that makes a service a site: `proxied: true` where it is
/// written, its port where nothing is.
fn made_a_site(site: &Served<'_>) -> Origin {
    match site.proxied {
        Some(proxied) => Origin::declared(fields(site).proxied, proxied.defined.line()),
        None => Origin::declared(
            fields(site).port,
            site.port.map_or(0, |port| port.defined.line()),
        ),
    }
}

/// What is claimed of one site, served as `name`.
fn one(site: &Served<'_>, name: &str, units: &[String]) -> Vec<Expectation> {
    let origin = made_a_site(site);
    let service = &site.name.value;
    let (made, shows) = shown(site);
    vec![
        // An answer from the service behind it, over a chain to the vault's
        // root: Caddy answers 502 where the service does not. Stopped by the
        // unit that runs it; started again with every unit it is run by, as
        // a pod's containers are not waited for by the pod.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {}", units[0]),
                mends: format!("systemctl start {}", units.join(" ")),
            },
            id: format!("sites:serves/{service}"),
            level: Level::Four,
            origin: origin.clone(),
            check: shell(format!(
                "{}; status=$(printf '%s\\n' \"$answer\" | head -n 1); printf '%s\\n' \"$status\" \
                 | grep -qE '^HTTP/1\\.1 [0-9]{{3}}' && ! printf '%s\\n' \"$status\" | grep -qE \
                 '^HTTP/1\\.1 50[234]' || {{ printf 'answered: %s\\n' \"${{status:-nothing}}\"; \
                 exit 1; }}",
                asked(name, site)
            )),
        },
        // The headers every site has, and none that says what serves it.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "sed -i 's/^\\t\\t-Server$/\\t\\tServer broken/' {CADDYFILE} && {RESTARTED}"
                ),
                mends: format!(
                    "sed -i 's/^\\t\\tServer broken$/\\t\\t-Server/' {CADDYFILE} && {RESTARTED}"
                ),
            },
            id: format!("sites:headers/{service}"),
            level: Level::Three,
            origin: origin.clone(),
            check: shell(format!(
                "{}; printf '%s\\n' \"$answer\" | grep -qix 'Strict-Transport-Security: \
                 max-age=31536000' && printf '%s\\n' \"$answer\" | grep -qix \
                 'X-Content-Type-Options: nosniff' && ! printf '%s\\n' \"$answer\" | grep -qi \
                 '^Server:' || {{ printf '%s\\n' \"$answer\" | grep -i \
                 '^Server:\\|^Strict\\|^X-Content' | tr '\\n' ' '; exit 1; }}",
                asked(name, site)
            )),
        },
        // TLS 1.3 answered, TLS 1.2 refused (Q-202).
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "sed -i 's/protocols tls1.3$/protocols tls1.2 tls1.3/' {CADDYFILE} && \
                     {RESTARTED}"
                ),
                mends: format!(
                    "sed -i 's/protocols tls1.2 tls1.3$/protocols tls1.3/' {CADDYFILE} && \
                     {RESTARTED}"
                ),
            },
            id: format!("sites:tls13_only/{service}"),
            level: Level::Three,
            origin: origin.clone(),
            check: shell(format!(
                "{made}openssl s_client -connect 127.0.0.1:443 -servername {name} -tls1_3{shows} \
                 </dev/null >/dev/null 2>&1 && ! openssl s_client -connect 127.0.0.1:443 \
                 -servername {name} -tls1_2{shows} </dev/null >/dev/null 2>&1"
            )),
        },
        // Port 80 sends the client to 443, under the same name: bash's own
        // TCP, as nothing else on the machine speaks plain HTTP.
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!(
                    "sed -i 's/^\\tadmin off$/\\tadmin off\\n\\tauto_https disable_redirects/' \
                     {CADDYFILE} && {RESTARTED}"
                ),
                mends: format!(
                    "sed -i '/^\\tauto_https disable_redirects$/d' {CADDYFILE} && {RESTARTED}"
                ),
            },
            id: format!("sites:redirects/{service}"),
            level: Level::Three,
            origin,
            check: shell(format!(
                "bash -c 'exec 3<>/dev/tcp/127.0.0.1/80 && printf \"GET / HTTP/1.1\\r\\nHost: \
                 {name}\\r\\nConnection: close\\r\\n\\r\\n\" >&3 && head -c 1024 <&3' | tr -d \
                 '\\r' | grep -qx 'Location: https://{name}/'"
            )),
        },
    ]
}

/// That a site of Let's Encrypt's is served with a certificate an ACME
/// server issued for its name, and not with one of the internal CA's.
/// Broken by importing the internal CA's snippet in its place, for the site
/// alone.
fn certified(config: &Config, site: &Served<'_>, name: &str) -> Option<Expectation> {
    let certificate = site
        .certificate
        .filter(|certificate| certificate.value == Certificate::Public)?;
    let (made, shows) = shown(site);
    Some(Expectation {
        breaker: to_the_internal_ca(config, site, name),
        id: format!("sites:certified/{}", site.name.value),
        level: Level::Three,
        origin: Origin::declared(fields(site).certificate, certificate.defined.line()),
        check: shell(format!(
            "{made}issued=$(openssl s_client -connect 127.0.0.1:443 -servername {name}{shows} \
             </dev/null 2>/dev/null | openssl x509 -noout -issuer -ext subjectAltName \
             2>/dev/null); \
             printf '%s\\n' \"$issued\" | grep -q 'DNS:{name}' && ! printf '%s\\n' \"$issued\" \
             | grep -q 'atomos {} servers' || {{ printf '%s\\n' \"${{issued:-no certificate}}\" \
             | head -n 1; exit 1; }}",
            config.name.value
        )),
    })
}

/// That a site is served with a certificate for its name that chains to the
/// root its clients trust, asked by the prober from where a client meets it:
/// for a site of Let's Encrypt's, the world's root, broken by importing the
/// internal CA's snippet in its place; for one of the internal CA's, the
/// instance's root (Q-198), broken by serving a certificate of the site's
/// own making, which chains to nothing.
fn trusted(config: &Config, site: &Served<'_>, name: &str) -> Option<Expectation> {
    let network = asked_from(config, site)?;
    let (breaker, origin, public) = match site.certificate {
        Some(certificate) if certificate.value == Certificate::Public => (
            to_the_internal_ca(config, site, name),
            Origin::declared(fields(site).certificate, certificate.defined.line()),
            true,
        ),
        _ => (
            served_instead(
                name,
                "internal",
                "/run/atomos-own",
                "-days 1",
                site.clients.is_some(),
            ),
            made_a_site(site),
            false,
        ),
    };
    Some(Expectation {
        breaker,
        id: format!("sites:trusted/{}/from/{network}", site.name.value),
        level: Level::Four,
        origin,
        check: Check::Trusted(SiteFrom {
            network: network.to_owned(),
            on: network.to_owned(),
            name: name.to_owned(),
            public,
        }),
    })
}

/// A site of Let's Encrypt's served with the internal CA's snippet in place
/// of its own, and put back.
fn to_the_internal_ca(config: &Config, site: &Served<'_>, name: &str) -> Breaker {
    if site.clients.is_some() {
        // A block of the site's own (Q-180): the internal CA its one issuer,
        // as its snippet makes it -- one beside the others is not asked
        // while a certificate of theirs is kept -- and the file kept to be
        // put back whole.
        let kept = format!("/run/atomos-public-{}.Caddyfile", site.name.value);
        return Breaker::Commands {
            breaks: format!(
                "cp {CADDYFILE} {kept} && sed -i '/^{name} {{$/,/^}}$/{{/^\\t\\tissuer acme \
                 {{$/,/^\\t\\tprotocols tls1.3$/{{/^\\t\\tprotocols tls1.3$/!d;s/^/\\t\\tissuer \
                 internal\\n/}}}}' {CADDYFILE} && {RESTARTED}"
            ),
            mends: format!("cp {kept} {CADDYFILE} && rm -f {kept} && {RESTARTED}"),
        };
    }
    let snippet = snippet(config, site);
    let swapped = |from: &str, to: &str| {
        format!(
            "sed -i '/^{name} {{$/,/^}}$/ s/^\\timport {from}$/\\timport {to}/' {CADDYFILE} && \
             {RESTARTED}"
        )
    };
    Breaker::Commands {
        breaks: swapped(snippet, "internal"),
        mends: swapped("internal", snippet),
    }
}

/// The site `name` served with a certificate of its own making, kept at `at`
/// -- self-signed, for the name, from the dates `openssl req` is given -- in
/// place of `snippet`, and put back. The key is readable by Caddy's account,
/// as a breaker's key is nobody's. A site with a `tls` block of its `own`
/// (Q-180) has the block replaced, the file kept beside the certificate to
/// be put back whole.
fn served_instead(name: &str, snippet: &str, at: &str, dates: &str, own: bool) -> Breaker {
    let made = format!(
        "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout {at}.key \
         -subj /CN={name} -addext subjectAltName=DNS:{name} {dates} -out {at}.crt 2>/dev/null \
         && chmod 0644 {at}.key"
    );
    if own {
        return Breaker::Commands {
            breaks: format!(
                "{made} && cp {CADDYFILE} {at}.Caddyfile && sed -i -e '/^{name} {{$/,/^}}$/{{' -e \
                 '/^\\ttls {{$/,/^\\t}}$/c\\' -e '\\ttls {at}.crt {at}.key' -e '}}' {CADDYFILE} && \
                 {RESTARTED}"
            ),
            mends: format!(
                "cp {at}.Caddyfile {CADDYFILE} && rm -f {at}.crt {at}.key {at}.Caddyfile && \
                 {RESTARTED}"
            ),
        };
    }
    let swapped = |from: &str, to: &str| {
        format!("sed -i '/^{name} {{$/,/^}}$/ s|^\\t{from}$|\\t{to}|' {CADDYFILE} && {RESTARTED}")
    };
    let imported = format!("import {snippet}");
    let served = format!("tls {at}.crt {at}.key");
    Breaker::Commands {
        breaks: format!("{made} && {}", swapped(&imported, &served)),
        mends: format!("{} && rm -f {at}.crt {at}.key", swapped(&served, &imported)),
    }
}

/// That the site holds up to the TLS checker as a client meets it (Q-249),
/// asked by the prober from where `sites:trusted` is (W5): on 443, its
/// headers as well -- but where its clients show a certificate (Q-180),
/// which the prober has none of, and the machine's own `sites:headers` asks
/// with one. Broken by serving it with a certificate that ended in 2020, in
/// place of its snippet.
fn audited(config: &Config, site: &Served<'_>, name: &str) -> Option<Expectation> {
    let network = asked_from(config, site)?;
    Some(Expectation {
        breaker: ended_instead(config, site, name),
        id: format!("sites:audited/{}/from/{network}", site.name.value),
        level: Level::Four,
        origin: made_a_site(site),
        check: Check::TlsAudited(TlsFrom {
            network: network.to_owned(),
            on: network.to_owned(),
            name: name.to_owned(),
            port: 443,
            public: site.certificate() == Certificate::Public,
            speaks: if site.clients.is_none() {
                Speaks::Pages
            } else {
                Speaks::Bare
            },
        }),
    })
}

/// What is claimed where a site's clients show a certificate (Q-180,
/// Q-181): asked from where `sites:trusted` is, a client that shows none is
/// refused -- broken by Caddy asking for one and letting in a client that
/// shows nothing; and each app that issues holds its client intermediate,
/// the certificate and the key it signs with, as it runs -- broken by
/// stopping it.
fn clients(config: &Config, sites: &[Served<'_>], domain: &str) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = sites
        .iter()
        .filter_map(|site| {
            let clients = site.clients?;
            let network = asked_from(config, site)?;
            let name = site.site_name(domain);
            let mode = |from: &str, to: &str| {
                format!(
                    "sed -i '/^{name} {{$/,/^}}$/ s/^\\t\\t\\tmode {from}$/\\t\\t\\tmode {to}/' \
                     {CADDYFILE} && {RESTARTED}"
                )
            };
            Some(Expectation {
                breaker: Breaker::Commands {
                    breaks: mode("require_and_verify", "verify_if_given"),
                    mends: mode("verify_if_given", "require_and_verify"),
                },
                id: format!("sites:clients_refused/{}/from/{network}", site.name.value),
                level: Level::Four,
                origin: Origin::declared(fields(site).clients, clients.defined.line()),
                check: Check::ClientsRefused {
                    network: network.to_owned(),
                    on: network.to_owned(),
                    name,
                },
            })
        })
        .collect();
    // Each app once, at the first line that names it.
    let mut issuing: Vec<(&str, &crate::schema::Spanned<String>)> = sites
        .iter()
        .filter_map(|site| site.clients.map(|clients| (fields(site).clients, clients)))
        .collect();
    issuing.sort_by_key(|(_, app)| (app.value.clone(), app.defined.line()));
    issuing.dedup_by(|one, other| one.1.value == other.1.value);
    for (field, app) in issuing {
        let at = format!("/run/credentials/{}.service", app.value);
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: format!("systemctl stop {}.service", app.value),
                mends: format!("systemctl start {}.service", app.value),
            },
            id: format!("sites:issues/{}", app.value),
            level: Level::Three,
            origin: Origin::declared(field, app.defined.line()),
            check: shell(format!(
                "[ -n \"$(openssl pkey -pubout -in {at}/{ISSUER_KEY} 2>/dev/null)\" ] && [ \
                 \"$(openssl x509 -noout -pubkey -in {at}/{ISSUER_CERTIFICATE} 2>/dev/null)\" = \
                 \"$(openssl pkey -pubout -in {at}/{ISSUER_KEY} 2>/dev/null)\" ] && openssl x509 \
                 -noout -ext extendedKeyUsage -in {at}/{ISSUER_CERTIFICATE} | grep -q 'TLS Web \
                 Client Authentication' || {{ echo '{at} holds no client intermediate'; exit \
                 1; }}"
            )),
        });
    }
    out
}

/// The network a site is asked for from outside: the internet's, where it
/// reaches the site, else the first network that does.
fn asked_from<'a>(config: &'a Config, site: &Served<'a>) -> Option<&'a str> {
    let reaching = config.reaching(site);
    config
        .public_network()
        .map(|public| public.name.value.as_str())
        .filter(|public| reaching.contains(public))
        .or_else(|| reaching.first().copied())
}

/// The caddy module's name for the snippet a site imports: the internal CA's,
/// or Let's Encrypt's -- by the challenge on 80 alone where the internet does
/// not reach the site.
/// How a site's audit is broken: served with a certificate that ended in
/// 2020, in place of its snippet.
fn ended_instead(config: &Config, site: &Served<'_>, name: &str) -> Breaker {
    served_instead(
        name,
        snippet(config, site),
        "/run/atomos-ended",
        "-not_before 20200101000000Z -not_after 20200102000000Z",
        site.clients.is_some(),
    )
}

/// How the audit of the site served for `name` is broken, where the
/// configuration serves one for it: as the site's own claim is (Q-186).
pub(super) fn audit_broken(config: &Config, name: &str) -> Option<Breaker> {
    let domain = &config.domain.as_ref()?.value;
    let site = config
        .served()
        .into_iter()
        .find(|served| served.site() && served.site_name(domain) == name)?;
    Some(ended_instead(config, &site, name))
}

fn snippet(config: &Config, site: &Served<'_>) -> &'static str {
    match site.certificate() {
        Certificate::Internal => "internal",
        Certificate::Public if config.exposed(site).is_some() => "public",
        Certificate::Public => "public_by_80",
    }
}

/// That the challenge of a certificate of Let's Encrypt's reaches the
/// machine (§11d): 80 answers from the public network, whether the internet
/// reaches the site or not.
fn challenged(config: &Config) -> Option<Expectation> {
    let public = config.public_network()?;
    let (served, certificate) = config.served().into_iter().find_map(|service| {
        service
            .certificate
            .filter(|certificate| service.site() && certificate.value == Certificate::Public)
            .map(|certificate| (service, certificate))
    })?;
    let from = &public.name.value;
    Some(Expectation {
        breaker: Breaker::OfItsKind,
        id: format!("sites:challenge/from/{from}"),
        level: Level::Four,
        origin: Origin::declared(fields(&served).certificate, certificate.defined.line()),
        check: Check::PortReachableFrom {
            network: from.clone(),
            on: from.clone(),
            port: crate::schema::Port::tcp(80),
        },
    })
}

/// That what Let's Encrypt gives Caddy is kept on the first pool, where the
/// machine has one (Q-202): the pool's subvolume mounted at Caddy's home, and
/// nothing on it that runs. Declared by the pool, and so not built where the
/// installer makes it ([`super::derive`]).
fn kept(config: &Config) -> Vec<Expectation> {
    use crate::schema::sites::{DIRECTORY, SUBVOLUME};
    let Some(pool) = config.sites_pool() else {
        return Vec::new();
    };
    let on_the_pool = Origin::declared("storage.pools.name", pool.name.defined.line());
    [
        ("kept", format!("subvol=/{SUBVOLUME}")),
        ("kept_noexec", "noexec".to_owned()),
    ]
    .into_iter()
    .map(|(facet, option)| {
        let claim = shell(format!(
            "findmnt -n -o OPTIONS {DIRECTORY} | tr , '\\n' | grep -qx '{option}'"
        ));
        Expectation {
            breaker: if facet == "kept_noexec" {
                Breaker::Commands {
                    breaks: format!("mount -o remount,exec {DIRECTORY}"),
                    mends: format!("mount -o remount,noexec {DIRECTORY}"),
                }
            } else {
                Breaker::Unbreakable(
                    Why::StoodOn,
                    "which subvolume is mounted there is the mount itself: another would move \
                     the certificates from under Caddy",
                )
            },
            id: format!("sites:{facet}"),
            level: Level::Three,
            origin: on_the_pool.clone(),
            check: claim,
        }
    })
    .collect()
}

/// That the internal CA's root, which Caddy is given beside the
/// intermediate, lasts longer than the keyring's watch begins to say it ends
/// (Q-162): what fails sixty days before it does, while there is time to
/// renew it. Broken by laying a root that ends in thirty days over Caddy's.
fn root_lasts() -> Expectation {
    use crate::schema::sites::ROOT_WARNED_DAYS;
    const ENDING: &str = "/run/atomos-broken-root.pem";
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -keyout \
                 /dev/null -subj /CN=ending -days 30 -out {ENDING} 2>/dev/null && mount --bind \
                 {ENDING} {ROOT}"
            ),
            mends: format!("umount {ROOT} && rm -f {ENDING}"),
        },
        id: "sites:root_lasts".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("caddy"),
        check: shell(format!(
            "openssl x509 -noout -checkend {} -in {ROOT}",
            ROOT_WARNED_DAYS * 24 * 60 * 60
        )),
    }
}

/// A claim asked of `sh`.
fn shell(script: String) -> Check {
    Check::CommandSucceeds {
        argv: vec!["sh".to_owned(), "-c".to_owned(), script],
    }
}
