// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the project's `telemetry` block (roadmap M7.5,
//! decision 0122): the machine's shipper ships to the receiver the block
//! names, and holds the certificate the keyring gave it.
//!
//! What the shipper read it says once as it starts -- the journal's
//! directory, the receiver, the machine's name -- and the claim asks that
//! line for the receiver, as `dyndns:reads/` asks the dyndns program's. That
//! the journal arrives is the receiver's to say: a booted test's receiver
//! stands for it. That the unit runs, and under its ceiling, is the
//! hardening's claim (`hardening:confined/atomos-node-journal.service`).
//! The authority a receiver outside the project's domain is taken by is
//! asked of the file the build puts it in, `telemetry:authority`; one under
//! the domain is taken by the project's root, which the `trust` claims ask
//! of the machine (decision 0122, item 7).
//!
//! The project's security receiver, where it names one (roadmap M7.55), is
//! asked the same of its own unit: what it says it ships to, its
//! certificate, and the authority it is taken by outside the domain.

use super::{Breaker, Check, Expectation, Level, Origin, Why, covered};
use crate::expectations::subjects::Id;
use crate::schema::Config;
use crate::schema::telemetry::{AUTHORITY, Named, SECURITY_AUTHORITY, SECURITY_UNIT, UNIT};

/// The credential the keyring gives the unit, as the program names it.
const CREDENTIAL: &str = "telemetry-client";

/// The journal of the shipper `unit`, this boot's.
fn journal(unit: &str) -> Vec<String> {
    [
        "journalctl",
        "--boot",
        &format!("--unit={unit}"),
        "--output=cat",
        "--no-pager",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// What the shipper says it ships to, and the certificate it was given --
/// on a machine that ships its journal, and nothing elsewhere: the warning
/// `unbuilt-telemetry` says why there.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(telemetry) = config
        .telemetry
        .as_ref()
        .filter(|_| config.ships_its_journal())
    else {
        return Vec::new();
    };
    let mut out = shipping(
        telemetry.value.journal(),
        &Shipper {
            unit: UNIT,
            kind: "",
            file: AUTHORITY,
            fields: ("telemetry.to", "telemetry.authority"),
        },
    );
    if let Some(security) = telemetry.value.security() {
        out.extend(shipping(
            security,
            &Shipper {
                unit: SECURITY_UNIT,
                kind: "security-",
                file: SECURITY_AUTHORITY,
                fields: ("telemetry.security.to", "telemetry.security.authority"),
            },
        ));
    }
    out
}

/// The shipper of one receiver, as its claims name it.
struct Shipper {
    /// Its unit.
    unit: &'static str,
    /// What each claim's name begins with after `telemetry:`.
    kind: &'static str,
    /// The file it reads the authority from, outside the domain.
    file: &'static str,
    /// The receiver's `to` and `authority`, by their whole paths.
    fields: (&'static str, &'static str),
}

/// What `shipper` of `receiver` says it ships to, the certificate it was
/// given and, outside the domain, the authority it takes the receiver by.
fn shipping(receiver: Named<'_>, shipper: &Shipper) -> Vec<Expectation> {
    let Shipper {
        unit,
        kind,
        file,
        fields: (to, authority_field),
    } = *shipper;
    let mut out = vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Said,
                "what the shipper said in this boot's journal when it started, which the \
                 journal keeps until the machine starts again",
            ),
            id: Id::of(format!("telemetry:reads/{kind}to")),
            level: Level::Three,
            origin: Origin::placed(to, receiver.to),
            check: Check::CommandOutputContains {
                argv: journal(unit),
                // As the shipper says it: the address as written. The check
                // let it through without user information before its host
                // or a query, but it judges no fragment, nor an `@` after
                // the authority (`https://ship:4711/x@host`): those stand
                // here as written (roadmap M3.386, what waits).
                needle: format!(" to {} as ", receiver.to.value.as_written()),
            },
        },
        // Given by the keyring as the unit started, into its own credential
        // directory: whether the receiver takes it is the receiver's to say.
        Expectation {
            breaker: covered(&format!("/run/credentials/{unit}")),
            id: Id::of(format!("telemetry:{kind}given")),
            level: Level::Three,
            origin: Origin::placed(to, receiver.to),
            check: Check::CommandSucceeds {
                argv: vec![
                    "test".to_owned(),
                    "-s".to_owned(),
                    format!("/run/credentials/{unit}/{CREDENTIAL}"),
                ],
            },
        },
    ];
    // Outside the domain, the one authority the project names, as it
    // names it.
    if let Some(authority) = receiver.authority {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: Id::of(format!("telemetry:{kind}authority")),
            level: Level::Two,
            origin: Origin::placed(authority_field, authority),
            check: Check::FileEquals {
                path: file.to_owned(),
                content: authority.value.trim().to_owned(),
            },
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::derive;
    use crate::expectations::Check;

    fn shipping(vault: &str) -> crate::schema::Config {
        crate::recommended::on(
            "domain: office.example.com\ntelemetry:\n  to: https://telemetry.office.example.com\n",
            &format!("vault:\n  unlock: {vault}\n"),
        )
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_machine_that_ships_is_asked_what_it_ships_to_and_whether_it_was_given_its_certificate() {
        let claims = derive(&shipping("passphrase"));
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(ids, ["telemetry:reads/to", "telemetry:given"]);
        let Check::CommandOutputContains { needle, .. } = &claims[0].check else {
            panic!("the journal asked");
        };
        assert_eq!(needle, " to https://telemetry.office.example.com as ");
        // The TPM's vault opens at boot as well (decision 0258).
        assert_eq!(derive(&shipping("tpm")).len(), 2);
    }

    #[test]
    fn a_receiver_outside_the_domain_is_asked_for_the_authority_the_project_names() {
        // Decision 0122, item 7: the file the build puts it in holds it as
        // the project wrote it; under the domain no such claim, as the
        // project's root is the trust module's to ask.
        let authority =
            atomos_pki::authority::Root::made("logs", "example.net", std::time::SystemTime::now())
                .and_then(|root| root.certificate())
                .expect("an authority");
        let indented = authority.trim_end().replace('\n', "\n    ");
        let config = crate::recommended::on(
            &format!(
                "domain: office.example.com\ntelemetry:\n  to: https://logs.example.net\n  \
                 authority: |\n    {indented}\n"
            ),
            "vault:\n  unlock: passphrase\n",
        )
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
        let claims = derive(&config);
        let claim = claims
            .iter()
            .find(|claim| claim.id == "telemetry:authority")
            .expect("asked");
        assert_eq!(
            claim.check,
            Check::FileEquals {
                path: "/etc/atomos/telemetry-authority.pem".to_owned(),
                content: authority.trim().to_owned(),
            }
        );
        assert!(
            derive(&shipping("passphrase"))
                .iter()
                .all(|claim| claim.id != "telemetry:authority")
        );
    }

    #[test]
    fn a_security_receiver_s_shipper_is_asked_the_same_of_its_own_unit() {
        let authority =
            atomos_pki::authority::Root::made("siem", "example.net", std::time::SystemTime::now())
                .and_then(|root| root.certificate())
                .expect("an authority");
        let indented = authority.trim_end().replace('\n', "\n      ");
        let config = crate::recommended::on(
            &format!(
                "domain: office.example.com\ntelemetry:\n  to: \
                 https://telemetry.office.example.com\n  security:\n    to: \
                 https://siem.example.net:6514\n    authority: |\n      {indented}\n"
            ),
            "vault:\n  unlock: passphrase\n",
        )
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
        let claims = derive(&config);
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "telemetry:reads/to",
                "telemetry:given",
                "telemetry:reads/security-to",
                "telemetry:security-given",
                "telemetry:security-authority",
            ]
        );
        assert_eq!(
            claims[2].check,
            Check::CommandOutputContains {
                argv: [
                    "journalctl",
                    "--boot",
                    "--unit=atomos-node-security.service",
                    "--output=cat",
                    "--no-pager",
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: " to https://siem.example.net:6514 as ".to_owned(),
            }
        );
        assert_eq!(claims[2].origin.field, "telemetry.security.to");
        assert_eq!(
            claims[3].check,
            Check::CommandSucceeds {
                argv: [
                    "test",
                    "-s",
                    "/run/credentials/atomos-node-security.service/telemetry-client",
                ]
                .map(str::to_owned)
                .to_vec(),
            }
        );
        assert_eq!(
            claims[4].check,
            Check::FileEquals {
                path: "/etc/atomos/telemetry-security-authority.pem".to_owned(),
                content: authority.trim().to_owned(),
            }
        );
    }
}
