// SPDX-License-Identifier: Apache-2.0

//! The exposure block against the rest of the file (Q-132): each name an
//! app, a container or a pod of this machine's, of the kind its list says,
//! reached on a port, from a public network the machine has.

use super::Anchor;
use crate::error::{ConfigError, Contradiction};
use crate::schema::{Config, at as location};

/// Every check about the exposure block.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(exposure) = &config.exposure else {
        return Ok(());
    };
    let served = config.served();
    let written = exposure.value.written();
    for (runs, names) in &written {
        let field = format!("exposure.{}", runs.block());
        let of_its_kind: Vec<_> = served.iter().filter(|one| one.runs == *runs).collect();
        for named in &names.value {
            let Some(service) = of_its_kind
                .iter()
                .find(|service| service.name.value == named.value)
            else {
                let declared: Vec<&str> = of_its_kind
                    .iter()
                    .map(|service| service.name.value.as_str())
                    .collect();
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "the internet is to reach {:?}, which is none of the {} this machine runs",
                        named.value,
                        runs.block()
                    ),
                    primary: Anchor {
                        location: location(named),
                        field,
                        note: format!("names {:?}", named.value),
                    },
                    related: Vec::new(),
                    remedy: if declared.is_empty() {
                        format!(
                            "none are declared at all; declare it under `{}`",
                            runs.block()
                        )
                    } else {
                        format!("the declared {} are: {}", runs.block(), declared.join(", "))
                    },
                }
                .at());
            };
            if service.port.is_none() {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "the internet is to reach {:?}, which listens on no port",
                        named.value
                    ),
                    primary: Anchor {
                        location: location(named),
                        field,
                        note: "exposes it".to_owned(),
                    },
                    related: vec![Anchor {
                        location: location(service.name),
                        field: service.field("name"),
                        note: "has no `port`".to_owned(),
                    }],
                    remedy: "write the port it listens on: a site is served from it on 443, and a \
                             port opened as it is is that port"
                        .to_owned(),
                }
                .at());
            }
        }
    }
    if let Some((runs, names)) = written
        .first()
        .filter(|_| config.public_network().is_none())
    {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "the internet is to reach what this machine runs, and no network is the \
                      public one"
                .to_owned(),
            primary: Anchor {
                location: location(*names),
                field: format!("exposure.{}", runs.block()),
                note: "reached from the public network".to_owned(),
            },
            related: Vec::new(),
            remedy: "mark the network the public address comes from `public: true`, or take the \
                     block out"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}
