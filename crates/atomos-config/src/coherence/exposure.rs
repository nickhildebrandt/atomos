// SPDX-License-Identifier: Apache-2.0

//! The exposure block against the rest of the file (Q-132): each name a
//! service of this machine's, reached on a port, from a public network the
//! machine has.

use super::Anchor;
use crate::error::{ConfigError, Contradiction};
use crate::schema::{Config, at as location};

/// Every check about the exposure block.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(exposure) = &config.exposure else {
        return Ok(());
    };
    for named in &exposure.value.services.value {
        let Some(service) = config
            .services
            .iter()
            .find(|service| service.name.value == named.value)
        else {
            let declared: Vec<&str> = config
                .services
                .iter()
                .map(|service| service.name.value.as_str())
                .collect();
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "the internet is to reach {:?}, which is no service",
                    named.value
                ),
                primary: Anchor {
                    location: location(named),
                    field: "exposure.services".to_owned(),
                    note: format!("names {:?}", named.value),
                },
                related: Vec::new(),
                remedy: if declared.is_empty() {
                    "no services are declared at all; declare it under `services`".to_owned()
                } else {
                    format!("the declared services are: {}", declared.join(", "))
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
                    field: "exposure.services".to_owned(),
                    note: "exposes it".to_owned(),
                },
                related: vec![Anchor {
                    location: location(&service.name),
                    field: "services.name".to_owned(),
                    note: "has no `port`".to_owned(),
                }],
                remedy: "write the port it listens on: a site is served from it on 443, and a \
                         port opened as it is is that port"
                    .to_owned(),
            }
            .at());
        }
    }
    if config.public_network().is_none() {
        return Err(Contradiction {
            path: path.to_owned(),
            problem: "the internet is to reach services, and no network is the public one"
                .to_owned(),
            primary: Anchor {
                location: location(&exposure.value.services),
                field: "exposure.services".to_owned(),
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
