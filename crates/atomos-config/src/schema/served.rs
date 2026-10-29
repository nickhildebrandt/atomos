// SPDX-License-Identifier: Apache-2.0

//! What the machine runs that is reached on a port (Q-161): an app, a
//! container or a pod (Q-142). One shape for all of them,
//! so that a site, a port opened as it is and the exposure block mean one
//! thing whatever runs behind them: whether something is a site, whose
//! certificate it is served with, and which networks reach it are answered
//! here once.

use serde_saphyr::Spanned;

use super::App;
use super::apps::Certificate;
use super::containers::{Container, Pod};

/// What kind of thing it is, which decides where it is declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// An app, under `apps`.
    App,
    /// A container not in a pod, under `containers`.
    Container,
    /// A pod, under `pods`.
    Pod,
}

impl Runs {
    /// The block it is declared in, as a field is named: `apps`.
    #[must_use]
    pub fn block(self) -> &'static str {
        match self {
            Self::App => "apps",
            Self::Container => "containers",
            Self::Pod => "pods",
        }
    }
}

/// One thing the machine runs, as it is reached.
#[derive(Debug, Clone, Copy)]
pub struct Served<'a> {
    /// What kind of thing it is.
    pub runs: Runs,
    /// What it is called, and where that is written.
    pub name: &'a Spanned<String>,
    /// The port it listens on, where it has one.
    pub port: Option<&'a Spanned<u16>>,
    /// `false`: its port is opened as it is, where it has one.
    pub proxied: Option<&'a Spanned<bool>>,
    /// Whose certificate its site is served with, where that is written.
    pub certificate: Option<&'a Spanned<Certificate>>,
    /// The app whose client intermediate signs what its clients show, where
    /// they are to show something (Q-180).
    pub clients: Option<&'a Spanned<String>>,
    /// The networks that may reach it, as written.
    pub reachable_from: &'a [Spanned<String>],
}

impl Served<'_> {
    /// Whether it is a site: on a port, and not said otherwise (Q-161).
    #[must_use]
    pub fn site(&self) -> bool {
        self.port.is_some() && self.proxied.is_none_or(|proxied| proxied.value)
    }

    /// The name it is served as under `domain`.
    #[must_use]
    pub fn site_name(&self, domain: &str) -> String {
        format!("{}.{domain}", self.name.value)
    }

    /// Whose certificate it is served with, written or the internal CA's.
    #[must_use]
    pub fn certificate(&self) -> Certificate {
        self.certificate
            .map_or(Certificate::Internal, |certificate| certificate.value)
    }

    /// A field of it, as an error names one: `apps.port`. A claim names
    /// its fields in so many words, where it is derived.
    #[must_use]
    pub fn field(&self, name: &str) -> String {
        format!("{}.{name}", self.runs.block())
    }

    /// The unit that runs it: an app's and a container's own name, a pod's
    /// with `-pod`, as Podman's generator names it.
    #[must_use]
    pub fn unit(&self) -> String {
        match self.runs {
            Runs::App | Runs::Container => format!("{}.service", self.name.value),
            Runs::Pod => format!("{}-pod.service", self.name.value),
        }
    }

    /// The exposure block's list it is named in: `exposure.apps`.
    #[must_use]
    pub fn exposure_field(&self) -> String {
        format!("exposure.{}", self.runs.block())
    }
}

impl Container {
    /// The container, as it is reached: alone, for one in no pod.
    #[must_use]
    pub fn served(&self) -> Served<'_> {
        Served {
            runs: Runs::Container,
            name: &self.name,
            port: self.port.as_ref(),
            proxied: self.proxied.as_ref(),
            certificate: self.certificate.as_ref(),
            clients: self.clients.as_ref(),
            reachable_from: &self.reachable_from,
        }
    }
}

impl Pod {
    /// The pod, as it is reached.
    #[must_use]
    pub fn served(&self) -> Served<'_> {
        Served {
            runs: Runs::Pod,
            name: &self.name,
            port: self.port.as_ref(),
            proxied: self.proxied.as_ref(),
            certificate: self.certificate.as_ref(),
            clients: self.clients.as_ref(),
            reachable_from: &self.reachable_from,
        }
    }
}

impl App {
    /// The app, as it is reached.
    #[must_use]
    pub fn served(&self) -> Served<'_> {
        Served {
            runs: Runs::App,
            name: &self.name,
            port: self.port.as_ref(),
            proxied: self.proxied.as_ref(),
            certificate: self.certificate.as_ref(),
            clients: self.clients.as_ref(),
            reachable_from: &self.reachable_from,
        }
    }
}
