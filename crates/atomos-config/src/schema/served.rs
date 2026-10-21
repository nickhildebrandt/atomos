// SPDX-License-Identifier: Apache-2.0

//! What the machine runs that is reached on a port (Q-161): an app, and --
//! as W10 brings them -- a container or a pod. One shape for all of them,
//! so that a site, a port opened as it is and the exposure block mean one
//! thing whatever runs behind them: whether something is a site, whose
//! certificate it is served with, and which networks reach it are answered
//! here once.

use serde_saphyr::Spanned;

use super::App;
use super::apps::Certificate;

/// What kind of thing it is, which decides where it is declared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Runs {
    /// An app, under `apps`.
    App,
}

impl Runs {
    /// The block it is declared in, as a field is named: `apps`.
    #[must_use]
    pub fn block(self) -> &'static str {
        match self {
            Self::App => "apps",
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

    /// The exposure block's list it is named in: `exposure.apps`.
    #[must_use]
    pub fn exposure_field(&self) -> String {
        format!("exposure.{}", self.runs.block())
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
            reachable_from: &self.reachable_from,
        }
    }
}
