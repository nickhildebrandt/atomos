// SPDX-License-Identifier: Apache-2.0

//! The settings of Grafana's that close what a dashboard file cannot be
//! trusted to (decision 0278 section 7; grafana-dashboards §4.3): HTML
//! sanitised, and a content security policy that lets a page load no
//! outside image, frame or connection.
//!
//! The rest of Grafana's settings -- its login, its stores, anonymous
//! access off -- are the plane's rendering's (roadmap M7.6); this is the
//! part people's dashboards depend on, as typed values with one writer of
//! Grafana's `ini` syntax, so that the rendering takes it whole.

/// One directive of the content security policy, and its sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Directive {
    /// Its name, `img-src`.
    pub name: &'static str,
    /// Its sources, as the policy writes them.
    pub sources: &'static str,
}

/// The policy: Grafana's own default (its `defaults.ini`) with what
/// decision 0278 section 7 closes -- images from Grafana and `data:`
/// alone, no frame, connections to Grafana alone (its live updates
/// included, which `'self'` admits over WebSocket) -- and Grafana's
/// `$NONCE`, which it fills per page.
pub const POLICY: &[Directive] = &[
    Directive {
        name: "script-src",
        sources: "'self' 'unsafe-eval' 'unsafe-inline' 'strict-dynamic' $NONCE",
    },
    Directive {
        name: "object-src",
        sources: "'none'",
    },
    Directive {
        name: "font-src",
        sources: "'self'",
    },
    Directive {
        name: "style-src",
        sources: "'self' 'unsafe-inline' blob:",
    },
    Directive {
        name: "img-src",
        sources: "'self' data:",
    },
    Directive {
        name: "base-uri",
        sources: "'self'",
    },
    Directive {
        name: "connect-src",
        sources: "'self'",
    },
    Directive {
        name: "frame-src",
        sources: "'none'",
    },
    Directive {
        name: "manifest-src",
        sources: "'self'",
    },
    Directive {
        name: "media-src",
        sources: "'none'",
    },
    Directive {
        name: "form-action",
        sources: "'self'",
    },
];

/// Grafana's `[security]` section as far as people's dashboards depend on
/// it, in Grafana's `ini` syntax: HTML sanitised
/// (`disable_sanitize_html = false`, written, not assumed) and
/// [`POLICY`] enforced.
#[must_use]
pub fn security() -> String {
    let policy = POLICY.iter().fold(String::new(), |mut policy, directive| {
        policy.push_str(directive.name);
        policy.push(' ');
        policy.push_str(directive.sources);
        policy.push(';');
        policy
    });
    format!(
        "[security]\ndisable_sanitize_html = false\ncontent_security_policy = true\n\
         content_security_policy_template = \"\"\"{policy}\"\"\"\n"
    )
}

#[cfg(test)]
mod tests {
    use super::{POLICY, security};

    /// Verifies: REQ-APPOBS-6. Technique: partition. Oracle: specification.
    /// The directives decision 0278 names. Section 7: `img-src 'self' data:`, `frame-src 'none'`,
    /// `connect-src 'self'`, HTML sanitising on.
    #[test]
    fn the_policy_admits_no_outside_image_frame_or_connection() {
        let section = security();
        assert!(section.starts_with("[security]\n"));
        assert!(section.contains("\ndisable_sanitize_html = false\n"));
        assert!(section.contains("\ncontent_security_policy = true\n"));
        for (name, sources) in [
            ("img-src", "'self' data:"),
            ("frame-src", "'none'"),
            ("connect-src", "'self'"),
        ] {
            let directive = POLICY.iter().find(|directive| directive.name == name);
            assert_eq!(directive.map(|directive| directive.sources), Some(sources));
            assert!(section.contains(&format!("{name} {sources};")), "{section}");
        }
    }
}
