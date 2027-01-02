// SPDX-License-Identifier: Apache-2.0

//! The template engine's work on three templates atomos renders, for the
//! bench to count (roadmap M0.166, measurement 0517): the firewall's
//! ruleset, NetworkManager's settings and the website's start page inside
//! its layout, each compiled and rendered as its caller does -- a new
//! environment, the template compiled from its text, rendered into bytes --
//! a number of times over.
//!
//! The inputs are pinned in `data/engine/`, copies of the templates and of
//! the start page's context as measurement 0517 took them, so that only a
//! change of the engine moves what the bench counts, and never a change of
//! the ruleset, the settings or the site. The bench (`cargo xtask budget
//! verify engine-instructions-<template>`, and every template in its stage)
//! runs the release's own build of this program under
//! Valgrind's callgrind, at twice the renders and at once, and holds the
//! difference, the instructions of one render, to its row of
//! `ci/budgets.tsv` (`atomos_ci::bench::instructions`).

use atomos_jinja::{Environment, Value};

/// The firewall's ruleset template, its 24 slots filled by [`ruleset`].
const FIREWALL: &str = include_str!("../data/engine/firewall.tmpl");
/// NetworkManager's settings template.
const NETWORKMANAGER: &str = include_str!("../data/engine/networkmanager.tmpl");
/// The website's start page.
const INDEX: &str = include_str!("../data/engine/index.html");
/// The website's layout, the start page rendered into it as `body`.
const LAYOUT: &str = include_str!("../data/engine/layout.html");
/// The start page's context, as the site's build gave it, in JSON.
const CONTEXT: &str = include_str!("../data/engine/index.json");

/// A template the bench counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Template {
    /// The firewall's ruleset, every slot a three-line rule text.
    Firewall,
    /// NetworkManager's settings, for a machine with wireless and two
    /// interfaces written.
    Networkmanager,
    /// The website's start page, then the layout around it, both escaped
    /// as HTML.
    SitePage,
}

impl Template {
    /// The template `name` names, as the tree's `--template` chooses it
    /// (`atomos_task_grammar::manual::TEMPLATE_NAMES`, in this order).
    pub(crate) fn named(name: &str) -> Option<Self> {
        match name {
            "firewall" => Some(Self::Firewall),
            "networkmanager" => Some(Self::Networkmanager),
            "site-page" => Some(Self::SitePage),
            _ => None,
        }
    }
}

atomos_error::error! {
    /// Why rendering failed.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// The pinned context is no JSON.
        #[error("the start page's pinned context is no JSON")]
        Context(#[source] atomos_json::Error),
        /// A template refused to compile or to render.
        #[error("{template} could not be rendered")]
        Template {
            /// The template's name.
            template: &'static str,
            /// What the engine said.
            #[source]
            source: atomos_jinja::Error,
        },
    }
}

/// `template` compiled and rendered `times` times, each from its source:
/// the bytes the last rendering made, none where `times` is nought.
///
/// # Errors
///
/// [`Error`]: the pinned context unread, or a template the engine refused.
pub(crate) fn rendered(template: Template, times: u32) -> Result<usize, Error> {
    let mut made = 0;
    match template {
        Template::Firewall => {
            let context = ruleset(FIREWALL);
            for _ in 0..times {
                made = compiled("/etc/nftables.conf", FIREWALL, false, context.clone())?.len();
            }
        }
        Template::Networkmanager => {
            let context: Value = [
                ("resolver_is_ours", Value::from(false)),
                ("wireless", Value::from(true)),
                (
                    "written",
                    Value::from("interface-name:lan0,interface-name:wan0"),
                ),
            ]
            .into_iter()
            .collect();
            for _ in 0..times {
                made = compiled(
                    "networkmanager.conf",
                    NETWORKMANAGER,
                    false,
                    context.clone(),
                )?
                .len();
            }
        }
        Template::SitePage => {
            let pairs = page(CONTEXT)?;
            let context: Value = pairs.iter().cloned().collect();
            for _ in 0..times {
                let body = compiled("index.html", INDEX, true, context.clone())?;
                let with_body: Value = pairs
                    .iter()
                    .cloned()
                    .chain([(Value::from("body"), Value::from(body))])
                    .collect();
                made = compiled("layout.html", LAYOUT, true, with_body)?.len();
            }
        }
    }
    Ok(made)
}

/// The template `source`, named `name`, compiled and rendered with
/// `context`, escaped as HTML where `html`, as its caller renders it.
fn compiled(name: &'static str, source: &str, html: bool, context: Value) -> Result<String, Error> {
    let refused = |source| Error::Template {
        template: name,
        source,
    };
    let mut environment = Environment::new();
    if html {
        environment.set_html_escaped();
    }
    let template = environment
        .template_from_named_str(name, source)
        .map_err(refused)?;
    let mut out = Vec::new();
    template
        .render_to_write(context, &mut out)
        .map_err(refused)?;
    Ok(String::from_utf8_lossy(&out).into_owned())
}

/// The ruleset's context: each slot `{{ name }}` of `template` filled with
/// a three-line rule text that names it.
fn ruleset(template: &str) -> Value {
    template
        .split("{{ ")
        .skip(1)
        .filter_map(|after| after.split_once(" }}"))
        .map(|(name, _)| {
            let text = format!(
                "\t\t# {name}\n\t\tiifname \"lan0\" tcp dport {{ 22, 443 }} ct state new \
                 accept\n\t\tiifname \"lan0\" udp dport 53 accept\n"
            );
            (Value::from(name), Value::from(text))
        })
        .collect()
}

/// The start page's context, `json` read: its names and values, in order.
///
/// # Errors
///
/// [`Error::Context`]: `json` is no JSON object.
fn page(json: &str) -> Result<Vec<(Value, Value)>, Error> {
    let read: atomos_json::Map<String, atomos_json::Value> =
        atomos_json::from_str(json).map_err(Error::Context)?;
    Ok(read
        .iter()
        .map(|(name, value)| (Value::from(name.as_str()), engine_value(value)))
        .collect())
}

/// `json` as the engine's value: null as none, a whole number as an
/// integer, any other as a float.
fn engine_value(json: &atomos_json::Value) -> Value {
    match json {
        atomos_json::Value::Null => Value::from(()),
        atomos_json::Value::Bool(truth) => Value::from(*truth),
        atomos_json::Value::Number(number) => number.as_i64().map_or_else(
            || Value::from(number.as_f64().unwrap_or_default()),
            Value::from,
        ),
        atomos_json::Value::String(text) => Value::from(text.as_str()),
        atomos_json::Value::Array(items) => items.iter().map(engine_value).collect(),
        atomos_json::Value::Object(map) => map
            .iter()
            .map(|(name, value)| (name.as_str(), engine_value(value)))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_jinja::Value;

    use super::{Error, Template, compiled, engine_value, page, rendered, ruleset};

    /// Each pinned template renders, the same bytes each time, and the
    /// count of renders asked is what is done: none renders nothing.
    #[test]
    fn every_pinned_template_renders_as_its_caller_renders_it() {
        for (template, least) in [
            (Template::Firewall, 4_000),
            (Template::Networkmanager, 2_000),
            (Template::SitePage, 80_000),
        ] {
            let once = rendered(template, 1).expect("rendered");
            assert!(once > least, "{template:?}: {once} bytes");
            assert_eq!(rendered(template, 2).expect("rendered"), once);
            assert_eq!(rendered(template, 0).expect("rendered"), 0);
        }
    }

    /// Every slot of the ruleset is filled, by its name.
    #[test]
    fn the_ruleset_s_slots_are_filled_by_name() {
        let context = ruleset("a {{ sets }} b {{ objects }} {{ unclosed");
        assert_eq!(
            context
                .get_item(&Value::from("sets"))
                .expect("sets")
                .to_string(),
            "\t\t# sets\n\t\tiifname \"lan0\" tcp dport { 22, 443 } ct state new accept\n\t\t\
             iifname \"lan0\" udp dport 53 accept\n"
        );
        assert!(
            !context
                .get_item(&Value::from("objects"))
                .expect("read")
                .is_undefined()
        );
        assert!(
            context
                .get_item(&Value::from("unclosed"))
                .expect("read")
                .is_undefined()
        );
    }

    /// JSON reads as the engine's values, each kind of it.
    #[test]
    fn json_reads_as_the_engine_s_values() {
        let read = atomos_json::from_str(
            r#"{"none": null, "yes": true, "whole": 3, "part": 0.5, "big": 18446744073709551615,
                "text": "t", "list": [1, "a"], "table": {"k": "v"}}"#,
        )
        .expect("json");
        let value = engine_value(&read);
        let at = |name: &str| value.get_item(&Value::from(name)).expect("read");
        assert_eq!(at("none").kind(), atomos_jinja::ValueKind::None);
        assert!(at("yes").is_true());
        assert_eq!(at("whole"), Value::from(3));
        assert_eq!(at("part"), Value::from(0.5));
        assert_eq!(at("big"), Value::from(2_f64.powi(64)));
        assert_eq!(at("text"), Value::from("t"));
        assert_eq!(at("list").to_string(), "[1, 'a']");
        assert_eq!(at("table").to_string(), "{'k': 'v'}");
    }

    /// A context that is no JSON object, and a template the engine
    /// refuses, are said as such.
    #[test]
    fn what_cannot_be_read_or_rendered_is_refused() {
        assert!(matches!(page("[1]"), Err(Error::Context(_))));
        let refused =
            compiled("broken.html", "{{ x", true, Value::from(())).expect_err("an unclosed tag");
        assert!(matches!(
            refused,
            Error::Template {
                template: "broken.html",
                ..
            }
        ));
        assert!(
            atomos_error::said(&refused).starts_with("broken.html could not be rendered"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
