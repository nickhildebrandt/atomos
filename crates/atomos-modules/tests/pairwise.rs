// SPDX-License-Identifier: Apache-2.0

//! The configuration's pairwise variants ([`atomos_testkit::variants`]),
//! each read as a build reads it and planned, built in process against the
//! recording sandbox and its claims derived, the same twice; each two levels
//! apart refused, with a field and what it says -- never a panic. What each
//! came to is a golden file, so that a change in what a combination does is
//! a diff somebody reads.

mod base;

use std::fmt::Write as _;

use atomos_testkit::variants;

/// What a row came to.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Refused, at this field, saying this: a declaration that is not valid
    /// on its own, or the first of two that disagree.
    Refused(String, String),
    /// Built: so many steps, so many claims, and the warnings it raised,
    /// each said to be acknowledged where it is.
    Built(usize, usize, Vec<String>),
}

impl std::fmt::Display for Outcome {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refused(field, why) => write!(formatter, "refused at {field}: {why}"),
            Self::Built(steps, claims, warned) if warned.is_empty() => {
                write!(
                    formatter,
                    "built: {steps} steps, {claims} claims, no warning"
                )
            }
            Self::Built(steps, claims, warned) => write!(
                formatter,
                "built: {steps} steps, {claims} claims, warns: {}",
                warned.join(", ")
            ),
        }
    }
}

/// `source` read, planned, built in process and its claims derived -- twice
/// for the claims, which have to be the same -- or refused.
fn tried(source: &str, cache: &atomos_engine::store::Cache) -> Result<Outcome, String> {
    let config = match atomos_config::parse("variant.yaml", source) {
        Ok(config) => config,
        Err(atomos_config::ConfigError::Invalid(invalid)) => {
            return Ok(Outcome::Refused(
                invalid.field.clone(),
                invalid.problem.clone(),
            ));
        }
        // Two declarations that disagree, refused at the first.
        Err(atomos_config::ConfigError::Contradiction(contradiction)) => {
            return Ok(Outcome::Refused(
                contradiction.primary.field.clone(),
                contradiction.problem.clone(),
            ));
        }
        // A level written as the schema does not read it: the factors' own
        // mistake, not a refusal.
        Err(other) => return Err(format!("a level the schema does not read: {other}")),
    };
    let registry = atomos_modules::registry().map_err(|error| error.to_string())?;
    let sources = base::nothing_to_read();
    let auxiliary = atomos_engine::plan::gather(
        &config,
        &registry,
        &sources,
        &atomos_modulekit::Generated::default(),
    )
    .map_err(|error| format!("what the steps read: {error}"))?;
    let plan = atomos_engine::plan::derive(&config, &registry, &auxiliary)
        .map_err(|error| format!("the plan: {error}"))?;
    let mut image = base::image();
    let sandbox = base::Recording::default();
    let fetching = atomos_engine::images::Fetching::asked(plan.pulls(), cache)
        .map_err(|(reference, error)| format!("{reference}: {error}"))?;
    let catalogue = atomos_engine::index::Catalogue::default();
    let fetch = |_: &str, _: u64| -> Result<Vec<u8>, String> { Err("no archive".to_owned()) };
    let supplies = atomos_engine::run::Supplies {
        catalogue: &catalogue,
        fetch: &fetch,
        images: Some(&fetching),
    };
    atomos_engine::run::watched(
        &plan,
        &registry,
        &mut image,
        &sources,
        (&sandbox, Some(&supplies)),
        &atomos_engine::store::Cache::none(),
        &atomos_engine::progress::Silent,
    )
    .map_err(|error| format!("the build: {}", atomos_modulekit::said(&error)))?;
    let claims = atomos_config::expectations::derive(&config);
    if claims != atomos_config::expectations::derive(&config) {
        return Err("its claims are not the same twice".to_owned());
    }
    // And what the image carries of them, which a test reads back.
    let world = atomos_config::expectations::wire::world(&config);
    atomos_config::expectations::wire::world_read(&world)
        .map_err(|why| format!("its world does not read back: {why}"))?;
    let networks = atomos_config::expectations::wire::networks(&config);
    atomos_config::expectations::wire::bindings(&networks)
        .map_err(|why| format!("its networks do not read back: {why}"))?;
    // What it warns of, as a build says it: but for what public DNS says of
    // a site of Let's Encrypt's, which no level has, and for a network's
    // port, which only a configuration bound to its machine has -- the
    // command line's binding, which a booted variant has and one built in
    // process does not.
    let raised = atomos_config::caveats::derive(&config)
        .into_iter()
        .chain(
            atomos_config::unbuilt::derive(&config)
                .into_iter()
                .map(|part| part.warning())
                .filter(|warning| warning.id() != "unbuilt-network-ports"),
        )
        .collect();
    let warned = atomos_config::warnings::said(&config, raised, true)
        .iter()
        .map(|said| match said.because {
            Some(_) => format!("{} (acknowledged)", said.warning.id()),
            None => said.warning.id().to_owned(),
        })
        .collect();
    Ok(Outcome::Built(plan.steps.len(), claims.len(), warned))
}

#[test]
fn every_variant_builds() {
    let rows = variants::rows();
    let cache_dir = std::env::temp_dir().join(format!("atomos-pairwise-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&cache_dir);
    let cache = atomos_engine::store::Cache::at(&cache_dir).expect("a usable cache");
    let image = base::kept_image(&cache, "whoami");
    let mut golden = String::new();
    let mut wrong = Vec::new();
    for variant in &rows {
        let source = variant.source.replace(variants::CONTAINER_IMAGE, &image);
        let name = source
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("name: "))
            .unwrap_or_default()
            .to_owned();
        let outcome = match std::panic::catch_unwind(|| tried(&source, &cache)) {
            Ok(Ok(outcome)) => outcome,
            Ok(Err(why)) => {
                wrong.push(format!("{name}: {why}\n{source}"));
                continue;
            }
            Err(_) => {
                wrong.push(format!("{name}: it panicked\n{source}"));
                continue;
            }
        };
        match &outcome {
            Outcome::Refused(..) => wrong.push(format!(
                "{name}: {outcome}, and no two of its levels are apart\n{source}"
            )),
            // A level that acknowledges what its row does not raise.
            Outcome::Built(.., warned)
                if warned.iter().any(|id| id == "acknowledged-but-not-raised") =>
            {
                wrong.push(format!("{name}: {outcome}\n{source}"));
            }
            Outcome::Built(..) => {}
        }
        let _ = writeln!(golden, "{name} {}\n  {outcome}", variant.levels);
    }
    let _ = std::fs::remove_dir_all(&cache_dir);
    assert!(
        wrong.is_empty(),
        "{} of {} variants did not build:\n{}",
        wrong.len(),
        rows.len(),
        wrong.join("\n\n")
    );
    base::golden_text("the pairwise variants", "pairwise/outcomes", &golden);
}

#[test]
fn every_two_levels_apart_are_refused_with_what_they_say() {
    let mut golden = String::new();
    let mut wrong = Vec::new();
    for refusal in variants::apart() {
        let source = &refusal.variant.source;
        let outcome = tried(source, &atomos_engine::store::Cache::none());
        match &outcome {
            Ok(Outcome::Refused(_, why)) if why.contains(refusal.says) => {}
            _ => wrong.push(format!(
                "{}: {outcome:?}, not refused saying {:?}\n{source}",
                refusal.pair, refusal.says
            )),
        }
        if let Ok(outcome) = outcome {
            let _ = writeln!(
                golden,
                "{}\n  {outcome}\n  in {}",
                refusal.pair, refusal.variant.levels
            );
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n\n"));
    base::golden_text("the levels apart", "pairwise/apart", &golden);
}
