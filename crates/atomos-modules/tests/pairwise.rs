// SPDX-License-Identifier: Apache-2.0

//! The configuration's pairwise variants ([`atomos_testkit::variants`]),
//! each read as a build reads it and planned, built in process against the
//! recording sandbox -- every check of the boot's assessment it makes with
//! the drop-in its module declares -- and its claims derived, the same
//! twice, and every unit that holds a protection kept on by its drop-in;
//! each two levels apart refused, with a field and what it says -- never a
//! panic. What each came to is a golden file, so that a change in what a
//! combination does is a diff somebody reads.

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_testkit::variants;

/// What a row came to.
#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    /// Refused, at this field, saying this: a declaration that is not valid
    /// on its own, or the first of two that disagree.
    Refused(String, String),
    /// Built: so many steps, so many claims, and the warnings it raised,
    /// each said to be acknowledged where it is, or to hold the build.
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

/// `variant` read as its project, planned, built in process and its
/// claims derived -- twice for the claims, which have to be the same -- or
/// refused.
fn tried(variant: &variants::Variant) -> Result<Outcome, String> {
    let config = match common::projects::variant(variant) {
        Ok(config) => config,
        Err(atomos_config::error::Error::Invalid(invalid)) => {
            return Ok(Outcome::Refused(
                invalid.field.clone(),
                invalid.problem.clone(),
            ));
        }
        // Two declarations that disagree, refused at the first.
        Err(atomos_config::error::Error::Contradiction(contradiction)) => {
            return Ok(Outcome::Refused(
                contradiction.primary.field.clone(),
                contradiction.problem.clone(),
            ));
        }
        // A level written as the schema does not read it: the factors' own
        // mistake, not a refusal.
        Err(other) => {
            return Err(format!(
                "a level the schema does not read: {}",
                atomos_error::said(&other)
            ));
        }
    };
    let config = atomos_config::expectations::Claimed::new(config);
    let registry = atomos_modules::registry().map_err(|error| atomos_error::said(&error))?;
    let sources = common::nothing_to_read();
    let nothing = atomos_modulekit::material::Generated::default();
    let proofs = atomos_modulekit::proofs::Kept::new();
    let asking = atomos_modulekit::module::Asking::new(&config, &proofs);
    let (asked, auxiliary) = atomos_engine::plan::Answers::of(&asking, &registry, &nothing)
        .and_then(|asked| asked.gather(&sources).map(|auxiliary| (asked, auxiliary)))
        .map_err(|error| format!("what the steps read: {}", atomos_error::said(&error)))?;
    let plan = asked
        .derive(&registry, &auxiliary)
        .map_err(|error| format!("the plan: {}", atomos_error::said(&error)))?;
    let mut image = common::image();
    let sandbox = common::sandboxes::Recording::default();
    atomos_engine::run::watched(
        &plan,
        &registry,
        &mut image,
        &sources,
        (&sandbox, None),
        (
            &atomos_engine::store::Cache::none(),
            &atomos_engine::accounting::Accounting::of_the_clock_alone(
                "a test that reads no step's cost",
            ),
        ),
        &atomos_engine::progress::Silent,
    )
    .map_err(|error| format!("the build: {}", atomos_error::said(&error)))?;
    // What the image's audit asks of the units the modules wrote, before an
    // image: a state directory the state model does not know refused every
    // kiosk variant in stage 3 (decision 0094).
    atomos_engine::audit::every_state_is_classified(&image)
        .map_err(|error| format!("the state model: {}", atomos_error::said(&error)))?;
    checks_as_declared(&image, &config)?;
    let claims = atomos_config::expectations::derive(&config);
    if claims != atomos_config::expectations::derive(&config) {
        return Err("its claims are not the same twice".to_owned());
    }
    // The units the image keeps on while it runs, each by its drop-in, are
    // the units the configuration derives as holding a protection, and no
    // other (decision 0086 as amended 2026-12-24): a unit the derivation
    // names that its module does not keep on, or one kept on that it does
    // not name, is a protection the claims and the image disagree on.
    let kept: BTreeSet<&str> = image
        .entries()
        .keys()
        .filter_map(|path| {
            path.trim_start_matches('/')
                .strip_prefix("etc/systemd/system/")?
                .strip_suffix(".d/10-atomos-kept-on.conf")
        })
        .collect();
    let held = atomos_config::protection::held(&config);
    let holding: BTreeSet<&str> = held.iter().map(|held| held.unit.as_str()).collect();
    if kept != holding {
        return Err(format!(
            "the units kept on, {kept:?}, are not those that hold a protection, {holding:?}"
        ));
    }
    // And what the image carries of them, which a test reads back.
    let world = atomos_config::expectations::wire::world(&config);
    atomos_config::expectations::wire::world_read(&world)
        .map_err(|why| format!("its world does not read back: {why}"))?;
    let networks = atomos_config::expectations::wire::networks(&config)
        .map_err(|why| format!("its networks are not written: {}", atomos_error::said(&why)))?;
    atomos_config::expectations::wire::bindings(&networks)
        .map_err(|why| format!("its networks do not read back: {why}"))?;
    // What it warns of, as a build says it: but for a network's port, which
    // only a configuration bound to its machine has -- the
    // command line's binding, which a booted variant has and one built in
    // process does not. A held finding nothing acknowledges is said to hold
    // the build, which `atomos build` stops at (decision 0154); in process
    // it is built all the same, for what the modules make of it.
    let raised = atomos_config::warnings::of_the_configuration(&config)
        .into_iter()
        .filter(|warning| warning.entry != &atomos_config::warnings::UNBUILT_NETWORK_SOCKETS)
        .collect();
    let warned = atomos_config::warnings::said(
        &config,
        raised,
        Some(atomos_catalogue::Known::Configuration),
    )
    .iter()
    .map(|said| match said.because {
        Some(_) => format!("{} (acknowledged)", said.warning.id()),
        None if atomos_config::warnings::stops(said) => {
            format!("{} (holds)", said.warning.id())
        }
        None => said.warning.id().to_owned(),
    })
    .collect();
    Ok(Outcome::Built(plan.steps.len(), claims.len(), warned))
}

/// That every check of the boot's assessment in `image` -- each unit
/// `boot-complete.target` requires -- has exactly the drop-in its module
/// declares: ordered before the target, starting the fallback where
/// `config`'s versions are signed, and after what it reads -- the TPM, for
/// the minimum's read -- and nothing that restarts it (Q-383; decision 0078
/// as amended 2026-12-23). The oracle is this table, written from what each
/// check does, not from the code that writes the drop-ins: a check it does
/// not know is said, for whoever adds one to say what it needs. Every
/// machine has one at least, its firewall's (§12): an image with none is
/// said too, so that the oracle never passes with nothing to judge.
fn checks_as_declared(
    image: &atomos_modulekit::rootfs::Rootfs,
    config: &atomos_config::schema::Config,
) -> Result<(), String> {
    const REQUIRED: &str = "etc/systemd/system/boot-complete.target.requires/";
    let falls_back = if config.published.is_some() {
        "OnFailure=atomos-update-fallback.service\n"
    } else {
        ""
    };
    let mut judged = 0;
    for path in image.entries().keys() {
        let Some(unit) = path.strip_prefix(REQUIRED) else {
            continue;
        };
        judged += 1;
        let after = match unit {
            "atomos-update-floor.service" => {
                "Wants=tpm2.target dev-tpmrm0.device\nAfter=tpm2.target dev-tpmrm0.device\n"
            }
            "systemd-boot-check-no-failures.service"
            | "atomos-time.service"
            | "nftables.service"
            | "NetworkManager.service"
            | "unbound.service"
            | "ssh.service"
            | "atomos-ingress.service"
            | "atomos-ingress-assessment.service" => "",
            other => {
                return Err(format!(
                    "{other}, a check of the boot's assessment this oracle does not know: \
                     say what it needs before it starts"
                ));
            }
        };
        let dropped = format!("/etc/systemd/system/{unit}.d/10-atomos-boot-check.conf");
        let text = image
            .read(&dropped)
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
            .ok_or_else(|| format!("{unit} is a check without its drop-in"))?;
        // Past the two lines that say who wrote it.
        let body = text.splitn(3, '\n').nth(2).unwrap_or_default();
        let expected = format!("[Unit]\nBefore=boot-complete.target\n{falls_back}{after}");
        if body != expected {
            return Err(format!(
                "{unit}'s drop-in is not its check's:\n{body}\n--- expected ---\n{expected}"
            ));
        }
    }
    if judged == 0 {
        return Err("no check of the boot's assessment, not even the firewall's".to_owned());
    }
    Ok(())
}

/// `variant` as it is written: its project's file, then its machine's.
fn as_written(variant: &variants::Variant) -> String {
    format!(
        "{}:\n{}{}:\n{}",
        atomos_config::project::FILE,
        variant.project,
        variant.file(),
        variant.machine
    )
}

#[test]
fn every_variant_builds() {
    let rows = variants::rows();
    let mut golden = String::new();
    let mut wrong = Vec::new();
    for variant in &rows {
        let name = &variant.name;
        let source = as_written(variant);
        let outcome = match std::panic::catch_unwind(|| tried(variant)) {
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
    assert!(
        wrong.is_empty(),
        "{} of {} variants did not build:\n{}",
        wrong.len(),
        rows.len(),
        wrong.join("\n\n")
    );
    common::golden_text("pairwise/outcomes", &golden);
}

#[test]
fn every_two_levels_apart_are_refused_with_what_they_say() {
    let mut golden = String::new();
    let mut wrong = Vec::new();
    for refusal in variants::apart() {
        let source = as_written(&refusal.variant);
        let outcome = tried(&refusal.variant);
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
    common::golden_text("pairwise/apart", &golden);
}
