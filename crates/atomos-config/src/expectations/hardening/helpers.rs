// SPDX-License-Identifier: Apache-2.0

//! The layers of a helper's confinement (decision 0139), claimed of the
//! running kernel and of a unit whose program's helpers confine themselves
//! (decision 0323): each laid by a process as a helper is one.

use atomos_program_manifest::{Helpers, Network, ProgramManifest, SystemCalls};
use atomos_test_world::claim::Argv;

use super::super::{Check, Expectation, Level, Origin, refusing_a_call};

/// The two layers of a helper's confinement that only the kernel lays
/// (decision 0139), asked of the running kernel by a process as a helper is
/// one: of a user of its own that holds no capability, under
/// `no_new_privs`, in a transient unit of a name of its own for each run --
/// `atomos-testd confinement`. That
/// the kernel speaks Landlock ABI 6 or later, which a kernel built or
/// started without Landlock does not answer at all; and that such a
/// process installs a seccomp filter. Every image, desktop or not: the
/// kernel is the same, and per-app confinement (roadmap M22.3) stands on
/// the same two.
///
/// Neither can be taken from a running kernel -- Landlock is started with
/// it, seccomp built into it -- so the breaker takes the call from the
/// process the claim runs: a drop-in over the claim's units, by their
/// prefix, that answers it `EPERM`, as a kernel without the layer would leave a helper without it,
/// and taken away again: a refusal of the unit's filter, declared
/// ([`refusing_a_call`]).
pub(super) fn helper_layers() -> Vec<Expectation> {
    [
        ("landlock", "landlock_create_ruleset"),
        ("seccomp", "seccomp"),
    ]
    .into_iter()
    .map(|(layer, call)| {
        // A unit of a name of its own for each run, the shell's process
        // ID after the layer's prefix, so that no run waits on the unit of
        // the one before; the breaker's drop-in is the prefix's, which
        // systemd lays over every unit whose name begins with it.
        let prefix = format!("atomos-confinement-{layer}-");
        Expectation {
            breaker: refusing_a_call(
                &format!("{prefix}.service"),
                &format!("SystemCallFilter=~{call}\nSystemCallErrorNumber=EPERM\n"),
                call,
            ),
            id: format!("hardening:confinement/{layer}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandSucceeds {
                argv: Argv::new(
                    "sh".to_owned(),
                    vec![
                        "-c".to_owned(),
                        format!(
                            "exec systemd-run --quiet --wait --pipe --collect \
                         --unit={prefix}$$.service --property=DynamicUser=yes \
                         {testd} confinement {layer}",
                            testd = super::super::reading::TESTD,
                        ),
                    ],
                ),
            },
        }
    })
    .collect()
}

/// The program whose walls [`confined_helpers`] runs a helper under: one
/// whose helpers confine themselves ([`Helpers::Confined`]), refused the
/// groups of calls a service that holds keys is refused beside -- so that
/// `@sandbox` is seen to be allowed before what is refused, as its compiler
/// orders it -- and answering over a local socket alone. Not one that opens
/// no socket at all: systemd-run 257 takes no `RestrictAddressFamilies=none`
/// for a transient unit (measured on atomos-build14, 2026-12-23).
fn helpers_program(unit: &str) -> ProgramManifest {
    ProgramManifest {
        helpers: Helpers::Confined,
        network: Network::Unix,
        refused_calls: vec![SystemCalls::Privileged, SystemCalls::Resources],
        ..ProgramManifest::new(
            unit,
            "A helper that confines itself, under its service's walls",
        )
    }
}

/// The call a helper lays `layer` of its confinement with first, as the
/// kernel's record names it: Landlock's ruleset, or the filter.
fn first_call(layer: &str) -> &'static str {
    if layer == "landlock" {
        "landlock_create_ruleset"
    } else {
        "seccomp"
    }
}

/// A line of a unit's walls as systemd-run takes it for a transient unit:
/// as the unit file says it, but `PrivateTmp=`, whose word `disconnected`
/// systemd-run 257 takes only by the setting's D-Bus name, `PrivateTmpEx`
/// (measured on atomos-build14, 2026-12-23: "Failed to parse `PrivateTmp`").
fn as_a_property(line: &str) -> String {
    match line.strip_prefix("PrivateTmp=") {
        Some(value) => format!("--property=PrivateTmpEx={value}"),
        None => format!("--property={line}"),
    }
}

/// Every image claims that a unit whose program's helpers confine
/// themselves lets them (initstudy F-I1, decision 0323): the layers of
/// [`helper_layers`] laid by a process of a user of its own in a transient
/// unit of the walls the manifest compiler writes for such a program
/// ([`ProgramManifest::walls`]), each line said to systemd as the unit file
/// says it -- as the unit writer writes every service's -- but for the one
/// name systemd-run spells otherwise ([`as_a_property`]).
///
/// Broken by a drop-in over that unit that refuses it `@sandbox`, the one
/// group the manifest allows beside the baseline's set: the baseline alone,
/// which refuses a helper the calls it confines itself with, so that it ends
/// before its work: the call its layer begins with answered `EPERM`, as an
/// allow list answers a call of systemd's known set it does not hold, a
/// refusal of the unit's filter declared ([`refusing_a_call`]). A refusal,
/// not a reset: an empty `SystemCallFilter=` leaves a transient unit's
/// filter as its properties made it (measured on atomos-build14,
/// 2026-12-23).
pub(super) fn confined_helpers() -> Vec<Expectation> {
    ["landlock", "seccomp"]
        .into_iter()
        .map(|layer| {
            let unit = format!("atomos-helpers-{layer}");
            let walls: Vec<String> = helpers_program(&unit)
                .walls()
                .lines()
                .into_iter()
                .filter(|line| !line.starts_with('#'))
                .map(|line| as_a_property(&line))
                .collect();
            let mut argv = Argv::from([
                "systemd-run",
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                &format!("--unit={unit}.service"),
                "--property=DynamicUser=yes",
            ]);
            argv.extend(walls);
            argv.extend([
                super::super::reading::TESTD.to_owned(),
                "confinement".to_owned(),
                layer.to_owned(),
            ]);
            Expectation {
                breaker: refusing_a_call(
                    &format!("{unit}.service"),
                    &format!("SystemCallFilter=~{}\n", Helpers::SANDBOX),
                    first_call(layer),
                ),
                id: format!("hardening:confined_helpers/{layer}"),
                level: Level::Three,
                origin: Origin::defaulted("hardening"),
                check: Check::CommandSucceeds { argv },
            }
        })
        .collect()
}
