// SPDX-License-Identifier: Apache-2.0

//! The layers of a helper's confinement (decision 0139), claimed of the
//! running kernel and of a unit whose program's helpers confine themselves
//! (decision 0323): each laid by a process as a helper is one.

use atomos_program_manifest::{Helpers, Network, ProgramManifest, SystemCalls};
use atomos_test_world::claim::Argv;

use super::super::{Check, Expectation, Level, Origin, a_filter_s_end, refusing_a_call};

/// The two layers of a helper's confinement that only the kernel lays
/// (decision 0139), asked of the running kernel by a process as a helper is
/// one: of a user of its own that holds no capability, under
/// `no_new_privs`, in a transient unit of a name of its own for each run --
/// `atomos-testd confinement`. That the kernel speaks Landlock ABI 6 or
/// later, which a kernel built or started without Landlock does not answer
/// at all, and refuses a directory to a child under the domain a helper
/// lays; and that a child under a helper's filter -- laid by
/// atomos-confinement's own functions, `mmap` on its list -- is ended by
/// `SIGSYS` at a call off its list and at a file mapped to be run, while
/// new memory mapped to be read and written runs (decision 0139 as amended
/// 2026-12-30, REQ-PERM-293). Memory made runnable after it was mapped
/// (`mprotect`) is refused by the same filter but not yet asked here,
/// until the owner grants `mprotect(2)` its place (mpr-1). The two ends
/// the seccomp question makes of its child are refusals the kernel
/// records, and the claim declares them ([`provoked`]). Every image,
/// desktop or not: the kernel is the same, and per-app confinement
/// (roadmap M22.3) stands on the same two.
///
/// Neither can be taken from a running kernel -- Landlock is started with
/// it, seccomp built into it -- so the breaker takes the call from the
/// process the claim runs: a drop-in over the claim's units, by their
/// prefix, that answers it `EPERM`, as a kernel without the layer would leave a helper without it,
/// and taken away again: a refusal of the unit's filter, declared
/// ([`refusing_a_call`]).
pub(super) fn helper_layers() -> Vec<Expectation> {
    ["landlock", "seccomp"]
        .into_iter()
        .map(|layer| {
            // The first call of the layer alone: one of its own, as the
            // helper's single call of the layer meets it first.
            let call = layer_calls(layer).0;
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
                check: provoked(
                    layer,
                    Check::CommandSucceeds {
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
                ),
            }
        })
        .collect()
}

/// `claim`, `atomos-testd confinement <layer>` asked, with the refusals
/// its question of `layer` provokes on purpose declared around it
/// ([`Check::Provoking`]), so that `hardening:nothing_refused` counts them
/// for nothing: the seccomp question's child is ended by its filter at a
/// call off its list, `gettid`, and at its program mapped to be run,
/// `mmap` -- two ends the kernel records, whatever the filter asked.
/// Landlock's question declares none: the image's kernel, Debian's 6.12,
/// records no refusal of Landlock's.
fn provoked(layer: &str, claim: Check) -> Check {
    let ended_at: &[&str] = if layer == "seccomp" {
        &["gettid", "mmap"]
    } else {
        &[]
    };
    ended_at.iter().fold(claim, |claim, call| Check::Provoking {
        provoked: a_filter_s_end(call),
        claim: Box::new(claim),
    })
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

/// The calls a helper lays `layer` of its confinement by, as the kernel's
/// record names them: the one it makes first, and the others after it --
/// Landlock's three, or the filter's one. The one table both claim
/// families read: a breaker of a layer refuses these alone and declares
/// the first, so that the call it declares is the one refused in whatever
/// order the helper lays its layers -- since 9aaeba15847 the filter's layer
/// lays Landlock before its filter, and a breaker that refused both stopped
/// it at Landlock.
fn layer_calls(layer: &str) -> (&'static str, &'static [&'static str]) {
    if layer == "landlock" {
        (
            "landlock_create_ruleset",
            &["landlock_add_rule", "landlock_restrict_self"],
        )
    } else {
        ("seccomp", &[])
    }
}

/// The calls of [`layer_calls`] as a filter's line refuses them: the first
/// and the others, each once, separated by a space.
fn refused_calls(layer: &str) -> String {
    let (first, others) = layer_calls(layer);
    std::iter::once(first)
        .chain(others.iter().copied())
        .collect::<Vec<_>>()
        .join(" ")
}

/// A line of a unit's walls as systemd-run takes it for a transient unit:
/// as the unit file says it, but `PrivateTmp=`, whose word `disconnected`
/// systemd-run 257 takes only by the setting's D-Bus name, `PrivateTmpEx`
/// (measured on atomos-build14, 2026-12-23: "Failed to parse `PrivateTmp`").
pub(super) fn as_a_property(line: &str) -> String {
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
/// Broken by a drop-in over that unit that refuses it the calls of its
/// layer alone ([`layer_calls`]), of `@sandbox`, the one group the manifest
/// allows beside the baseline's set, so that it ends before its work: the
/// call its layer begins with answered `EPERM`, as an allow list answers a
/// call of systemd's known set it does not hold, a refusal of the unit's
/// filter declared ([`refusing_a_call`]) -- whatever other layer the
/// helper lays before it. A refusal,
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
                    &format!("SystemCallFilter=~{}\n", refused_calls(layer)),
                    layer_calls(layer).0,
                ),
                id: format!("hardening:confined_helpers/{layer}"),
                level: Level::Three,
                origin: Origin::defaulted("hardening"),
                check: provoked(layer, Check::CommandSucceeds { argv }),
            }
        })
        .collect()
}
