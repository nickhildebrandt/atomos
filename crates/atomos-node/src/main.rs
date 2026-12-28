// SPDX-License-Identifier: Apache-2.0

//! `atomos-node`: the agent every machine runs (Q-366). `atomos-node
//! ship-journal` ships the machine's journal, and `atomos-node
//! ship-security` its security events to the project's security receiver
//! ([`atomos_node::program`]), `atomos-node ship-metrics` the metrics of
//! atomos's own programs ([`atomos_node::sampling`]), and `atomos-node
//! serve-status` the machine's status ([`atomos_node::status`]), each as
//! its unit runs it; `atomos-node observe-isolation` observes the networks
//! the machine is a client of whose provider keeps their clients apart, as
//! its unit runs it ([`atomos_node::isolation::program`]), and `atomos-node
//! observe-overlap` the ways out a lease numbers into what a tunnel carries
//! ([`atomos_node::overlap::program`]); on a member of a site's cluster,
//! `atomos-node cluster-authorities` lays the cluster's authorities down
//! and `atomos-node cluster-join` says how k3s joins, and `atomos-node
//! cluster-founded` tells its pool's record that etcd is up
//! ([`atomos_node::cluster`]), `atomos-node cluster-pods` the addresses
//! its pods send from ([`atomos_node::pods`]), and `atomos-node
//! cluster-tasks` each pod that reaches its bound of tasks
//! ([`atomos_node::pod_tasks`]); on a seat of the sites' agreement group,
//! `atomos-node sites-member anchor` holds the member's state to its TPM
//! counter, `sites-member start` decides how its etcd starts and lays that
//! for etcd's unit, `sites-member found` is the group's founding call, and
//! `sites-member promote` and `sites-member replace` take a seat by
//! voter-set changes ([`atomos_node::sites`]). Its command line is read by
//! its tree ([`atomos_node::command_line`]): it answers `--help` and
//! `--version`, and refuses any other word with status 2.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::process::ExitCode;

use atomos_arguments::Invocation;
use atomos_cryptography::tls::revocation::Checked;
use atomos_journal::Priority;
use atomos_journal::notify::{Systemd, last_words};
use atomos_node::command_line::{COMMAND_LINE, Role, role};
use atomos_revocation::machine::Machine;

fn main() -> ExitCode {
    let identity = atomos_version::Identity::of(COMMAND_LINE.root.name);
    match atomos_output::invoked(&COMMAND_LINE, &identity) {
        ControlFlow::Continue(invocation) => run(&invocation),
        ControlFlow::Break(status) => ExitCode::from(status),
    }
}

/// Runs the role `invocation` asks for; its exit code. An invocation that
/// plays no role -- which the tree's reading never gives -- ends with the
/// usage status before anything is read.
fn run(invocation: &Invocation) -> ExitCode {
    match role(invocation) {
        None => ExitCode::from(COMMAND_LINE.usage),
        Some(Role::Ship(selection)) => match source() {
            Ok(checked) => atomos_node::program::ship(
                &atomos_node::program::Context::of_the_process(selection),
                &mut atomos_journal::Process,
                None,
                checked,
            ),
            Err(failed) => failed,
        },
        // The metrics go where the journal goes: its receiver, its
        // settings.
        Some(Role::ShipMetrics) => match source() {
            Ok(checked) => atomos_node::sampling::ship_metrics(
                &atomos_node::program::Context::of_the_process(
                    atomos_node::selection::Selection::Journal,
                ),
                &mut atomos_journal::Process,
                None,
                checked,
            ),
            Err(failed) => failed,
        },
        Some(Role::ServeStatus) => serve_status(),
        Some(Role::ObserveIsolation) => atomos_node::isolation::program::observe_isolation(
            atomos_node::isolation::program::settings_file(),
            &mut atomos_journal::Process,
            None,
        ),
        Some(Role::ObserveOverlap) => atomos_node::overlap::program::observe_overlap(
            atomos_node::overlap::program::settings_file(),
            &mut atomos_journal::Process,
            None,
        ),
        Some(Role::ClusterAuthorities) => cluster_authorities(),
        Some(Role::ClusterFounded) => cluster_founded(),
        Some(Role::ClusterJoin(told)) => match source() {
            Ok(checked) => cluster_join(&told, &checked),
            Err(failed) => failed,
        },
        Some(Role::ClusterPods(range, wait)) => cluster_pods(range, wait),
        Some(Role::ClusterTasks(group, logs)) => exit(atomos_node::pod_tasks::watched(
            &group,
            &logs,
            &mut atomos_journal::Process,
            &mut Systemd::of_the_process(),
        )),
        Some(Role::SitesAnchor) => sites_anchor(),
        Some(Role::SitesStep(words)) => sites_step(&words),
    }
}

/// The machine's status served on the socket systemd hands the agent as
/// its standard input (`atomos-node-status.socket`).
fn serve_status() -> ExitCode {
    use std::os::fd::AsFd as _;

    use atomos_node::status::{Kernel, SystemClock, readings::Places, serve};
    use atomos_syscall_process::process::Signal;
    // systemd's word to stop, `SIGTERM`, is blocked by the serving loop as
    // it is made, before any thread is started.
    ExitCode::from(serve(
        &Places::machine(),
        std::io::stdin().as_fd().try_clone_to_owned(),
        &mut atomos_journal::notify::Systemd::of_the_process(),
        Kernel::open(),
        &SystemClock,
        &mut atomos_journal::Process,
        &[Signal::TERM],
    ))
}

/// The cluster's authorities, from the credential the keyring gave the unit,
/// laid down where k3s finds them.
fn cluster_authorities() -> ExitCode {
    use atomos_node::cluster::{DATA, TOKEN, authorities};
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    exit(last_words(&mut Systemd::default(), || {
        authorities(
            std::env::var_os("CREDENTIALS_DIRECTORY").as_deref(),
            (std::path::Path::new(DATA), std::path::Path::new(TOKEN)),
            &mut atomos_journal::Process,
        )
    }))
}

/// The record of this member's pool told that k3s's etcd is up, by the
/// pools' act on its founding socket.
fn cluster_founded() -> ExitCode {
    use atomos_pools_model::datasets::things::founding::SOCKET;
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    exit(last_words(&mut Systemd::default(), || {
        atomos_node::cluster::recorded(std::path::Path::new(SOCKET), &mut atomos_journal::Process)
    }))
}

/// How k3s joins, as `told` says: written where k3s reads it.
fn cluster_join(told: &atomos_node::cluster::Told, checked: &Checked) -> ExitCode {
    use atomos_node::cluster::{Places, answers, joined};
    // Its whole work is its last words, as it ends right after: each line
    // goes by its stream, which keeps its unit (decision 0256 §1); its
    // journal alone hears the stop, which no service manager waits for.
    exit(last_words(&mut Systemd::default(), || {
        joined(
            told,
            &Places::of_a_member(),
            |servers, address| answers(servers, address, checked),
            &mut atomos_journal::Process,
        )
    }))
}

/// The machine's revocation source, made once -- for the one command of
/// this start that asks over TLS -- and renewed on a thread of its own:
/// its shippers wait on the journal's directory and a timer, and the join
/// and a seat's steps ask once, so no loop of theirs takes its events. Where it could not be
/// made: said, and the command's failure.
fn source() -> Result<Checked, ExitCode> {
    match Machine::open() {
        Ok(machine) => Ok(Checked::By(machine)),
        Err(unopened) => {
            atomos_node::program::say(
                &mut atomos_journal::Process,
                Priority::Error,
                atomos_error::said(&unopened),
            );
            Err(ExitCode::FAILURE)
        }
    }
}

/// The addresses this member's pods send from, of the pods' `range`, as
/// flannel says them within `wait`: written where the ruleset includes
/// them.
fn cluster_pods(range: atomos_node::pods::Network, wait: std::time::Duration) -> ExitCode {
    use atomos_node::pods::{FILE, SUBNET, laid};
    exit(laid(
        range,
        (std::path::Path::new(SUBNET), std::path::Path::new(FILE)),
        wait,
        &mut atomos_journal::Process,
    ))
}

/// `atomos-node sites-member anchor`: the member's etcd state held to its
/// counter in the TPM the kernel's resource manager reaches.
fn sites_anchor() -> ExitCode {
    use atomos_node::sites::{DATA, anchor};
    exit(anchor::anchored(
        atomos_tpm::anchor::OnDevice {
            device: atomos_cryptography::tpm::Device::Kernel,
            anchor: atomos_tpm::anchor::Anchor::MEMBER,
        },
        std::path::Path::new(DATA),
        &mut atomos_journal::Process,
    ))
}

/// `atomos-node sites-member start`, `found`, `promote` or `replace`, as
/// `words` say, each client judged by the machine's revocation source
/// ([`source`]): the step's status, or the usage status where the words
/// name none -- which the tree's reading never gives.
fn sites_step(words: &[String]) -> ExitCode {
    use atomos_node::sites::{self, Places};
    match source() {
        Ok(checked) => sites::step(words, Places::SEAT, &checked, &mut atomos_journal::Process)
            .map_or(ExitCode::from(COMMAND_LINE.usage), ExitCode::from),
        Err(failed) => failed,
    }
}

/// Success, or failure.
fn exit(done: bool) -> ExitCode {
    if done {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use std::process::ExitCode;

    use super::{exit, run};

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of the
    /// root, which only a hand-made invocation is. Oracle: specification
    /// (the tree's usage status; nothing read before it).
    #[test]
    fn an_invocation_of_no_role_ends_with_the_usage_status() {
        let invocation = atomos_arguments::Invocation {
            path: vec![atomos_node::command_line::COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(run(&invocation), ExitCode::from(2));
    }

    #[test]
    fn done_is_success_and_anything_else_failure() {
        assert_eq!(exit(true), ExitCode::SUCCESS);
        assert_eq!(exit(false), ExitCode::FAILURE);
    }
}
