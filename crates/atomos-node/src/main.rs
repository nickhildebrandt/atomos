// SPDX-License-Identifier: Apache-2.0

//! `atomos-node`: the agent every machine runs (Q-366). `atomos-node
//! ship-journal` ships the machine's journal ([`atomos_node::program`]) and
//! `atomos-node ship-metrics` the metrics of atomos's own programs
//! ([`atomos_node::sampling`]) and `atomos-node serve-status` the machine's
//! status ([`atomos_node::status`]), each as its unit runs it;
//! `atomos-node observe-isolation` observes the networks the machine is a
//! client of whose provider keeps their clients apart, as its unit runs it
//! ([`atomos_node::isolation::program`]), and `atomos-node observe-overlap`
//! the ways out a lease numbers into what a tunnel carries
//! ([`atomos_node::overlap::program`]); on a member of a site's cluster,
//! `atomos-node cluster-authorities` lays the cluster's authorities down
//! and `atomos-node cluster-join` says how k3s joins
//! ([`atomos_node::cluster`]), and `atomos-node cluster-pods` the addresses
//! its pods send from ([`atomos_node::pods`]).

#![forbid(unsafe_code)]

use std::process::ExitCode;

fn main() -> ExitCode {
    let words: Vec<String> = std::env::args().skip(1).collect();
    if let Some(status) = atomos_version::answered(&words, env!("CARGO_BIN_NAME")) {
        return ExitCode::from(status);
    }
    match words.as_slice() {
        [command] if command == "ship-journal" => atomos_node::program::ship_journal(
            &atomos_node::program::Context::of_the_process(),
            &mut atomos_journal::Process,
            None,
        ),
        [command] if command == "ship-metrics" => atomos_node::sampling::ship_metrics(
            &atomos_node::program::Context::of_the_process(),
            &mut atomos_journal::Process,
            None,
        ),
        [command] if command == "observe-isolation" => {
            atomos_node::isolation::program::observe_isolation(
                atomos_node::isolation::program::settings_file(),
                &mut atomos_journal::Process,
                None,
            )
        }
        [command] if command == "observe-overlap" => {
            atomos_node::overlap::program::observe_overlap(
                atomos_node::overlap::program::settings_file(),
                &mut atomos_journal::Process,
                None,
            )
        }
        [command] if command == "serve-status" => serve_status(),
        [command] if command == "cluster-authorities" => cluster_authorities(),
        [command, range, seconds] if command == "cluster-pods" => {
            match (
                atomos_node::pods::Network::read(range),
                seconds.parse::<u64>(),
            ) {
                (Some(range), Ok(seconds)) => {
                    cluster_pods(range, std::time::Duration::from_secs(seconds))
                }
                _ => usage(),
            }
        }
        [command, rest @ ..] if command == "cluster-join" => {
            match atomos_node::cluster::told(rest) {
                Some(told) => cluster_join(&told),
                None => usage(),
            }
        }
        _ => usage(),
    }
}

/// What it is run with, said where it was run with anything else.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit that runs it on its standard streams -- its version, its usage -- never a person (CONTRIBUTING.md §6b)"
)]
fn usage() -> ExitCode {
    eprintln!(
        "usage: atomos-node ship-journal | ship-metrics | serve-status | observe-isolation | \
         observe-overlap | cluster-authorities | cluster-join \
         founder|member <address>... | cluster-pods <range> <seconds>"
    );
    ExitCode::from(2)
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
    exit(authorities(
        std::env::var_os("CREDENTIALS_DIRECTORY").as_deref(),
        (std::path::Path::new(DATA), std::path::Path::new(TOKEN)),
        &mut atomos_journal::Process,
    ))
}

/// How k3s joins, as `told` says: written where k3s reads it.
fn cluster_join(told: &atomos_node::cluster::Told) -> ExitCode {
    use atomos_node::cluster::{Places, answers, joined};
    exit(joined(
        told,
        &Places::of_a_member(),
        answers,
        &mut atomos_journal::Process,
    ))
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

    use super::exit;

    #[test]
    fn done_is_success_and_anything_else_failure() {
        assert_eq!(exit(true), ExitCode::SUCCESS);
        assert_eq!(exit(false), ExitCode::FAILURE);
    }
}
