// SPDX-License-Identifier: Apache-2.0

//! What a flood of calls costs in the build sandbox against the build
//! machine (measurement 0083): a measurement, run by hand, whose
//! numbers go into `docs/measurements/`.
//!
//! The same Perl program on the build machine, and in the sandbox on
//! Debian's root, laid from its packages as a build lays it: `lstat` of a file root owns; of a file another owns;
//! links made and given away by the thousand; and eight processes at once
//! asking about a file another owns. Since decision 0055 the kernel answers
//! every one of them in the sandbox as on the machine, under the sandbox's
//! range of subordinate ids.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox.

use std::process::ExitCode;

mod common;

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// The program measured: each line `<what> <calls> <seconds>`.
const FLOOD: &str = r#"
use strict; use warnings; use POSIX ();
# perl-base has no Time::HiRes: clock_gettime(CLOCK_MONOTONIC) itself.
sub now { my $b = "\0" x 16; syscall(228, 1, $b) == 0 or die "clock: $!"; my ($s, $n) = unpack("q q", $b); return $s + $n / 1e9; }
my ($calls, $links, $workers) = (200_000, 20_000, 8);
my $at = $ARGV[0] // "";
my @said;
sub timed { my ($what, $count, $code) = @_; my $from = now(); $code->(); push @said, sprintf("%s %d %.3f", $what, $count, now() - $from); }
open(my $f, ">", "$at/root.file") or die; close $f;
open($f, ">", "$at/theirs.file") or die; close $f;
chown 50, 50, "$at/theirs.file" or print STDERR "chown: $!\n";
timed("lstat-root", $calls, sub { lstat("$at/root.file") for 1 .. $calls });
timed("lstat-theirs", $calls, sub { lstat("$at/theirs.file") for 1 .. $calls });
mkdir "$at/links";
timed("symlink-lchown", $links, sub {
    for my $i (1 .. $links) { symlink("x", "$at/links/$i") or die; POSIX::lchown(50, 50, "$at/links/$i"); }
});
timed("lstat-links", $links, sub { lstat("$at/links/$_") for 1 .. $links });
timed("lstat-theirs-x8", $calls, sub {
    my @kids;
    for (1 .. $workers) { my $kid = fork() // die; if (!$kid) { lstat("$at/theirs.file") for 1 .. $calls / $workers; POSIX::_exit(0); } push @kids, $kid; }
    waitpid($_, 0) for @kids;
});
open(my $out, ">", "$at/flood.said") or die; print $out "$_\n" for @said; close $out;
"#;

#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = std::path::PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    measure()
}

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn measure() -> ExitCode {
    // Only by hand: a measurement is not a test, and takes a minute.
    if std::env::var_os("ATOMOS_MEASURE").is_none() {
        println!("test result: ok. 0 passed; 0 failed; set ATOMOS_MEASURE=1 to measure");
        return ExitCode::SUCCESS;
    }
    let temporary = tempfile::Builder::new()
        .prefix("atomos-flood-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let work = temporary.path();

    // On the build machine: the floor.
    let host = work.join("host");
    std::fs::create_dir_all(&host).expect("a directory");
    let ran = atomos_testkit::run::command("perl")
        .args(["-e", FLOOD, &host.display().to_string()])
        .status()
        .expect("perl on the build machine");
    // chown to another needs root on the build machine: said, not measured.
    let floor = std::fs::read_to_string(host.join("flood.said"))
        .unwrap_or_else(|_| format!("(not measured on the build machine: {ran})"));

    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        work.join("sandbox"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox of its own");
    let debian = common::debian::Debian::asked();
    let packages = |url: &str, size: u64| debian.fetch(url, size);
    let universe = atomos_engine::resolve::Universe::of(&debian.catalogue);
    // What the packages handed over are noted in: a build's, with no cache.
    let noted = atomos_engine::store::Cache::none();
    let supplies = atomos_engine::run::Supplies {
        catalogue: &debian.catalogue,
        universe: &universe,
        fetch: &packages,
        epoch: debian.epoch,
        admitted: None,
        recipes: None,
        downloads: None,
        usage: noted.usage(),
    };
    let given = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: Some(&supplies),
    };
    let mut image = common::debian::root(&given).expect("Debian's root");
    let environment = std::collections::BTreeMap::from([(
        "PATH".to_owned(),
        "/usr/sbin:/usr/bin:/sbin:/bin".to_owned(),
    )]);
    let commands = vec![vec![
        "/usr/bin/perl".to_owned(),
        "-e".to_owned(),
        FLOOD.to_owned(),
        "/tmp".to_owned(),
    ]];
    let started = std::time::Instant::now();
    let outcome = sandbox.run(&mut image, &commands, &environment);
    let took = started.elapsed();
    match outcome {
        Ok(()) => {
            let said = image
                .read("/tmp/flood.said")
                .map_or_default(|said| String::from_utf8_lossy(said).into_owned());
            println!("build machine:\n{floor}\nsandbox ({took:.1?} in all):\n{said}");
            println!("test result: ok. 1 passed; 0 failed;");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("the sandbox: {}", atomos_error::said(&error));
            println!("test result: FAILED. 0 passed; 1 failed;");
            ExitCode::FAILURE
        }
    }
}
