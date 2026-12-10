// SPDX-License-Identifier: Apache-2.0

//! How the build sandbox's answers hold up under a flood of calls (M15.10,
//! Q-303, sandbox-security.md R8): a measurement, run by hand, whose numbers
//! go into `docs/measurements/`.
//!
//! The same Perl program on the build machine, and in the sandbox on
//! Debian's base image: `lstat` of a file root owns, which the kernel
//! answers; of a file another owns, which the sandbox answers; links made
//! and given away by the thousand, whose owners the sandbox keeps by path;
//! and eight processes at once asking about a file another owns.
//!
//! Both halves in one binary, as the apt test: with the sentinel it is the
//! inside of a sandbox.

use std::process::ExitCode;

/// What this binary answers to when it is the inside of a sandbox.
const SENTINEL: &str = "__sandbox";

/// The program measured: each line `<what> <calls> <seconds>`.
#[cfg(feature = "network")]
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

/// What the sandbox says at `debug` of its own answering: how many calls
/// and how long its own code took over them.
#[cfg(feature = "network")]
static ANSWERED: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// A listener for the one line of the log this measurement wants.
#[cfg(feature = "network")]
struct Answered;

#[cfg(feature = "network")]
impl tracing::Subscriber for Answered {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        use std::fmt::Write as _;
        let mut message = String::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                if field.name() == "message" {
                    let _ = write!(message, "{value:?}");
                }
            },
        );
        if message.starts_with("owners answered") {
            ANSWERED.lock().expect("what was said").push(message);
        }
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = std::path::PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_modulekit::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    #[cfg(feature = "network")]
    tracing::subscriber::set_global_default(Answered).expect("the only listener");
    measure()
}

#[cfg(not(feature = "network"))]
fn measure() -> ExitCode {
    println!("test result: ok. 0 passed; 0 failed; the network feature is off");
    ExitCode::SUCCESS
}

#[cfg(feature = "network")]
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
    let ran = std::process::Command::new("perl")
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
    let mut image = atomos_engine::bootstrap::fetch(
        atomos_engine::bootstrap::BASE_IMAGE,
        &atomos_engine::store::Cache::none(),
    )
    .expect("the base image")
    .rootfs;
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
            let answered = ANSWERED.lock().expect("what was said").join("\n");
            println!("build machine:\n{floor}\nsandbox ({took:.1?} in all):\n{said}\n{answered}");
            println!("test result: ok. 1 passed; 0 failed;");
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("the sandbox: {error}");
            println!("test result: FAILED. 0 passed; 1 failed;");
            ExitCode::FAILURE
        }
    }
}
