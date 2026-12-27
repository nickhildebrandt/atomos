// SPDX-License-Identifier: Apache-2.0

//! The reaper's own loop (`atomos_ci::reaper::reaping`), beneath which a
//! driver of the test's own runs: an orphan handed to the reaper that ends
//! while the driver still runs is reaped then, not when the driver ended.
//!
//! The binary holds this one test: the reaper is the reaper of its whole
//! process's orphans for good, and waits for any child of its process,
//! which another test's children would be.

use atomos_ci::process::Program;
use atomos_ci::reaper::reaping;
use atomos_output::Output;
use atomos_syscall_process::supervision::Exit;
use atomos_testkit::timeout::Timeout;

/// The driver: `$1` looks at most, `$2` a directory of the test's own. It
/// leaves an orphan -- the job of a subshell that ended, handed to the
/// nearest reaper of its ancestors, the test's process -- which ends once
/// it reads a line from a pipe, written only after the subshell was
/// waited for: no parent of its own reaps it. The driver holds the pipe
/// open both ways itself, so that its write never waits for a reader.
/// Then it waits, `$1` looks at most, until the orphan's entry in `/proc`,
/// which a zombie keeps, is gone: reaped by the reaper while the driver
/// runs, the reaper's last sweep being only after the driver's end. It
/// ends 0 then, 3 where the orphan stayed.
const DRIVER: &str = r#"
fifo="$2/released"
mkfifo "$fifo" || exit 4
exec 3<>"$fifo"
orphan=$( (read _ <"$fifo") </dev/null >/dev/null 2>&1 & echo $! )
echo released >&3
looks=$1
while [ -e "/proc/$orphan" ]; do
    looks=$((looks - 1))
    [ "$looks" -gt 0 ] || exit 3
    sleep 0.02
done
"#;

#[test]
fn an_orphan_that_ends_while_the_driver_runs_is_reaped_at_once() {
    let directory =
        tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory of the test's own");
    // One look each 20 ms, for as long as an answer takes at most.
    let looks = Timeout::Answer.duration().as_millis() / 20;
    let driver = Program::new("/bin/sh")
        .args(["-c", DRIVER, "driver"])
        .arg(looks.to_string())
        .arg(directory.path());
    let exit = reaping(&driver, &Output::kept(false).0)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The driver's word: the orphan's entry went while it ran.
    assert_eq!(exit, Exit::Code(0));
}
