// SPDX-License-Identifier: Apache-2.0

//! The stopped runs' process: the commands it is told on its standard
//! input answered by runs of its frame, a line each on its standard output
//! ([`Said`]).

use std::collections::BTreeSet;
use std::io::{BufRead, Write};
use std::time::{Duration, Instant};

use super::{COMMAND, MANY, ONES, STOPPED, Said};

/// How long a round of runs of one lasts, by the process's own clock: the
/// daemon asks for rounds until enough of its stops fell into them.
pub(crate) const ONES_FOR: Duration = Duration::from_millis(250);

/// The frame the process is to run, from its arguments: the frame in
/// hexadecimal.
///
/// # Errors
///
/// How the command is called, where they are not that.
pub(crate) fn told(arguments: &[String]) -> Result<Vec<u8>, String> {
    match arguments {
        [frame] => atomos_hexadecimal::decode::<Vec<u8>>(frame)
            .map_err(|error| format!("{frame}: {}", atomos_error::said(&error))),
        _ => Err(format!("{COMMAND} <the frame, in hexadecimal>")),
    }
}

/// An instance of the program, as the process runs it.
pub(crate) trait Runs {
    /// `frame` run `repeat` times: its verdict, and how often the kernel
    /// cut the run short.
    ///
    /// # Errors
    ///
    /// Why the kernel did not run it.
    fn run(&mut self, frame: &[u8], repeat: u32) -> Result<(u32, u32), String>;
}

/// Each command read from `commands` answered on `out`, by runs of `frame`
/// on `runs`, until `commands` end.
///
/// # Errors
///
/// Why a command or an answer could not be passed on.
pub(crate) fn serve(
    frame: &[u8],
    runs: &mut dyn Runs,
    commands: impl BufRead,
    out: &mut dyn Write,
) -> Result<(), String> {
    for command in commands.lines() {
        let command =
            command.map_err(|error| format!("what to run: {}", atomos_error::said(&error)))?;
        let came = match command.as_str() {
            MANY => say(out, &Said::Running).map(|()| {
                runs.run(frame, STOPPED)
                    .map(|(verdict, interruptions)| Said::Ran(verdict, interruptions))
            }),
            ONES => say(out, &Said::Running).map(|()| ones(frame, runs)),
            other => Ok(Err(format!("no run is called {other:?}"))),
        }?;
        say(out, &came.unwrap_or_else(Said::Failed))?;
    }
    Ok(())
}

/// Runs of one, one after another for [`ONES_FOR`], and at least one.
fn ones(frame: &[u8], runs: &mut dyn Runs) -> Result<Said, String> {
    let began = Instant::now();
    let (mut made, mut interruptions, mut verdicts) = (0, 0, BTreeSet::new());
    while made == 0 || began.elapsed() < ONES_FOR {
        let (verdict, cut) = runs.run(frame, 1)?;
        made += 1;
        interruptions += cut;
        verdicts.insert(verdict);
    }
    Ok(Said::Ones(made, interruptions, verdicts))
}

/// `said` on `out`, a line, passed on at once.
fn say(out: &mut dyn Write, said: &Said) -> Result<(), String> {
    writeln!(out, "{said}")
        .and_then(|()| out.flush())
        .map_err(|error| format!("what came of the runs: {}", atomos_error::said(&error)))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Write;

    use super::{Runs, serve, told};
    use crate::ingress::PASS;
    use crate::ingress::stopped::{COMMAND, MANY, ONES, STOPPED, Said};

    /// Runs that come to `verdict`, the first `cut` runs of many cut short
    /// once each; how many runs of many and of one were made, and of any
    /// other repeat.
    struct Instance {
        verdict: Result<u32, String>,
        cut: u32,
        many: u32,
        ones: u32,
        other: u32,
    }

    impl Instance {
        fn coming_to(verdict: Result<u32, String>, cut: u32) -> Self {
            Self {
                verdict,
                cut,
                many: 0,
                ones: 0,
                other: 0,
            }
        }
    }

    impl Runs for Instance {
        fn run(&mut self, _: &[u8], repeat: u32) -> Result<(u32, u32), String> {
            match repeat {
                STOPPED => self.many += 1,
                1 => self.ones += 1,
                _ => self.other += 1,
            }
            let cut = u32::from(repeat > 1 && self.cut > 0);
            self.cut -= cut;
            self.verdict.clone().map(|verdict| (verdict, cut))
        }
    }

    #[test]
    fn the_process_is_told_its_frame_in_hexadecimal() {
        let arguments = |words: &[&str]| -> Vec<String> {
            words.iter().map(|word| (*word).to_owned()).collect()
        };
        assert_eq!(told(&arguments(&["0a0b"])), Ok(vec![10, 11]));
        assert_eq!(
            told(&arguments(&["0g"])),
            Err("0g: the character at byte 1 is no hexadecimal digit".to_owned())
        );
        for wrong in [&[][..], &["0a", "0b"]] {
            assert_eq!(
                told(&arguments(wrong)),
                Err(format!("{COMMAND} <the frame, in hexadecimal>"))
            );
        }
    }

    #[test]
    fn the_process_answers_each_command_by_its_runs_until_its_commands_end() {
        let mut runs = Instance::coming_to(Ok(PASS), 1);
        let mut out = Vec::new();
        serve(
            &[0; 60],
            &mut runs,
            format!("{MANY}\n{ONES}\nnone\n").as_bytes(),
            &mut out,
        )
        .expect("served");
        let out = String::from_utf8(out).expect("text");
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 5, "{out}");
        assert_eq!(lines[..3], ["running", "ran 2 1", "running"]);
        assert_eq!(
            Said::read(lines[3]),
            Ok(Said::Ones(runs.ones, 0, BTreeSet::from([PASS])))
        );
        assert_eq!(lines[4], "failed no run is called \"none\"");
        // One run of many, the rest runs of one, at least one of them.
        assert_eq!((runs.many, runs.other), (1, 0));
        assert!(runs.ones >= 1);
    }

    #[test]
    fn a_run_the_kernel_refuses_is_said_as_failed_and_the_process_goes_on() {
        let mut runs =
            Instance::coming_to(Err("the kernel refused to run the program".to_owned()), 0);
        let mut out = Vec::new();
        serve(
            &[],
            &mut runs,
            format!("{MANY}\n{ONES}\n").as_bytes(),
            &mut out,
        )
        .expect("served");
        assert_eq!(
            String::from_utf8(out).expect("text"),
            "running\nfailed the kernel refused to run the program\nrunning\nfailed the kernel \
             refused to run the program\n"
        );
        // Runs of one stop at the first refused.
        assert_eq!((runs.many, runs.ones), (1, 1));
    }

    /// A writer that takes nothing.
    struct Closed;

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_process_that_cannot_say_or_hear_stops_and_says_why() {
        let mut runs = Instance::coming_to(Ok(PASS), 0);
        assert_eq!(
            serve(&[], &mut runs, format!("{MANY}\n").as_bytes(), &mut Closed),
            Err("what came of the runs: broken pipe".to_owned())
        );
        assert_eq!(runs.many, 0);
        assert_eq!(
            serve(&[], &mut runs, &[0xff, b'\n'][..], &mut Vec::new()),
            Err("what to run: stream did not contain valid UTF-8".to_owned())
        );
    }
}
