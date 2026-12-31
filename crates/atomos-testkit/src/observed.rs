// SPDX-License-Identifier: Apache-2.0

//! What is told of the programs a test runs ([`crate::run`]) to whatever
//! keeps a record of the test: one [`Observer`] for the process,
//! registered by the job that keeps the record -- a QEMU test's evidence
//! -- so that the run names no job of the harness's.

use std::ffi::OsStr;
use std::path::PathBuf;
use std::sync::OnceLock;

#[cfg(doc)]
use crate::run::Run;

/// What is told of the programs a test runs, by [`Run::stdin`] and
/// [`Run::output`], where something keeps a record of the test: a QEMU
/// test's evidence registers one ([`observed_by`]), and keeps each run of a
/// program as a phase of the record of the test its thread records. One
/// for the process, asked on the thread that runs the program; where none
/// is registered, nothing is told.
pub trait Observer: Sync {
    /// `input`, typed into a program on standard input.
    fn typed(&self, input: &[u8]);

    /// `program`, about to be run to its end with `arguments`: its run as
    /// the observer holds it, ended when it is dropped, and the variables
    /// the program is to be told, each with its value.
    fn program(
        &self,
        program: &OsStr,
        arguments: &[&OsStr],
    ) -> (Box<dyn Running>, Vec<(&'static str, PathBuf)>);
}

/// A program's run as an [`Observer`] holds it, ended when it is dropped.
pub trait Running {
    /// The program ended in failure, or was never followed to its end.
    fn failed(&mut self);
}

/// The [`Observer`] of this process's runs, once one is registered.
static OBSERVER: OnceLock<&'static dyn Observer> = OnceLock::new();

/// The observer of a process where none is registered: told everything,
/// it keeps nothing and names no variable.
struct Unobserved;

impl Observer for Unobserved {
    fn typed(&self, _input: &[u8]) {}

    fn program(
        &self,
        _program: &OsStr,
        _arguments: &[&OsStr],
    ) -> (Box<dyn Running>, Vec<(&'static str, PathBuf)>) {
        (Box::new(Unobserved), Vec::new())
    }
}

impl Running for Unobserved {
    fn failed(&mut self) {}
}

/// Every program [`Run`] runs in this process told to `observer` from now
/// on. The first registered is the one: there is one record of a test.
pub fn observed_by(observer: &'static dyn Observer) {
    let _ = OBSERVER.set(observer);
}

/// The [`Observer`] registered for this process, or one that keeps
/// nothing where none is.
pub(crate) fn observer() -> &'static dyn Observer {
    OBSERVER.get().copied().unwrap_or(&Unobserved)
}

#[cfg(test)]
mod tests {
    use crate::run::Run;
    use crate::timeout::Timeout;

    std::thread_local! {
        /// What the stand-in observer was told on this thread, where the
        /// test listens; none elsewhere, so that every other test of this
        /// program runs as though nothing observed it.
        static HEARD: std::cell::RefCell<Option<Vec<String>>> =
            const { std::cell::RefCell::new(None) };
    }

    /// `what`, heard where this thread listens.
    fn heard(what: String) {
        HEARD.with(|heard| {
            if let Some(heard) = heard.borrow_mut().as_mut() {
                heard.push(what);
            }
        });
    }

    /// A stand-in for a job's record: what it is told, heard.
    struct Listening;

    /// A run as the stand-in holds it.
    struct Held;

    impl super::Running for Held {
        fn failed(&mut self) {
            heard("failed".to_owned());
        }
    }

    impl super::Observer for Listening {
        fn typed(&self, input: &[u8]) {
            heard(format!("typed {}", String::from_utf8_lossy(input)));
        }

        fn program(
            &self,
            program: &std::ffi::OsStr,
            arguments: &[&std::ffi::OsStr],
        ) -> (
            Box<dyn super::Running>,
            Vec<(&'static str, std::path::PathBuf)>,
        ) {
            let words: Vec<String> = std::iter::once(program)
                .chain(arguments.iter().copied())
                .map(|word| word.to_string_lossy().into_owned())
                .collect();
            heard(format!("program {}", words.join(" ")));
            let listening = HEARD.with(|heard| heard.borrow().is_some());
            let told = if listening {
                vec![
                    ("ATOMOS_OBSERVED", std::path::PathBuf::from("/observed")),
                    ("ATOMOS_OWN", std::path::PathBuf::from("/the-observer-s")),
                ]
            } else {
                Vec::new()
            };
            (Box::new(Held), told)
        }
    }

    /// The stand-in, registered once for this program.
    static LISTENING: Listening = Listening;

    /// Technique: equivalence class -- no observer registered, whatever
    /// the program and its run. Oracle: an unobserved run is told no
    /// variable, and typing into it and its failure are taken as nothing.
    #[test]
    fn where_none_is_registered_a_run_is_told_nothing() {
        use super::Observer as _;
        let unobserved = super::Unobserved;
        unobserved.typed(b"a line\n");
        let (mut running, told) =
            unobserved.program("/bin/sh".as_ref(), &["-c".as_ref(), "exit 3".as_ref()]);
        running.failed();
        assert_eq!(told, Vec::<(&str, std::path::PathBuf)>::new());
    }

    /// Technique: scenario -- an observer registered, a program typed into
    /// that ends in failure. Oracle: the observer's own account -- what was
    /// typed, the program with its arguments, its failure -- and the
    /// program's environment: a variable the observer names, and one the
    /// test named too, which stays the test's.
    #[test]
    fn a_registered_observer_is_given_the_input_the_program_and_its_failure() {
        HEARD.with(|heard| *heard.borrow_mut() = Some(Vec::new()));
        super::observed_by(&LISTENING);
        let script = "printf '%s %s' \"$ATOMOS_OBSERVED\" \"$ATOMOS_OWN\"; exit 3";
        let output = Run::new("/bin/sh")
            .args(["-c", script])
            .env("ATOMOS_OWN", "the-test-s")
            .stdin("a line\n")
            .timeout(Timeout::Answer)
            .output()
            .expect("followed to its end");
        assert_eq!(output.stdout, b"/observed the-test-s");
        assert_eq!(output.status.code(), Some(3));
        let heard = HEARD
            .with(|heard| heard.borrow_mut().take())
            .expect("listened");
        assert_eq!(
            heard,
            [
                "typed a line\n".to_owned(),
                format!("program /bin/sh -c {script}"),
                "failed".to_owned(),
            ]
        );
    }
}
