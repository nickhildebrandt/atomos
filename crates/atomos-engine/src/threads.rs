// SPDX-License-Identifier: Apache-2.0

//! A thread the engine starts says its lines where the thread that starts it
//! says its own (CONTRIBUTING §5d rule 43), and leaves its wait for a
//! processor counted ([`crate::spent`]).
//!
//! `tracing`'s dispatcher -- where a line goes -- is a thread's own where one
//! was set for it, and the standard library hands nothing to a thread it
//! starts: a thread started for a part of a build's work would say its lines
//! to the process's log, not to the one its build speaks to -- a test's
//! capture (`atomos_testkit::heard`), or whatever a caller set for its
//! thread. So every thread the engine starts runs its work through
//! [`inherited`]; where the binary set the process's log alone, as `atomos`
//! does, that is the log the thread had anyway.

/// `work`, for a thread the caller starts: it says its lines where the
/// caller's go, and what it waited for a processor is the build's when it
/// ends ([`crate::spent`]), which the kernel's count of it is not.
///
/// The log is the same three lines as `atomos_testkit::heard::inherited`,
/// which a test hands its capture to a thread with: written twice, since
/// the engine cannot depend on the testkit and no lower crate both reach
/// depends on `tracing` (roadmap M0.303).
pub(crate) fn inherited<R>(work: impl FnOnce() -> R) -> impl FnOnce() -> R {
    let log = tracing::dispatcher::get_default(tracing::Dispatch::clone);
    move || {
        atomos_syscall_process::accounting::Scheduled::kept_past_its_end();
        tracing::dispatcher::with_default(&log, work)
    }
}

#[cfg(test)]
mod tests {
    use super::inherited;

    #[test]
    fn a_thread_started_for_a_part_of_the_work_says_its_lines_where_its_starter_does() {
        // Technique: one thread started, one scoped, each saying a line.
        // Oracle: the starter's capture holds both, in the order they were
        // said, and what each thread answered comes back.
        let log = atomos_testkit::heard::listen();
        let started = std::thread::spawn(inherited(|| {
            tracing::info!("said on a thread of its own");
            1
        }))
        .join()
        .expect("it ended");
        let scoped = std::thread::scope(|scope| {
            scope
                .spawn(inherited(|| {
                    tracing::debug!("said on a scoped thread");
                    2
                }))
                .join()
                .expect("it ended")
        });
        assert_eq!((started, scoped), (1, 2));
        assert_eq!(
            log.heard(),
            [
                (
                    tracing::Level::INFO,
                    "said on a thread of its own".to_owned()
                ),
                (tracing::Level::DEBUG, "said on a scoped thread".to_owned()),
            ]
        );
    }
}
