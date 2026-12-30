// SPDX-License-Identifier: Apache-2.0

//! The run's job server apart from any build: its tokens taken and given
//! back, a client of another's pipe, a pipe that cannot be had, and the
//! waits.

use std::cell::Cell;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

use atomos_syscall::event::{EventfdFlags, eventfd};
use atomos_syscall_process::jobserver::Named;
use atomos_testkit::timeout::Timeout;
use proptest::prelude::*;

use super::{Error, Pool, Taken, Token};

/// The pool's own server of `count` tokens, in `directory`.
fn own(directory: &Path, count: usize) -> Pool {
    Pool::own(directory, count).expect("a pool of its own")
}

/// Every token free in `pool` now, taken.
fn all_free(pool: &Pool) -> Vec<Token<'_>> {
    let mut held = Vec::new();
    while let Some(token) = pool.try_take().expect("a pipe that reads") {
        held.push(token);
    }
    held
}

/// Verifies: REQ-BUILD-782. Technique: boundary values of the tokens held
/// -- none, all, one past. Oracle: GNU make's protocol -- a pool of `n`
/// hands out `n` tokens, the client's own first, and one more only once
/// one is given back.
#[test]
fn a_pool_hands_out_as_many_tokens_as_it_counts() {
    let directory = tempfile::tempdir().expect("a directory");
    for count in [1, 2, 5] {
        let pool = own(directory.path(), count);
        assert_eq!(pool.count(), count);
        let held = all_free(&pool);
        assert_eq!(held.len(), count, "a pool of {count}");
        assert_eq!(held[0].byte, None, "the engine's own token first");
        assert!(
            held[1..]
                .iter()
                .all(|token| token.byte == Some(super::TOKEN))
        );
        assert!(pool.try_take().expect("readable").is_none(), "one past");
        drop(held);
        assert_eq!(all_free(&pool).len(), count, "every token back");
    }
}

/// Verifies: REQ-BUILD-782. Technique: equivalence partitioning of the
/// ways out of what holds a token -- an end, an error returned, an unwind.
/// Oracle: specification -- whichever way, the pool holds every token
/// again.
#[test]
fn tokens_come_back_on_every_way_out() {
    let directory = tempfile::tempdir().expect("a directory");
    let pool = own(directory.path(), 3);
    let failing = || -> Result<(), String> {
        let _held = all_free(&pool);
        Err("a build that failed".to_owned())
    };
    assert!(failing().is_err());
    assert_eq!(all_free(&pool).len(), 3, "after an error returned");
    let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _held = all_free(&pool);
        std::panic::resume_unwind(Box::new("a build's thread unwound"));
    }));
    assert!(unwound.is_err());
    assert_eq!(all_free(&pool).len(), 3, "after an unwind");
}

/// Verifies: REQ-BUILD-782. Technique: example-based, the pool's own pipe
/// shared by a second client as a recipe's make shares it. Oracle: GNU
/// make's protocol -- a byte one client holds is one no other can take,
/// and the client's own token is its own.
#[test]
fn a_client_of_the_named_pipe_shares_its_tokens() {
    let directory = tempfile::tempdir().expect("a directory");
    let server = own(directory.path(), 3);
    let client = Pool::named(server.path(), 3).expect("a client of the pipe");
    assert_eq!(client.path(), server.path());
    let theirs = all_free(&client);
    assert_eq!(
        theirs.len(),
        3,
        "its own token and the two bytes the pipe holds"
    );
    assert_eq!(all_free(&server).len(), 1, "the server's own token alone");
    drop(theirs);
    assert_eq!(all_free(&server).len(), 3, "the bytes given back to it");
}

/// Verifies: REQ-BUILD-782. Technique: equivalence partitioning of what a
/// run is handed -- none, a named pipe, a pipe by its descriptors, a name
/// that is no pipe, a name that is nothing. Oracle: specification -- its
/// own server, the pipe's client, and a refusal that names what it was
/// handed.
#[test]
fn a_run_is_a_client_of_a_named_pipe_and_refuses_another_by_name() {
    let directory = tempfile::tempdir().expect("a directory");
    let own = Pool::of(None, directory.path(), 4).expect("its own");
    assert!(own.path().starts_with(directory.path()));
    assert_eq!(own.count(), 4);
    let client = Pool::of(
        Some(Named::Fifo(own.path().to_path_buf())),
        directory.path(),
        7,
    )
    .expect("a client");
    assert_eq!((client.path(), client.count()), (own.path(), 7));

    let piped = Pool::of(Some(Named::Pipe { read: 3, write: 4 }), directory.path(), 4);
    assert!(
        matches!(&piped, Err(Error::Piped { read: 3, write: 4 })),
        "{piped:?}"
    );
    assert!(
        piped
            .err()
            .map(|error| error.to_string())
            .is_some_and(|said| said.contains("(3,4)") && said.contains("--jobserver-style=fifo"))
    );

    let file = directory.path().join("file");
    std::fs::write(&file, b"").expect("a file");
    let refused = Pool::of(Some(Named::Fifo(file.clone())), directory.path(), 4);
    assert!(
        matches!(&refused, Err(Error::NoFifo { path }) if *path == file),
        "{refused:?}"
    );
    let gone = directory.path().join("gone");
    let refused = Pool::of(Some(Named::Fifo(gone.clone())), directory.path(), 4);
    assert!(
        matches!(&refused, Err(Error::Opened { path, .. }) if *path == gone),
        "{refused:?}"
    );
}

/// Verifies: REQ-BUILD-782. Technique: equivalence partitioning of the
/// pipes that cannot be had -- one whose place cannot be made, one that
/// cannot be read. Oracle: specification -- a failure that names the place
/// or the pipe, never a token.
#[test]
fn a_pipe_that_cannot_be_had_is_a_failure_that_names_its_cause() {
    let directory = tempfile::tempdir().expect("a directory");
    let nowhere = directory.path().join("nowhere");
    let unmade = Pool::own(&nowhere, 2).expect_err("no place for it");
    assert!(
        matches!(&unmade, Error::Made { place, .. } if *place == nowhere),
        "{unmade:?}"
    );
    // A pool whose pipe is open for writing alone, its own token taken.
    let (_, writer) = std::io::pipe().expect("a pipe");
    let unread = Pool {
        path: PathBuf::from("/run/jobserver"),
        fifo: std::fs::File::from(std::os::fd::OwnedFd::from(writer)),
        count: 1,
        implicit: std::fs::File::from(eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd")),
        _own: None,
    };
    let error = unread.try_take().map(|_| ()).expect_err("unreadable");
    assert!(
        matches!(&error, Error::Read { path, .. } if path == Path::new("/run/jobserver")),
        "{}",
        atomos_error::said(&error)
    );
    assert_eq!(
        error.to_string(),
        "no token could be read from the job server /run/jobserver"
    );
}

/// Wait until the thread `tid` of this process waits in `ppoll(2)`,
/// number 271 on x86-64, as the kernel has it (`proc(5)`,
/// `/proc/self/task/<tid>/syscall`), within [`Timeout::Start`].
fn waiting_in_poll(tid: atomos_syscall_process::process::Pid) {
    let syscall = format!("/proc/self/task/{}/syscall", tid.as_raw_nonzero());
    let deadline = Instant::now() + Timeout::Start.duration();
    let mut waits = false;
    while !waits {
        std::thread::yield_now();
        assert!(Instant::now() < deadline, "it never waited for a token");
        waits = std::fs::read_to_string(&syscall).is_ok_and(|now| now.starts_with("271 "));
    }
}

/// Verifies: REQ-BUILD-782. Technique: state transition of the engine's own
/// token -- held, waited for, given back once the waiter waits. Oracle:
/// specification -- a wait for a token ends when the engine's own comes
/// back, as when a byte does.
#[test]
fn a_wait_ends_when_the_engine_s_own_token_comes_back() {
    let directory = tempfile::tempdir().expect("a directory");
    let pool = own(directory.path(), 1);
    let held = pool.take().expect("its own token");
    let (told, waiter) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        let pool = &pool;
        let waiting = threads.spawn(move || {
            told.send(atomos_syscall::thread::gettid().expect("its id"))
                .expect("told");
            pool.take()
                .map(|token| token.byte)
                .map_err(|error| atomos_error::said(&error))
        });
        waiting_in_poll(waiter.recv().expect("the waiter's id"));
        drop(held);
        assert_eq!(waiting.join().expect("the waiter"), Ok(None));
    });
}

/// Verifies: REQ-BUILD-782. Technique: state transition of the run's pool
/// -- made, shared, let go by its last holder, made anew. Oracle:
/// specification -- the run's pool is one while any holds it, made once;
/// the server's own pipe and directory go with its last holder, and the
/// next asks for a pool of its own again.
#[test]
fn the_run_s_pool_is_one_and_its_own_pipe_goes_with_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let run = Mutex::new(Weak::new());
    let made = Cell::new(0);
    let of_the_run = |count| {
        super::shared(&run, || {
            made.set(made.get() + 1);
            Pool::of(None, directory.path(), count)
        })
        .expect("the run's pool")
    };
    let first = of_the_run(3);
    let second = of_the_run(3);
    assert!(Arc::ptr_eq(&first, &second));
    assert_eq!(made.get(), 1, "one pool while one is held");
    let path = first.path().to_path_buf();
    let place = path.parent().map(Path::to_path_buf);
    assert!(place.as_ref().is_some_and(|place| place.is_dir()));
    drop(first);
    assert!(path.exists(), "held by the second");
    drop(second);
    assert!(!path.exists());
    assert!(place.is_some_and(|place| !place.exists()));
    let fresh = of_the_run(2);
    assert_eq!(made.get(), 2, "made anew once none held it");
    assert_eq!(fresh.count(), 2);
    assert!(fresh.path().exists());
    assert_ne!(fresh.path(), path);
}

/// Verifies: REQ-BUILD-782. Technique: state transition of the pool's own
/// directory -- made, held while the pool lives, gone with it. Oracle: the
/// sandbox's rule of what it clears (`Sandbox::with_helper`, Q-077) -- a
/// directory beside the builds' whose lock somebody holds is in use; the
/// lock beside them all is let go once the pool is made.
#[test]
fn the_pool_s_own_directory_is_held_as_a_build_s_is_while_it_lives() {
    use atomos_syscall_process::locked::{Locked, Untaken, opened};
    let directory = tempfile::tempdir().expect("a directory");
    let pool = own(directory.path(), 2);
    let place = pool
        .path()
        .parent()
        .map(Path::to_path_buf)
        .expect("its own directory");
    assert_eq!(place.parent(), Some(directory.path()));
    let lock = opened(&place.join(crate::sandbox::LOCK), false).expect("its lock");
    assert!(matches!(Locked::try_exclusive(lock), Err(Untaken::Held(_))));
    let door = opened(&directory.path().join(crate::sandbox::LOCK), false).expect("the door");
    assert!(
        Locked::try_exclusive(door).is_ok(),
        "the lock beside them all is free"
    );
    drop(pool);
    assert!(!place.exists());
}

/// Verifies: REQ-BUILD-782. Technique: error guessing at the run's pool
/// -- one that cannot be made is said, and leaves none named. Oracle:
/// specification -- the next asks anew.
#[test]
fn a_run_s_pool_that_cannot_be_made_is_said_and_asked_again() {
    let directory = tempfile::tempdir().expect("a directory");
    let run = Mutex::new(Weak::new());
    let absent = directory.path().join("absent");
    let failed = super::shared(&run, || Pool::of(None, &absent, 2)).map(|pool| pool.count());
    assert!(
        matches!(failed, Err(Error::Made { .. })),
        "{:?}",
        failed.map_err(|error| atomos_error::said(&error))
    );
    let pool = super::shared(&run, || Pool::of(None, directory.path(), 2)).expect("the run's pool");
    assert_eq!(pool.count(), 2);
}

/// Verifies: REQ-BUILD-782. Technique: state transition of a wait -- woken
/// by the descriptor beside the pool, then ended by a token another thread
/// gives back once the waiter waits. Oracle: specification -- a waiter is never left waiting for
/// a token while something else asks it first, and takes one as soon as
/// one comes.
#[test]
fn a_wait_for_a_token_ends_with_a_token_or_the_descriptor_beside_it() {
    let directory = tempfile::tempdir().expect("a directory");
    let pool = own(directory.path(), 2);
    let mut held = all_free(&pool);
    let woken = eventfd(0, EventfdFlags::NONBLOCK).expect("an eventfd");
    let mut written = std::fs::File::from(woken.try_clone().expect("a second descriptor"));
    written.write_all(&1_u64.to_ne_bytes()).expect("woken");
    assert!(matches!(
        pool.take_or_woken(&woken).expect("a wait"),
        Taken::Woken
    ));
    // The waiter reads what woke it itself.
    let mut read = [0; 8];
    written.read_exact(&mut read).expect("read back");
    let given = held.pop().expect("the pipe's byte");
    let (told, waiter) = std::sync::mpsc::channel();
    std::thread::scope(|threads| {
        let (pool, woken) = (&pool, &woken);
        let waiting = threads.spawn(move || {
            told.send(atomos_syscall::thread::gettid().expect("its id"))
                .expect("told");
            pool.take_or_woken(woken)
                .map(|taken| {
                    matches!(
                        taken,
                        Taken::Token(Token {
                            byte: Some(super::TOKEN),
                            ..
                        })
                    )
                })
                .map_err(|error| atomos_error::said(&error))
        });
        waiting_in_poll(waiter.recv().expect("the waiter's id"));
        drop(given);
        assert_eq!(
            waiting.join().expect("the waiter"),
            Ok(true),
            "the byte given back, the engine's own token still held"
        );
    });
    drop(held);
}

/// One step of a schedule of tokens taken and given back.
#[derive(Debug, Clone)]
enum Step {
    /// Take one where one is free.
    Take,
    /// Give back the one held at this place, counted round what is held.
    Give(usize),
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![Just(Step::Take), (0_usize..16).prop_map(Step::Give)]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-782. Technique: property over any schedule of
    /// takes and gives on pools of one to eight tokens. Oracle: the
    /// protocol's invariant -- the tokens held never exceed the pool, and
    /// one is free exactly while fewer are held.
    #[test]
    fn the_tokens_held_never_exceed_the_pool(
        count in 1_usize..=8,
        steps in prop::collection::vec(step(), 0..64),
    ) {
        let directory = tempfile::tempdir().expect("a directory");
        let pool = own(directory.path(), count);
        let mut held = Vec::new();
        for step in steps {
            match step {
                Step::Take => {
                    let free = held.len() < count;
                    let taken = pool.try_take().expect("readable");
                    prop_assert_eq!(taken.is_some(), free);
                    held.extend(taken);
                }
                Step::Give(place) if !held.is_empty() => {
                    let at = place % held.len();
                    drop(held.swap_remove(at));
                }
                Step::Give(_) => {}
            }
            prop_assert!(held.len() <= count);
        }
        drop(held);
        prop_assert_eq!(all_free(&pool).len(), count);
    }
}
