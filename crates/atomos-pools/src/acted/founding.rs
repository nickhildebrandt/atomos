// SPDX-License-Identifier: Apache-2.0

//! The question k3s's unit asks of etcd's data, the entry in its pool's
//! record, answered ([`atomos_pools_model::datasets::things::founding`]): the
//! act started by systemd for a connection at
//! [`SOCKET`](atomos_pools_model::datasets::things::founding::SOCKET), handed
//! the listening socket (`Accept=no`), from which it takes every
//! connection waiting by atomos-serving's one accept (decision 0381) --
//! each one question, one line, read from it and the answer written on
//! it -- and ends; the next connection starts it again. The pools' program reads and
//! writes the
//! record, which ZFS answers in the machine's user namespace alone; k3s's
//! program, `atomos-node cluster-join`, links no ZFS.

use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use atomos_error::said;
use atomos_pools_model::acts::Told;
use atomos_pools_model::datasets::things::founding::{self, ETCD};
use atomos_pools_model::datasets::things::key;
use atomos_zfs::Zfs;

/// The listening socket systemd handed the act as its standard input
/// (`StandardInput=socket`, `Accept=no`), as every listening service of
/// atomos's takes it -- no descriptor's number taken on trust -- its
/// connections taken without a wait.
///
/// # Errors
///
/// Where the standard input could not be taken, or made not to wait.
pub(super) fn handed() -> Result<UnixListener, String> {
    let listening = std::io::stdin()
        .as_fd()
        .try_clone_to_owned()
        .map(UnixListener::from)
        .map_err(|why| format!("systemd's socket is not there: {}", said(&why)))?;
    listening.set_nonblocking(true).map_err(|why| said(&why))?;
    Ok(listening)
}

/// Each connection waiting at `listening` -- the one systemd started the
/// act for, and any that came while it ran -- taken by atomos-serving's one
/// accept (decision 0381) and handed to `answer` in turn, none waited for:
/// a burst of callers is answered in one start, so that the socket's
/// trigger limit (systemd.socket(5), `TriggerLimitBurst=`) is no bound a
/// caller can reach by asking. A connection `answer` fails on -- a caller
/// that left at once, say -- ends unanswered, and the next is answered all
/// the same.
///
/// # Errors
///
/// Where none waited or one could not be taken, and the last connection
/// `answer` failed on, after every one waiting was handed to it.
fn served(
    listening: &UnixListener,
    mut answer: impl FnMut(UnixStream) -> Result<(), String>,
) -> Result<(), String> {
    let mut taken = 0_usize;
    let mut failed = None;
    while let Some(connection) =
        atomos_serving::accepting::Listener::accept_stream(listening).map_err(|why| said(&why))?
    {
        taken += 1;
        if let Err(why) = answer(connection) {
            failed = Some(why);
        }
    }
    if taken == 0 {
        return Err("no connection waited at the founding's socket".to_owned());
    }
    failed.map_or(Ok(()), Err)
}

/// The question of each connection waiting at `listening` ([`served`])
/// answered on it from the entry of etcd's data in k3s's dataset `dataset`
/// of the pool `pool`, through ZFS's libraries, and -- told `founded` over
/// a planned entry -- from whether etcd's member directory `member` is
/// there: the fact the word names, judged here, so that no asker's word
/// records a founding by itself. Each step said in `told`.
///
/// # Errors
///
/// Where no connection waited, or a question was not read or its answer
/// not written: that connection then ends unanswered, which `atomos-node`
/// takes for no answer, never a founding.
pub(super) fn answered(
    zfs: &Zfs,
    (pool, dataset): (&str, &str),
    member: &Path,
    listening: &UnixListener,
    told: &mut Told,
) -> Result<(), String> {
    served(listening, |mut connection| {
        let question = founding::question(&mut connection)
            .map_err(|why| said(&why))?
            .ok_or_else(|| "the connection asked no question of the founding's".to_owned())?;
        let mut store = super::datasets::Pooled::of(zfs, pool);
        let answer = founding::answered(
            &mut store,
            (pool, &key(dataset, ETCD)),
            question,
            || there(member),
            told,
        );
        connection
            .write_all(format!("{}\n", answer.said()).as_bytes())
            .map_err(|why| said(&why))
    })
}

/// Whether `member`, etcd's member directory, is there: a directory, not
/// followed through a link; not there where nothing is at its path; why it
/// could not be told otherwise.
fn there(member: &Path) -> Result<bool, String> {
    match std::fs::symlink_metadata(member) {
        Ok(metadata) => Ok(metadata.is_dir()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("{}: {}", member.display(), said(&error))),
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::{served, there};

    /// Verifies: D-20261225-0413-3, the coordinator's word of 2026-12-31 on
    /// madeonce (a caller that leaves at once closes no founding; a second
    /// caller is answered). Technique: scenario over a real listening
    /// socket, the answer a stand-in. Oracle: systemd.socket(5), `Accept=no`
    /// -- the service is started for the connections waiting and takes them
    /// itself: every one waiting is taken in one start, one that left at
    /// once fails alone, the caller behind it is answered, and a start with
    /// none waiting says so.
    #[test]
    fn every_caller_waiting_is_answered_in_one_start_and_one_that_left_fails_alone() {
        let directory = atomos_testkit::shallow::directory("founding").expect("a directory");
        let socket = directory.path().join("socket");
        let listening = UnixListener::bind(&socket).expect("bound");
        listening
            .set_nonblocking(true)
            .expect("taken without a wait");
        assert_eq!(
            served(&listening, |_| Ok(())),
            Err("no connection waited at the founding's socket".to_owned())
        );
        // One that connects and leaves at once, and one that asks.
        drop(UnixStream::connect(&socket).expect("connected"));
        let mut asking = UnixStream::connect(&socket).expect("connected");
        asking.write_all(b"found\n").expect("asked");
        let mut heard = Vec::new();
        let outcome = served(&listening, |mut connection| {
            let mut question = [0_u8; 6];
            match connection.read_exact(&mut question) {
                Ok(()) => {
                    heard.push(question);
                    connection
                        .write_all(b"never\n")
                        .map_err(|why| why.to_string())
                }
                Err(why) => Err(why.to_string()),
            }
        });
        assert!(
            outcome.is_err(),
            "the caller that left is said: {outcome:?}"
        );
        assert_eq!(heard, [*b"found\n"]);
        let mut answer = String::new();
        asking.read_to_string(&mut answer).expect("answered");
        assert_eq!(answer, "never\n");
        // Nothing waits any more: the next start is for the next caller.
        assert!(served(&listening, |_| Ok(())).is_err());
    }

    /// Verifies: D-20261225-0413-3. Technique: equivalence partitioning
    /// of what lies at the path, over the real file system. Oracle: the
    /// review of madeonce, finding 4 -- the founding is recorded by the
    /// fact, etcd's member directory, which k3s makes as it founds or
    /// joins: a directory is there; nothing, a file or a link is not; a
    /// path that cannot be looked at is told as such, never as absent.
    #[test]
    fn etcd_s_member_directory_is_there_only_as_a_directory() {
        let directory = atomos_testkit::shallow::directory("founding").expect("a directory");
        let member = directory.path().join("member");
        assert_eq!(there(&member), Ok(false));
        std::fs::write(&member, "a file").expect("a file");
        assert_eq!(there(&member), Ok(false));
        std::fs::remove_file(&member).expect("removed");
        std::os::unix::fs::symlink(directory.path(), &member).expect("a link");
        assert_eq!(there(&member), Ok(false));
        std::fs::remove_file(&member).expect("removed");
        std::fs::create_dir(&member).expect("the directory");
        assert_eq!(there(&member), Ok(true));
        // Below a file: not a directory anyone could reach, said.
        let below = directory.path().join("file");
        std::fs::write(&below, "a file").expect("a file");
        assert!(matches!(there(&below.join("member")), Err(why) if why.contains("member")));
    }
}
