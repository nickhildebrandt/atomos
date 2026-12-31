// SPDX-License-Identifier: Apache-2.0

//! The question k3s's unit asks of etcd's data, the entry in its pool's
//! record, answered ([`atomos_pools_model::datasets::things::founding`]): an
//! instance of the act for each connection systemd accepted at
//! [`SOCKET`](atomos_pools_model::datasets::things::founding::SOCKET), the
//! connection its standard input -- the question, one line -- and its
//! standard output, the answer. The pools' program reads and writes the
//! record, which ZFS answers in the machine's user namespace alone; k3s's
//! program, `atomos-node cluster-join`, links no ZFS.

use std::io::Write as _;
use std::path::Path;

use atomos_error::said;
use atomos_pools_model::acts::Told;
use atomos_pools_model::datasets::things::founding::{self, ETCD};
use atomos_pools_model::datasets::things::key;
use atomos_zfs::Zfs;

/// The question on the standard input answered on the standard output from
/// the entry of etcd's data in k3s's dataset `dataset` of the pool `pool`,
/// through ZFS's libraries, and -- told `founded` over a planned entry --
/// from whether etcd's member directory `member` is there: the fact the
/// word names, judged here, so that no asker's word records a founding by
/// itself. Each step said in `told`.
///
/// # Errors
///
/// Where no question was read, or the answer not written: the connection
/// then ends unanswered, which `atomos-node` takes for no answer, never a
/// founding.
pub(super) fn answered(
    zfs: &Zfs,
    (pool, dataset): (&str, &str),
    member: &Path,
    told: &mut Told,
) -> Result<(), String> {
    let question = founding::question(std::io::stdin().lock())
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
    answer_on_the_connection(&answer.said())
}

/// `answer`, a line, written on the standard output: the connection
/// systemd accepted (`StandardOutput=socket`), the act's one channel to
/// k3s's unit -- no tool's output, which atomos-output would show.
#[expect(
    clippy::disallowed_methods,
    reason = "the standard output is the accepted connection, the channel's own stream \
              (CONTRIBUTING.md §6b): the answer is written on it, nothing else"
)]
fn answer_on_the_connection(answer: &str) -> Result<(), String> {
    std::io::stdout()
        .write_all(format!("{answer}\n").as_bytes())
        .map_err(|why| said(&why))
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
    use super::there;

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
