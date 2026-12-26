// SPDX-License-Identifier: Apache-2.0

//! Logins: an account logged in to with the key the build made it, as the
//! operator logs in (Q-159).

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use atomos_secret::SecretString;
use atomos_test_world::answer::Answer;
use atomos_test_world::unescape;

use super::{PATIENCE, Prober, RUN};
use crate::answer::output_within;

impl Prober {
    /// Whether `account` logs in from `network`, with the key the build made
    /// it, as the operator does.
    pub(super) fn as_the_operator(&self, network: &str, account: &str) -> Answer {
        let unasked = |why: String| Answer::Failed(format!("not asked: {why}"));
        match (self.approach(network, network), self.logins.get(account)) {
            (Ok((from, address)), Some(key)) => logged_in(&from.namespace, address, account, key),
            (Err(why), _) => unasked(why),
            (_, None) => unasked(format!(
                "the test was handed no key of {account}'s: `atomos test` hands the one the build \
                 kept in the keys directory, ssh-{account}, and an image's with --keys"
            )),
        }
    }
}

/// The keys the accounts log in with, as the test hands them -- an account
/// and its private half a line, escaped -- each written where only root
/// reads it, as `ssh` takes no key others can: by the account's name.
pub(super) fn keys(handed: &str) -> Result<BTreeMap<String, PathBuf>, String> {
    keys_in(handed, &Path::new(RUN).join("logins"))
}

/// [`keys`], written in `directory`: nothing where none is handed, and
/// nothing at all where a line is no account and key.
fn keys_in(handed: &str, directory: &Path) -> Result<BTreeMap<String, PathBuf>, String> {
    let logins = logins(handed)?;
    let mut out = BTreeMap::new();
    if logins.is_empty() {
        return Ok(out);
    }
    crate::restricted::directory(directory)?;
    for (account, key) in logins {
        let file = directory.join(&account);
        crate::restricted::file(&file, key.expose_secret().as_bytes())?;
        out.insert(account, file);
    }
    Ok(out)
}

/// Each account and its private half, as the test hands them: an account,
/// a tab and the key escaped as the claims are, a line each. A line that is
/// no account and key is said by its number alone, since what it holds may
/// be a key.
fn logins(handed: &str) -> Result<Vec<(String, SecretString)>, String> {
    if handed.trim().is_empty() {
        return Ok(Vec::new());
    }
    handed
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(index, line)| match line.split_once('\t') {
            Some((account, key)) => Ok((account.to_owned(), SecretString::from(unescape(key)))),
            None => Err(format!(
                "logins: line {} is no account and its key, apart by a tab",
                index + 1
            )),
        })
        .collect()
}

/// Whether `account` logs in to the SSH server at `address` with the key in
/// `key`, from inside `namespace`, as the operator does: the server is asked
/// who it let in, and says the account. Its host key is not asked about:
/// that is what the machine's own claims ask of it.
fn logged_in(namespace: &str, address: Ipv4Addr, account: &str, key: &Path) -> Answer {
    let at = format!("{account}@{address}");
    let argv = [
        "ip",
        "netns",
        "exec",
        namespace,
        "ssh",
        "-n",
        "-i",
        &key.to_string_lossy(),
        "-o",
        "BatchMode=yes",
        "-o",
        "IdentitiesOnly=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "LogLevel=ERROR",
        &at,
        "id",
        "-un",
    ];
    match output_within(&argv, PATIENCE) {
        Ok(ran) => let_in((account, address), ran.worked, (&ran.printed, &ran.said)),
        Err(why) => Answer::Failed(why),
    }
}

/// Whether `account` was let in at `address`, from how `ssh ... id -un`
/// ended -- whether it `worked` -- and what it `printed`, and `said` with
/// what it complained of: let in where it worked and the server said that
/// account, and not otherwise -- a server that let in another account
/// among them.
fn let_in(
    (account, address): (&str, Ipv4Addr),
    worked: bool,
    (printed, said): (&str, &str),
) -> Answer {
    if worked && printed.trim() == account {
        Answer::Ok
    } else {
        Answer::Failed(format!(
            "{account} did not log in at {address} with the key the build made: {}",
            said.trim()
        ))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::fs::Permissions;
    use std::net::Ipv4Addr;
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_test_world::answer::Answer;
    use atomos_test_world::escape;

    use super::super::{Address, Internet, Network, Prober, Side, Stand};
    use super::{keys, keys_in, let_in, logins};

    /// The machine's address on `lab`, where [`beside_on_lab`] stands.
    pub(in crate::probe) const ON_LAB: Ipv4Addr = Ipv4Addr::new(10, 9, 0, 20);

    /// A prober beside the machine on `lab`, a network of fixed addresses,
    /// that knows the machine's address there and has started nothing: what
    /// it is asked there passes the approach and asks nothing of a wire
    /// until it runs a program.
    pub(in crate::probe) fn beside_on_lab() -> Prober {
        let mut prober = super::super::tests::standing_nowhere();
        prober.sides.push(Side {
            network: Network {
                name: "lab".to_owned(),
                provider: false,
                address: Address::Static {
                    address: ON_LAB,
                    prefix: 24,
                },
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "lab".to_owned(),
            stand: Stand::Beside {
                own: Ipv4Addr::new(10, 9, 0, 99),
            },
            named: None,
            another: None,
        });
        prober.targets.insert("lab".to_owned(), ON_LAB);
        prober
    }

    /// The mode of `path`'s permissions, its file type left out.
    fn mode(path: &std::path::Path) -> u32 {
        std::fs::metadata(path)
            .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
            .permissions()
            .mode()
            & 0o7777
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// Q-159, an account is logged in to with the key the build made it, which `atomos test`
    /// hands the prober.
    ///
    /// The cases: of the approach and the keys handed (no wire, no key).
    ///
    /// Decided by: the claim is not asked, and says why -- for a missing key, where the key
    /// comes from.
    #[test]
    fn an_account_whose_key_was_not_handed_is_not_asked_and_says_where_the_key_comes_from() {
        let prober = beside_on_lab();
        assert_eq!(
            prober.as_the_operator("lab", "root"),
            Answer::Failed(
                "not asked: the test was handed no key of root's: `atomos test` hands the one \
                 the build kept in the keys directory, ssh-root, and an image's with --keys"
                    .to_owned()
            )
        );
        assert_eq!(
            prober.as_the_operator("wan", "root"),
            Answer::Failed("not asked: no wire is on wan".to_owned())
        );
    }

    /// Technique: state-transition. Oracle: observation.
    ///
    /// Q-159 and ssh(1)'s refusal of a private key others can read: each handed key is written
    /// by its account's name where only root reads it.
    ///
    /// The cases: a directory and a key file that were there with wider modes and longer
    /// contents, written over.
    ///
    /// Decided by: the escaping of atomos-test-world (`escape` undone), and the modes 0700 and
    /// 0600.
    #[test]
    fn each_handed_key_is_written_by_its_account_where_only_root_reads_it() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let directory = scratch.path().join("logins");
        std::fs::create_dir(&directory).expect("the directory as an earlier run left it");
        std::fs::set_permissions(&directory, Permissions::from_mode(0o755)).expect("its mode");
        let earlier = directory.join("root");
        std::fs::write(
            &earlier,
            "an earlier key, longer than the one written now\n",
        )
        .expect("the key an earlier run left");
        std::fs::set_permissions(&earlier, Permissions::from_mode(0o644)).expect("its mode");
        let root = "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbg==\n-----END OPENSSH PRIVATE \
                    KEY-----\n";
        let admin = "-----BEGIN OPENSSH PRIVATE KEY-----\nYWRtaW4=\n-----END OPENSSH PRIVATE \
                     KEY-----\n";
        let handed = format!("root\t{}\n\nadmin\t{}\n", escape(root), escape(admin));

        let written = keys_in(&handed, &directory).expect("the keys written");

        assert_eq!(
            written.keys().map(String::as_str).collect::<Vec<_>>(),
            ["admin", "root"]
        );
        for (account, key) in [("root", root), ("admin", admin)] {
            let file = &written[account];
            assert_eq!(file, &directory.join(account));
            assert_eq!(
                std::fs::read_to_string(file).expect("the key written"),
                key,
                "{account}"
            );
            assert_eq!(mode(file), 0o600, "{account}");
        }
        assert_eq!(mode(&directory), 0o700);
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// A prober handed no logins stands as before (Q-159: empty where the build made no keys).
    ///
    /// The cases: nothing, and only blank space, handed.
    ///
    /// Decided by: no key, and no directory made.
    #[test]
    fn no_key_handed_writes_nothing_and_logs_in_as_nobody() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let directory = scratch.path().join("logins");
        for handed in ["", " \n\n\t\n"] {
            assert!(
                keys_in(handed, &directory)
                    .expect("nothing handed")
                    .is_empty()
            );
            assert!(!directory.exists(), "{handed:?}");
        }
        // The prober's own place is not touched where nothing is handed.
        assert!(keys("").expect("nothing handed").is_empty());
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// §6, an error never says a secret -- a line of the logins may be a private key alone.
    ///
    /// The cases: a key without its account, after a blank line.
    ///
    /// Decided by: the line is named by its number, its text is not said, and nothing is
    /// written.
    #[test]
    fn a_line_that_is_no_account_and_key_is_named_by_its_number_and_nothing_is_written() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let directory = scratch.path().join("logins");
        let handed = "root\tb3Blbg==\n\n-----BEGIN OPENSSH PRIVATE KEY-----c2VjcmV0\n";
        let refused = keys_in(handed, &directory).expect_err("a line of a key alone");
        assert_eq!(
            refused,
            "logins: line 3 is no account and its key, apart by a tab"
        );
        assert!(!refused.contains("c2VjcmV0"));
        assert!(!directory.exists());
    }

    /// Technique: partition. Oracle: invariant.
    ///
    /// The keys are held as secrets (decision 0156, §5d rule 48).
    ///
    /// Decided by: the key is withheld.
    #[test]
    fn a_handed_key_is_held_as_a_secret_and_never_printed() {
        let read = logins("root\tc2VjcmV0").expect("one account and its key");
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].0, "root");
        assert_eq!(read[0].1.expose_secret(), "c2VjcmV0");
        assert!(!format!("{read:?}").contains("c2VjcmV0"));
    }

    /// Technique: partition. Oracle: observation.
    ///
    /// A key the prober cannot write is said with its place, so that the claim that fails says
    /// where (§6).
    ///
    /// The cases: a directory under a file, and a key's file where a directory is.
    ///
    /// Decided by: the path, and the system's own refusal of the same call, said whole (§5d
    /// rule 39).
    #[test]
    fn a_place_that_cannot_be_made_is_said_with_its_path() {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let file = scratch.path().join("a-file");
        std::fs::write(&file, "").expect("a file where a directory is to be");
        let under = file.join("logins");
        let not_a_directory = std::fs::create_dir_all(&under).expect_err("a file in the way");
        assert_eq!(
            keys_in("root\tkey", &under),
            Err(format!(
                "{}: {}",
                under.display(),
                atomos_error::said(&not_a_directory)
            ))
        );
        let logins = scratch.path().join("logins");
        let taken = logins.join("root");
        std::fs::create_dir_all(&taken).expect("a directory where the key's file is to be");
        let a_directory = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&taken)
            .expect_err("a directory in the way");
        assert_eq!(
            keys_in("root\tkey", &logins),
            Err(format!(
                "{}: {}",
                taken.display(),
                atomos_error::said(&a_directory)
            ))
        );
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// Q-159, the account logs in -- the server is asked who it let in, and says that account.
    ///
    /// The cases: worked or not, by the account or another.
    ///
    /// Decided by: `id -un`'s output, the account's name and a newline (POSIX id(1)).
    #[test]
    fn an_account_is_let_in_only_where_ssh_worked_and_the_server_named_it() {
        let at = ("root", ON_LAB);
        assert_eq!(let_in(at, true, ("root\n", "root\n")), Answer::Ok);
        let failed = |said: &str| {
            Answer::Failed(format!(
                "root did not log in at 10.9.0.20 with the key the build made: {said}"
            ))
        };
        assert_eq!(let_in(at, true, ("admin\n", "admin\n")), failed("admin"));
        assert_eq!(
            let_in(
                at,
                false,
                ("", "root@10.9.0.20: Permission denied (publickey).\n")
            ),
            failed("root@10.9.0.20: Permission denied (publickey).")
        );
        assert_eq!(let_in(at, false, ("root\n", "root\n")), failed("root"));
    }

    proptest::proptest! {
        /// Technique: property -- any accounts, each with any key, tabs,
        /// newlines, carriage returns and backslashes among its
        /// characters. Oracle: relation -- read back, the logins are the
        /// accounts and keys handed, in their order, byte for byte.
        ///
        /// A key the test hands escaped is the key the prober writes: no
        /// escape the examples leave out corrupts it unseen.
        #[test]
        fn any_key_handed_escaped_is_read_back_whole(
            handed in proptest::collection::vec(
                ("[a-z_][a-z0-9_-]{0,15}", proptest::arbitrary::any::<String>()),
                1..6,
            ),
        ) {
            let lines: Vec<String> = handed
                .iter()
                .map(|(account, key)| format!("{account}\t{}", escape(key)))
                .collect();
            let read = logins(&lines.join("\n")).expect("an account and its key a line");
            let read: Vec<(String, String)> = read
                .into_iter()
                .map(|(account, key)| (account, key.expose_secret().to_owned()))
                .collect();
            proptest::prop_assert_eq!(read, handed);
        }

        /// Technique: property -- any line of key-like text without a tab,
        /// at any place among accounts and keys. Oracle: specification --
        /// the refusal is the one fixed sentence with the line's number,
        /// so nothing of what the line holds is ever in it (§6).
        ///
        /// A line that is no account and key, which may be a key alone, is
        /// named by its number and never said.
        #[test]
        fn a_line_without_its_account_is_named_by_its_number_alone(
            accounts in proptest::collection::vec("[a-z_][a-z0-9_-]{0,15}", 0..5),
            keyed in "[A-Za-z0-9+/=]{1,60}",
            place in proptest::num::usize::ANY,
        ) {
            let mut lines: Vec<String> =
                accounts.iter().map(|account| format!("{account}\tb3Blbg==")).collect();
            let at = place % (lines.len() + 1);
            lines.insert(at, keyed);
            proptest::prop_assert_eq!(
                logins(&lines.join("\n")).map(|read| read.len()),
                Err(format!(
                    "logins: line {} is no account and its key, apart by a tab",
                    at + 1
                ))
            );
        }
    }
}
