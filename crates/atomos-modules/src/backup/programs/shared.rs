// SPDX-License-Identifier: Apache-2.0

//! The one connection a pull or a fetch makes ([`REACHED`]): counted where
//! it arrives, however many datasets go over it, and what is left where it
//! cannot be made or ends early.

/// What every program of the backup's reaches an endpoint with: OpenSSH's
/// client, told nothing but what this says -- the key, the one host key it
/// accepts for the address, the cryptography register's key exchange,
/// cipher, MAC and kind of host key, and no agent, no forwarding, no prompt
/// -- and reading nothing of its own input (`-n`), which is the list a
/// program's loop reads.
///
/// One connection a run, made once by `connect <address>`, which fails
/// where it cannot be: every list and every transfer is a session on it
/// (`reach <address> <request>`), so that no number of datasets reaches the
/// firewall's ceiling on new connections
/// ([`BACKUP`](atomos_config::openings::BACKUP)), which resets one past it.
/// Its socket is in the unit's own runtime directory, which the program
/// stands in from then on: its name is then as short whatever the unit's,
/// where a socket's path holds 107 bytes. A session never makes a connection
/// of its own where the one is gone: the way it would take is `false`.
/// `connected <address>` says whether the one still stands, and it is closed
/// however the program ends.
pub(super) const REACHED: &str = r#"client() {
    ssh -n -T -F /dev/null -p @PORT@ -i "$CREDENTIALS_DIRECTORY/@KEY@" -o IdentitiesOnly=yes \
        -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=@KNOWN_HOSTS@ \
        -o GlobalKnownHostsFile=/dev/null -o ForwardAgent=no -o ForwardX11=no \
        -o ClearAllForwardings=yes -o ServerAliveInterval=30 -o KexAlgorithms=@KEX@ \
        -o Ciphers=@CIPHERS@ -o MACs=@MACS@ -o HostKeyAlgorithms=@HOST_KEY@ \
        -S ./connection "$@"
}
connected() { client -O check "@ENDPOINT_ACCOUNT@@$1" 2>/dev/null; }
connect() {
    cd "$RUNTIME_DIRECTORY"
    reached=$1
    trap 'client -O exit "@ENDPOINT_ACCOUNT@@$reached" 2>/dev/null || true' EXIT
    client -M -N -f "@ENDPOINT_ACCOUNT@@$1" && connected "$1"
}
reach() { client -o ProxyCommand=false "@ENDPOINT_ACCOUNT@@$1" "$2"; }"#;

#[cfg(test)]
mod tests {
    use atomos_cryptography::policy::SSH;

    use super::super::program;
    use super::super::tests::{
        MONDAY, Machine, TREE, backed_up, days_after, fetched, pulled, site, snapshotted, told,
    };

    /// The moment after [`MONDAY`] the tests snapshot at, a day later.
    const TUESDAY: &str = "20261216T020000Z";

    /// The datasets of `files`' pool beside `srv` and the journal's: with them
    /// the pool sends eight, more than the five connections the firewall lets
    /// one client start at once.
    const MORE: [&str; 6] = ["one", "two", "three", "four", "five", "six"];

    /// How `srv` and [`MORE`] are fetched below the pool.
    fn staged(name: &str) -> String {
        format!("data/atomos-restore/{name}")
    }

    /// `files` with [`MORE`] of the pool's key beside `srv`, and its hub, whose
    /// tree has a place for each.
    fn site_of_many() -> (Machine, Machine) {
        let (machine, hub) = site();
        let mut datasets = format!(
            "srv {} pool\natomos-journal /var/log/journal early\n",
            machine.at().join("srv").display()
        );
        let mut tree = TREE[1..].join(" ");
        for name in MORE {
            let path = machine.at().join(name);
            std::fs::create_dir_all(path.join(".atomos-backup")).expect("made");
            datasets = format!("{datasets}{name} {} pool\n", path.display());
            let dataset = format!("data/{name}");
            machine.zfs(&[
                "create",
                "-o",
                "encryption=aes-256-gcm",
                "-o",
                "keyformat=raw",
                "-o",
                &format!("encryptionroot={dataset}"),
                "-o",
                &format!("mountpoint={}", path.display()),
                &dataset,
            ]);
            let place = format!("backups/atomos-backups/files/data/{name}");
            hub.zfs(&[
                "create",
                "-u",
                "-o",
                "mountpoint=none",
                "-o",
                "readonly=on",
                &place,
            ]);
            tree = format!("{tree} {place}");
        }
        machine.write("etc/datasets/data", &datasets);
        hub.write(
            "etc/sources/files",
            &format!(
                "address=10.9.0.20\npools=\"data\"\ntree=\"{tree}\"\naccount=atomos-receive-1\n"
            ),
        );
        (machine, hub)
    }

    /// How many connections reached `machine` since this was last asked.
    fn connections(machine: &Machine) -> usize {
        let at = machine.at().join("connections");
        let made = std::fs::read_to_string(&at).unwrap_or_default();
        machine.write("connections", "");
        made.lines().count()
    }

    /// `program` of `machine` as it was before it shared a connection: none
    /// made for the run, and each request on one of its own.
    fn unshared(machine: &Machine, program: &str) {
        let at = machine.at().join("bin").join(program);
        let text = std::fs::read_to_string(&at).expect("the program");
        let made = "client -M -N -f \"atomos-backup@$1\" && connected \"$1\"";
        let way = "-o ProxyCommand=false ";
        assert!(text.contains(made) && text.contains(way), "{text}");
        let text = text.replace(made, ":").replace(way, "");
        atomos_testkit::executable::write(at, text, 0o755);
    }

    /// Every snapshot `hub` holds of `files`.
    fn held(hub: &Machine) -> Vec<String> {
        hub.zfs(&["list", "-H", "-o", "name", "-t", "snapshot", "-r", TREE[1]])
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// Verifies: REQ-BACKUP-220.
    /// Requirement: a pull and a fetch make one connection each, however many
    /// datasets go over it: past five at once the firewall resets a new one,
    /// and the pull would end there. Technique: boundary (eight datasets, over
    /// the five), differential against the program that shares none. Oracle:
    /// the connections the far machine counted, and the datasets received.
    #[test]
    fn a_pull_and_a_fetch_of_eight_datasets_make_one_connection_each() {
        let (machine, hub) = site_of_many();
        snapshotted(&machine, MONDAY);
        connections(&machine);
        pulled(&hub);
        assert_eq!(connections(&machine), 1, "the pull's");
        assert_eq!(held(&hub).len(), MORE.len() + 2, "{:?}", held(&hub));
        connections(&hub);
        fetched(&machine, "newest");
        assert_eq!(connections(&hub), 1, "the fetch's");
        for name in MORE.iter().chain(&["srv"]) {
            assert!(machine.holds(&staged(name)), "{name}");
        }
        assert!(
            !hub.at().join("runtime/connection").exists()
                && !machine.at().join("runtime/connection").exists(),
            "each connection closed as its run ended"
        );
        // The breaker: a connection a request, which the count tells.
        unshared(&hub, "pull-a-backup");
        unshared(&machine, "fetch-a-restore");
        snapshotted(&machine, days_after(MONDAY, 1, TUESDAY));
        pulled(&hub);
        assert_eq!(connections(&machine), MORE.len() + 3, "its list, and each");
        fetched(&machine, "newest");
        assert_eq!(connections(&hub), MORE.len() + 2, "its list, and each");
    }

    /// Verifies: REQ-BACKUP-221.
    /// Requirement: a transfer that ends empty or early is never a snapshot
    /// pulled, and a pull whose connection cannot be made, or ends, touches
    /// nothing the hub holds. Technique: fault injection (the connection ended
    /// before the list, in it, and at the first and a later transfer, each
    /// empty and within its stream), partition. Oracle: what the hub holds
    /// before and after, and after the next pull.
    #[test]
    fn a_pull_whose_connection_ends_counts_nothing_cut_short_and_keeps_what_is_held() {
        for (answered, bytes, received) in [(0, 40, 0), (1, 20, 0), (4, 0, 3), (4, 20, 3)] {
            let (machine, hub) = site_of_many();
            snapshotted(&machine, MONDAY);
            pulled(&hub);
            let before = held(&hub);
            snapshotted(&machine, days_after(MONDAY, 1, TUESDAY));
            hub.write("far/10.9.0.20.lost", &format!("{answered} {bytes}\n"));
            connections(&machine);
            let pull = hub.run("pull-a-backup", &["files"], None);
            let why = format!("lost after {answered} and {bytes} bytes: {}", told(&pull));
            assert!(!pull.status.success(), "{why}");
            assert_eq!(connections(&machine), 1, "none made after it: {why}");
            let after = held(&hub);
            assert!(before.iter().all(|one| after.contains(one)), "{why}");
            assert_eq!(after.len(), before.len() + received, "{why}");
            std::fs::remove_file(hub.at().join("far/10.9.0.20.lost")).expect("removed");
            pulled(&hub);
            assert_eq!(held(&hub).len(), 2 * before.len(), "the next pull: {why}");
        }
        let (machine, hub) = backed_up();
        let before = held(&hub);
        std::fs::remove_file(hub.at().join("far/10.9.0.20")).expect("unreached");
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1), "{}", told(&pull));
        assert!(
            told(&pull).contains("<3>files is not reached at 10.9.0.20: nothing is pulled"),
            "{}",
            told(&pull)
        );
        assert_eq!(held(&hub), before);
        drop(machine);
    }

    /// Verifies: REQ-BACKUP-221. Escape: ESC-97.
    /// Requirement: a fetch destroys nothing because a connection failed: what
    /// an earlier fetch left stays where the hub is not reached or ends within
    /// its list, and what this one fetched stays where the connection ends
    /// later; none of a stream cut short is there. Technique: fault injection,
    /// partition (not reached; ended within the list; ended at a transfer,
    /// empty and within its stream). Oracle: what the staging holds.
    #[test]
    fn a_fetch_whose_connection_fails_destroys_nothing_and_ends_failed() {
        let (machine, hub) = site_of_many();
        snapshotted(&machine, MONDAY);
        pulled(&hub);
        fetched(&machine, "newest");
        let whole = |machine: &Machine| {
            MORE.iter()
                .chain(&["srv"])
                .filter(|name| machine.holds(&staged(name)))
                .count()
        };
        assert_eq!(whole(&machine), MORE.len() + 1);
        let far = std::fs::read_to_string(machine.at().join("far/10.9.0.2")).expect("read");
        std::fs::remove_file(machine.at().join("far/10.9.0.2")).expect("unreached");
        let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
        assert_eq!(whole(&machine), MORE.len() + 1, "not reached");
        assert_eq!(fetch.status.code(), Some(1), "{}", told(&fetch));
        assert!(
            told(&fetch)
                .contains("<3>the hub is not reached at 10.9.0.2: nothing of data is fetched"),
            "{}",
            told(&fetch)
        );
        machine.write("far/10.9.0.2", &far);
        for bytes in [0, 40] {
            machine.write("far/10.9.0.2.lost", &format!("0 {bytes}\n"));
            let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
            assert!(!fetch.status.success(), "{}", told(&fetch));
            assert_eq!(whole(&machine), MORE.len() + 1, "{}", told(&fetch));
        }
        for bytes in [0, 20] {
            machine.write("far/10.9.0.2.lost", &format!("4 {bytes}\n"));
            let fetch = machine.run("fetch-a-restore", &["data", "newest"], None);
            assert_eq!(fetch.status.code(), Some(1), "{}", told(&fetch));
            assert!(
                told(&fetch).contains("<3>the connection to the hub ended before data/"),
                "{}",
                told(&fetch)
            );
            assert_eq!(whole(&machine), 3, "three were whole: {}", told(&fetch));
            assert_eq!(
                machine.property("data/atomos-restore", "atomos:restore-moment"),
                "-",
                "no moment of a fetch that failed"
            );
        }
        std::fs::remove_file(machine.at().join("far/10.9.0.2.lost")).expect("removed");
        fetched(&machine, "newest");
        assert_eq!(whole(&machine), MORE.len() + 1, "the next fetch");
    }

    /// Verifies: REQ-SEC-253. Technique: differential. Oracle:
    /// specification (the cryptography register's SSH rows), read by
    /// the image's own OpenSSH.
    ///
    /// What every program of the backup's asks an endpoint for, as the
    /// image's OpenSSH -- Debian's, pinned (decision 0077) -- reads the
    /// options it reaches one with (`ssh -G`): the register's key
    /// exchange, cipher and MAC, each whole, and the one kind of key a
    /// machine makes as the only host key it takes.
    #[test]
    #[ignore = "an oracle: needs the pinned ssh, and the mechanism stage runs it"]
    fn the_image_s_openssh_reads_the_client_s_options_as_the_register_s_lists() {
        let reach = program(super::REACHED);
        let words: Vec<&str> = reach.split_whitespace().collect();
        let options: Vec<&str> = words
            .windows(2)
            .filter(|pair| pair[0] == "-o")
            .map(|pair| pair[1])
            .collect();
        assert!(
            options
                .iter()
                .any(|option| option.starts_with("KexAlgorithms=")),
            "{reach}"
        );
        let read = atomos_testkit::run::pinned("ssh")
            .args(["-G", "-F", "/dev/null"])
            .args(options.iter().flat_map(|option| ["-o", option]))
            .arg("atomos-backup@192.0.2.1")
            .output()
            .expect("unshare runs");
        let said = String::from_utf8_lossy(&read.stdout);
        assert!(
            read.status.success(),
            "{said}{}",
            String::from_utf8_lossy(&read.stderr)
        );
        for (keyword, list) in [
            ("kexalgorithms", SSH.key_exchange),
            ("ciphers", SSH.ciphers),
            ("macs", SSH.macs),
            ("hostkeyalgorithms", SSH.key),
        ] {
            let line = format!("{keyword} {list}");
            assert!(
                said.lines().any(|read| read == line),
                "{line:?} in:\n{said}"
            );
        }
    }
}
