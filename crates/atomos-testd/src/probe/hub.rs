// SPDX-License-Identifier: Apache-2.0

//! The backup hub that pulls the machine (Q-454), which the prober stands
//! for where `atomos test` hands it one: at the hub's address on the
//! network both are on, OpenSSH's server, which lets in the key the machine
//! fetches its backups back with and runs one program for it -- the hub's
//! endpoint, as the prober stands for it. Asked to list, it pulls first,
//! with the hub's own key from the hub's address: of each dataset the
//! machine lists two snapshots of, the newest as a step from the one before
//! -- which the machine's endpoint sends from that one's bookmark -- and
//! whole, which a fetch is sent. A step that fails fails the list, and so
//! the fetch: a backup restored through the prober was pulled as a hub
//! pulls it.

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use atomos_test_world::unescape;

use super::{Address, Prober, RUN, Stand, run};
use crate::answer::{Running, start};

/// The port the backup's endpoint answers on, a hub's as a machine's.
const PORT: u16 = 2022;

/// The account a machine reaches a hub's endpoint as.
const ACCOUNT: &str = "atomos-backup";

/// The hub as `atomos test` hands it: the network, its address, the
/// machine's there and its name, the hub's private keys and the machine's
/// public halves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Hub {
    network: String,
    address: Ipv4Addr,
    machine: Ipv4Addr,
    name: String,
    pull: String,
    host: String,
    admit: String,
    known: String,
}

impl Hub {
    /// The `hub` file read: a `hub` line, then `pull`, `host`, `admit` and
    /// `known`, each once.
    pub(super) fn read(handed: &str) -> Result<Self, String> {
        let mut hub = None;
        let (mut pull, mut host, mut admit, mut known) = (None, None, None, None);
        for line in handed.lines().filter(|line| !line.is_empty()) {
            let Some((kind, rest)) = line.split_once('\t') else {
                return Err(format!("hub: {line:?} is no kind and fields"));
            };
            match kind {
                "hub" => {
                    let fields: Vec<&str> = rest.split('\t').collect();
                    let [network, address, machine, name] = fields[..] else {
                        return Err(format!(
                            "hub: {line:?} is not the network, the hub's address, the \
                             machine's and its name"
                        ));
                    };
                    let parsed = |field: &str| {
                        field
                            .parse::<Ipv4Addr>()
                            .map_err(|_| format!("hub: {field:?} is no address"))
                    };
                    hub = Some((
                        network.to_owned(),
                        parsed(address)?,
                        parsed(machine)?,
                        name.to_owned(),
                    ));
                }
                "pull" => pull = Some(unescape(rest)),
                "host" => host = Some(unescape(rest)),
                "admit" => admit = Some(rest.to_owned()),
                "known" => known = Some(rest.to_owned()),
                other => return Err(format!("hub: {other:?} is no part of a hub's")),
            }
        }
        let missing = |what: &str| format!("hub: it was handed no {what}");
        let (network, address, machine, name) = hub.ok_or_else(|| missing("hub line"))?;
        Ok(Self {
            network,
            address,
            machine,
            name,
            pull: pull.ok_or_else(|| missing("key to pull with"))?,
            host: host.ok_or_else(|| missing("host key"))?,
            admit: admit.ok_or_else(|| missing("key to let in"))?,
            known: known.ok_or_else(|| missing("host key of the machine's"))?,
        })
    }
}

/// The hub's endpoint, as the prober stands for it: what the machine asked,
/// in `SSH_ORIGINAL_COMMAND`, answered -- `list`, after pulling, and `send`
/// of a dataset's snapshot it holds whole -- and nothing else.
const ENDPOINT: &str = r#"#!/bin/sh
# The backup hub's endpoint, as the prober stands for it (Q-454).
set -eu
at=@AT@
said() {
    printf '%s\n' "TESTD probed hub $*" >> "$at/said"
    printf '%s\n' "TESTD probed hub $*" 2>/dev/null > /dev/console || true
}
reach() {
    ssh -n -T -F /dev/null -b @HUB@ -p @PORT@ -i "$at/pull" -o IdentitiesOnly=yes \
        -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$at/known_hosts" \
        -o GlobalKnownHostsFile=/dev/null -o ConnectTimeout=20 "@ACCOUNT@@@MACHINE@" "$@"
}
set -- ${SSH_ORIGINAL_COMMAND:-}
case ${1:-} in
    list)
        [ "$#" -eq 1 ] || exit 2
        listed=$(reach list)
        for dataset in $(printf '%s\n' "$listed" | sed -n 's/@.*//p' | sort -u); do
            snapshots=$(printf '%s\n' "$listed" | grep "^$dataset@")
            [ "$(printf '%s\n' "$snapshots" | grep -c .)" -ge 2 ] || continue
            newest=$(printf '%s\n' "$snapshots" | tail -n 1)
            before=$(printf '%s\n' "$snapshots" | tail -n 2 | head -n 1)
            snapshot=${newest%% *}
            snapshot=${snapshot#*@}
            base=${before#* }
            base=${base%% *}
            held="$at/held/$dataset"
            mkdir -p "$held"
            [ ! -s "$held/$snapshot" ] || continue
            # A step from the snapshot before, which the machine's endpoint
            # sends from its bookmark; and the snapshot whole, for a fetch.
            reach "send $dataset $snapshot $base" > "$held/$snapshot.step"
            [ -s "$held/$snapshot.step" ]
            reach "send $dataset $snapshot" > "$held/$snapshot.new"
            [ -s "$held/$snapshot.new" ]
            mv "$held/$snapshot.new" "$held/$snapshot"
            printf '%s\n' "$newest" > "$held/listed"
            said "pulled $dataset@$snapshot, a step of $(wc -c < "$held/$snapshot.step") bytes from $base, and whole"
        done
        [ ! -d "$at/held" ] || find "$at/held" -name listed -exec cat {} + ;;
    send)
        [ "$#" -eq 3 ] || exit 2
        case "$2/$3" in *..*|*[!a-zA-Z0-9/._-]*) exit 2 ;; esac
        cat "$at/held/$2/$3"
        said "sent $2@$3" ;;
    *) exit 2 ;;
esac
"#;

/// The account the machine reaches the hub as, in the files laid over the
/// prober's own for its server -- root's powers, as everything the prober
/// runs has them, its shell the one `sshd` runs the endpoint with -- and
/// OpenSSH's own, where the prober's image has none.
fn accounts(passwd: &str, shadow: &str, home: &str) -> (String, String) {
    let mut passwd =
        format!("{passwd}{ACCOUNT}:x:0:0:the backup hub the prober stands for:{home}:/bin/sh\n");
    let shadow = format!("{shadow}{ACCOUNT}:*:20000:0:99999:7:::\n");
    if !passwd.lines().any(|line| line.starts_with("sshd:")) {
        passwd.push_str("sshd:x:65533:65534::/run/sshd:/usr/sbin/nologin\n");
    }
    (passwd, shadow)
}

/// Its server's settings: the hub's address and port, its host key, the
/// key it lets in, which runs the endpoint and nothing else, and no
/// password.
fn settings(hub: &Hub, at: &Path) -> String {
    let at = at.display();
    format!(
        "Port {PORT}\nListenAddress {}\nHostKey {at}/host\nAuthorizedKeysFile {at}/authorized_keys\n\
         PidFile none\nStrictModes no\nUsePAM no\nPasswordAuthentication no\n\
         KbdInteractiveAuthentication no\nPermitRootLogin forced-commands-only\n\
         AllowUsers {ACCOUNT}\nLogLevel VERBOSE\n",
        hub.address
    )
}

/// Where the hub's stand-in is laid out and how its commands are run: its
/// directory, the directory the prober's own accounts are read from, and
/// the runner of a command and the starter of a server -- the prober's
/// own, or a test's.
pub(super) struct Laid {
    pub(super) at: PathBuf,
    pub(super) etc: PathBuf,
    pub(super) run: Runner,
    pub(super) start: Starter,
}

/// What runs a command, and says what it printed or why it failed.
pub(super) type Runner = Box<dyn Fn(&[&str]) -> Result<String, String>>;

/// What starts a server, kept running until it is dropped.
pub(super) type Starter = Box<dyn Fn(&[&str]) -> Result<Running, String>>;

/// The stand-in as the prober lays it out: below its run directory, over
/// its own accounts, its commands run as every other of its.
pub(super) fn on_the_prober() -> Laid {
    Laid {
        at: Path::new(RUN).join("hub"),
        etc: PathBuf::from("/etc"),
        run: Box::new(run),
        start: Box::new(start),
    }
}

impl Prober {
    /// The hub `handed` names, stood for on its network (Q-454), as `laid`
    /// says: its address beside the prober's own there, its keys and the
    /// machine's in a directory only root reads, and its server started in
    /// the network's namespace, over the prober's accounts with its own
    /// laid on them. None where nothing was handed.
    pub(super) fn hubbed(&mut self, handed: &str, laid: &Laid) -> Result<(), String> {
        if handed.trim().is_empty() {
            return Ok(());
        }
        let hub = Hub::read(handed)?;
        let side = self.side(&hub.network).cloned();
        let Some(side) = side else {
            return Err(format!(
                "hub: the prober stands on no network {}",
                hub.network
            ));
        };
        let (Address::Static { prefix, .. }, Stand::Beside { .. } | Stand::Server { .. }) =
            (side.network.address, side.stand)
        else {
            return Err(format!(
                "hub: {} is no network the prober has an address of its own on beside the \
                 machine's",
                hub.network
            ));
        };
        let address = format!("{}/{prefix}", hub.address);
        let namespace = side.namespace.as_str();
        (laid.run)(&[
            "ip", "-n", namespace, "addr", "replace", &address, "dev", "wire",
        ])?;
        let at = laid.at.to_string_lossy().into_owned();
        let said = |what: &Path, error: &std::io::Error| {
            format!("{}: {}", what.display(), atomos_error::said(error))
        };
        std::fs::create_dir_all(&laid.at).map_err(|error| said(&laid.at, &error))?;
        (laid.run)(&["chmod", "0700", &at])?;
        let read = |name: &str| {
            let file = laid.etc.join(name);
            std::fs::read_to_string(&file).map_err(|error| said(&file, &error))
        };
        let (passwd, shadow) = accounts(&read("passwd")?, &read("shadow")?, &at);
        let endpoint = ENDPOINT
            .replace("@AT@", &at)
            .replace("@HUB@", &hub.address.to_string())
            .replace("@PORT@", &PORT.to_string())
            .replace("@ACCOUNT@", ACCOUNT)
            .replace("@MACHINE@", &hub.machine.to_string());
        let admitted = format!("restrict,command=\"{at}/endpoint\" {}\n", hub.admit);
        let known = format!("[{}]:{PORT} {}\n", hub.machine, hub.known);
        let settings = settings(&hub, &laid.at);
        for (name, contents, mode) in [
            ("pull", hub.pull.as_str(), "0600"),
            ("host", hub.host.as_str(), "0600"),
            ("authorized_keys", &admitted, "0600"),
            ("known_hosts", &known, "0600"),
            ("sshd_config", &settings, "0600"),
            ("passwd", &passwd, "0644"),
            ("shadow", &shadow, "0600"),
            ("endpoint", &endpoint, "0700"),
        ] {
            let path = laid.at.join(name);
            std::fs::write(&path, contents).map_err(|error| said(&path, &error))?;
            (laid.run)(&["chmod", mode, &path.to_string_lossy()])?;
        }
        let started = format!(
            "mkdir -p /run/sshd && mount --bind {at}/passwd /etc/passwd && mount --bind \
             {at}/shadow /etc/shadow && exec /usr/sbin/sshd -D -e -f {at}/sshd_config 2>> \
             {at}/sshd.log"
        );
        let argv = ["ip", "netns", "exec", namespace, "sh", "-c", &started];
        self.running.push((laid.start)(&argv)?);
        println!(
            "TESTD probing: the backup hub of {} at {}:{PORT} on {}",
            hub.name, hub.address, hub.network
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{ENDPOINT, Hub, accounts, settings};

    const HANDED: &str = "hub\tlab\t10.9.0.2\t10.9.0.20\tfiles\npull\tline one\\nline two\nhost\tthe host's\n\
                          admit\tssh-ed25519 AAAA backup_restore_files\n\
                          known\tssh-ed25519 BBBB backup_host_files\n";

    /// A prober standing beside the machine on `lab` -- or as `stand` says
    /// -- and a hub laid out in `directory` as a test lays it: each command
    /// it runs kept, the one beginning with `refused` refused, and its
    /// server `true`, or nothing it can start.
    fn laid_out(
        directory: &std::path::Path,
        refused: &'static str,
        starts: bool,
    ) -> (super::Laid, std::rc::Rc<std::cell::RefCell<Vec<String>>>) {
        let ran = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let kept = std::rc::Rc::clone(&ran);
        let laid = super::Laid {
            at: directory.join("hub"),
            etc: directory.join("etc"),
            run: Box::new(move |argv: &[&str]| {
                let line = argv.join(" ");
                kept.borrow_mut().push(line.clone());
                if !refused.is_empty() && line.starts_with(refused) {
                    Err(format!("{line}: refused"))
                } else {
                    Ok(String::new())
                }
            }),
            start: Box::new(move |_: &[&str]| {
                crate::answer::start(&[if starts { "true" } else { "/nonexistent/sshd" }])
            }),
        };
        (laid, ran)
    }

    fn beside_on_lab(stand: super::Stand) -> super::Prober {
        let mut prober = super::super::tests::standing_nowhere();
        prober.sides.push(super::super::Side {
            network: super::super::Network {
                name: "lab".to_owned(),
                provider: false,
                address: super::Address::Static {
                    address: "10.9.0.20".parse().expect("an address"),
                    prefix: 24,
                },
                vlan: None,
                internet: super::super::Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "lab".to_owned(),
            stand,
            named: None,
            another: None,
        });
        prober
    }

    #[test]
    fn the_hub_is_laid_out_beside_the_prober_on_its_network_and_its_server_started() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        std::fs::create_dir_all(at.join("etc")).expect("made");
        std::fs::write(at.join("etc/passwd"), "root:x:0:0::/root:/bin/sh\n").expect("written");
        std::fs::write(at.join("etc/shadow"), "root:*:1::::::\n").expect("written");
        let beside = || {
            beside_on_lab(super::Stand::Beside {
                own: "10.9.0.1".parse().expect("an address"),
            })
        };
        // Nothing handed: nothing done.
        let (laid, ran) = laid_out(at, "", true);
        let mut prober = beside();
        prober.hubbed("", &laid).expect("nothing");
        assert!(ran.borrow().is_empty() && prober.running.is_empty());
        // Handed: its address on the network's wire, its files, its server.
        prober.hubbed(HANDED, &laid).expect("stood for");
        let commands = ran.borrow().clone();
        assert_eq!(commands[0], "ip -n lab addr replace 10.9.0.2/24 dev wire");
        assert!(commands.contains(&format!("chmod 0700 {}", at.join("hub").display())));
        assert!(commands.contains(&format!("chmod 0700 {}", at.join("hub/endpoint").display())));
        assert_eq!(prober.running.len(), 1);
        let read = |name: &str| std::fs::read_to_string(at.join("hub").join(name)).expect(name);
        assert_eq!(read("pull"), "line one\nline two");
        assert_eq!(
            read("authorized_keys"),
            format!(
                "restrict,command=\"{}/endpoint\" ssh-ed25519 AAAA backup_restore_files\n",
                at.join("hub").display()
            )
        );
        assert_eq!(
            read("known_hosts"),
            "[10.9.0.20]:2022 ssh-ed25519 BBBB backup_host_files\n"
        );
        assert!(read("passwd").contains("\natomos-backup:x:0:0:"));
        assert!(read("endpoint").contains("atomos-backup@10.9.0.20"));
        assert!(read("sshd_config").starts_with("Port 2022\nListenAddress 10.9.0.2\n"));
    }

    #[test]
    fn a_hub_the_prober_cannot_stand_for_is_said_and_nothing_is_started() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let refused = |prober: &mut super::Prober, laid: &super::Laid, handed: &str| {
            let why = prober.hubbed(handed, laid).expect_err("refused");
            assert!(prober.running.is_empty(), "{why}");
            why
        };
        let beside = || {
            beside_on_lab(super::Stand::Beside {
                own: "10.9.0.1".parse().expect("an address"),
            })
        };
        let (laid, _) = laid_out(at, "", true);
        assert!(refused(&mut beside(), &laid, "hub").contains("is no kind and fields"));
        let elsewhere = HANDED.replace("hub\tlab", "hub\tother");
        assert!(refused(&mut beside(), &laid, &elsewhere).contains("stands on no network other"));
        let client = refused(&mut beside_on_lab(super::Stand::Client), &laid, HANDED);
        assert!(
            client.contains("no network the prober has an address of its own on"),
            "{client}"
        );
        // Its address refused; its accounts not there to read.
        let (refusing, _) = laid_out(at, "ip -n lab", true);
        assert!(refused(&mut beside(), &refusing, HANDED).contains("refused"));
        assert!(refused(&mut beside(), &laid, HANDED).contains("passwd"));
        std::fs::create_dir_all(at.join("etc")).expect("made");
        std::fs::write(at.join("etc/passwd"), "").expect("written");
        assert!(refused(&mut beside(), &laid, HANDED).contains("shadow"));
        std::fs::write(at.join("etc/shadow"), "").expect("written");
        // A file it cannot write, a directory it cannot make, a mode it
        // cannot give, a server it cannot start.
        std::fs::create_dir_all(at.join("hub/pull")).expect("made");
        assert!(refused(&mut beside(), &laid, HANDED).contains("pull"));
        std::fs::remove_dir(at.join("hub/pull")).expect("removed");
        let (chmod, _) = laid_out(at, "chmod 0600", true);
        assert!(refused(&mut beside(), &chmod, HANDED).contains("refused"));
        let (unstarted, _) = laid_out(at, "", false);
        assert!(refused(&mut beside(), &unstarted, HANDED).contains("could not be started"));
        std::fs::remove_dir_all(at.join("hub")).expect("removed");
        std::fs::write(at.join("hub"), "").expect("a file where the directory would be");
        assert!(refused(&mut beside(), &laid, HANDED).contains("hub"));
    }

    #[test]
    fn on_the_prober_it_is_laid_out_below_the_prober_s_run_directory() {
        let laid = super::on_the_prober();
        assert_eq!(laid.at, std::path::Path::new(super::RUN).join("hub"));
        assert_eq!(laid.etc, std::path::Path::new("/etc"));
        // The prober's own runner, which says a command that fails.
        assert!((laid.run)(&["false"]).is_err());
        assert!((laid.start)(&["/nonexistent/sshd"]).is_err());
    }

    #[test]
    fn a_hub_is_read_whole_and_nothing_less_or_else() {
        let hub = Hub::read(HANDED).expect("read");
        assert_eq!(hub.network, "lab");
        assert_eq!(hub.address.to_string(), "10.9.0.2");
        assert_eq!(hub.machine.to_string(), "10.9.0.20");
        assert_eq!(hub.name, "files");
        assert_eq!(hub.pull, "line one\nline two");
        assert_eq!(hub.admit, "ssh-ed25519 AAAA backup_restore_files");
        for (handed, said) in [
            ("hub", "is no kind and fields"),
            ("hub\tlab\t10.9.0.2", "is not the network"),
            (
                "hub\tlab\tkeeper\t10.9.0.20\tfiles",
                "\"keeper\" is no address",
            ),
            ("other\tthing", "is no part of a hub's"),
            ("pull\tkey", "no hub line"),
        ] {
            let why = Hub::read(handed).expect_err(handed);
            assert!(why.contains(said), "{handed}: {why}");
        }
        for (part, what) in [
            ("pull", "key to pull with"),
            ("host", "host key"),
            ("admit", "key to let in"),
            ("known", "host key of the machine's"),
        ] {
            let without: String = HANDED
                .lines()
                .filter(|line| !line.starts_with(&format!("{part}\t")))
                .flat_map(|line| [line, "\n"])
                .collect();
            let why = Hub::read(&without).expect_err(part);
            assert!(why.contains(what), "{part}: {why}");
        }
    }

    #[test]
    fn the_hub_s_account_is_laid_over_the_prober_s_and_sshd_s_where_it_has_none() {
        let (passwd, shadow) =
            accounts("root:x:0:0::/root:/bin/sh\n", "root:*:1::::::\n", "/run/x");
        assert!(passwd.contains(
            "\natomos-backup:x:0:0:the backup hub the prober stands for:/run/x:/bin/sh\n"
        ));
        assert!(passwd.contains("\nsshd:x:65533:65534::/run/sshd:/usr/sbin/nologin\n"));
        assert!(shadow.ends_with("atomos-backup:*:20000:0:99999:7:::\n"));
        let (passwd, _) = accounts(
            "sshd:x:100:65534::/run/sshd:/usr/sbin/nologin\n",
            "",
            "/run/x",
        );
        assert_eq!(
            passwd
                .lines()
                .filter(|line| line.starts_with("sshd:"))
                .count(),
            1
        );
        let hub = Hub::read(HANDED).expect("read");
        let written = settings(&hub, std::path::Path::new("/run/atomos-probe/hub"));
        assert!(
            written.starts_with("Port 2022\nListenAddress 10.9.0.2\n"),
            "{written}"
        );
        assert!(written.contains("PermitRootLogin forced-commands-only\n"));
        assert!(written.contains("AllowUsers atomos-backup\n"));
    }

    /// The endpoint, run by `sh` with `ssh` standing for the machine's
    /// endpoint: a list of each request, what it answers from files.
    #[test]
    fn the_endpoint_pulls_a_step_and_whole_before_it_lists_and_sends_only_what_it_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let bin = at.join("bin");
        std::fs::create_dir_all(&bin).expect("made");
        let machine = at.join("machine");
        std::fs::create_dir_all(&machine).expect("made");
        atomos_testkit::executable::write(
            bin.join("ssh"),
            format!(
                "#!/bin/sh\nfor last; do :; done\necho \"$last\" >> {m}/asked\n\
                 case $last in list) cat {m}/listed ;; send*) [ ! -e {m}/refuses ] || exit 3; echo \"stream $last\" ;; esac\n",
                m = machine.display()
            ),
            0o755,
        );
        let endpoint = ENDPOINT
            .replace("@AT@", &at.display().to_string())
            .replace("@HUB@", "10.9.0.2")
            .replace("@PORT@", "2022")
            .replace("@ACCOUNT@", "atomos-backup")
            .replace("@MACHINE@", "10.9.0.20");
        let run = |asked: &str| {
            std::process::Command::new("sh")
                .arg("-c")
                .arg(&endpoint)
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .env("SSH_ORIGINAL_COMMAND", asked)
                .output()
                .expect("ran")
        };
        let listed = |text: &str| std::fs::write(machine.join("listed"), text).expect("written");
        // One snapshot: nothing to step from, nothing held, nothing listed.
        listed("data/srv@atomos-20261215T020000Z 11 sig\ndata/srv#atomos-20261215T020000Z 11\n");
        let ran = run("list");
        assert!(ran.status.success());
        assert_eq!(String::from_utf8_lossy(&ran.stdout), "");
        // Two: a step from the one before, then whole; listed and sent.
        listed(
            "data/srv@atomos-20261215T020000Z 11 sig\ndata/srv@atomos-20261216T020000Z 12 sig2\n\
             data/srv#atomos-20261215T020000Z 11\n",
        );
        let ran = run("list");
        assert!(
            ran.status.success(),
            "{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&ran.stdout),
            "data/srv@atomos-20261216T020000Z 12 sig2\n"
        );
        let asked = std::fs::read_to_string(machine.join("asked")).expect("asked");
        assert!(
            asked.ends_with("list\nsend data/srv atomos-20261216T020000Z 11\nsend data/srv atomos-20261216T020000Z\n"),
            "{asked}"
        );
        let said = std::fs::read_to_string(at.join("said")).expect("said");
        assert!(
            said.contains("pulled data/srv@atomos-20261216T020000Z, a step of"),
            "{said}"
        );
        let sent = run("send data/srv atomos-20261216T020000Z");
        assert_eq!(
            String::from_utf8_lossy(&sent.stdout),
            "stream send data/srv atomos-20261216T020000Z\n"
        );
        // Held already: listed without pulling again.
        run("list");
        let again = std::fs::read_to_string(machine.join("asked")).expect("asked");
        assert_eq!(again.matches("send ").count(), 2, "{again}");
        // A step the machine refuses fails the list.
        listed(
            "data/srv@atomos-20261216T020000Z 12 sig2\ndata/srv@atomos-20261217T020000Z 13 sig3\n",
        );
        std::fs::write(machine.join("refuses"), "").expect("written");
        assert!(!run("list").status.success());
        // What it does not answer, and what it holds not.
        for asked in [
            "",
            "list more",
            "send data/srv",
            "send ../x y",
            "destroy data/srv x",
            "send data/srv atomos-20261219T020000Z",
        ] {
            assert!(!run(asked).status.success(), "{asked}");
        }
    }
}
