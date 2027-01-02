// SPDX-License-Identifier: Apache-2.0

//! The endpoint's answers in each scope over a model of ZFS's, and both
//! sides over mutual TLS on the loopback.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

use atomos_backup_endpoint_interface::{Dataset, List, Listed};

use crate::scope::{self, Reach};
use crate::store::{Marked, Sent, Store, Taken, Unanswered, Unsent};

/// How a test's world judges its peers' keys: not at all, since its own
/// keys issued every certificate in it, which no list names and no register
/// holds (decision 0415; a test of the source's own is atomos-cryptography's).
fn unchecked() -> atomos_cryptography::tls::revocation::Checked {
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    Checked::Not(Unchecked::TestAuthority)
}

/// A model of ZFS's: datasets with their snapshots, bookmarks and
/// children; what a send writes; and what each send did to its hold, in
/// order.
#[derive(Default)]
struct Model {
    /// Each dataset's snapshots, oldest first.
    snapshots: BTreeMap<String, Vec<Taken>>,
    /// Each dataset's bookmarks.
    bookmarks: BTreeMap<String, Vec<Marked>>,
    /// Each dataset's filesystems right below it.
    children: BTreeMap<String, Vec<String>>,
    /// The datasets that are not sealed as a machine's raw stream leaves
    /// them: every other is.
    unsealed: BTreeSet<String>,
    /// What every send did, in order: the snapshot held, what it wrote
    /// while it stood, the hold let go.
    events: RefCell<Vec<String>>,
    /// The bytes after which a send fails, as a client gone would make it.
    cut_after: Option<usize>,
    /// Whether ZFS refuses to hold what is sent.
    unheld: bool,
    /// Whether ZFS fails a send after the bytes of [`Model::cut_after`],
    /// as a pool's I/O error makes it, rather than the client going.
    failing: bool,
    /// Whether ZFS answers no list of snapshots.
    unanswering: bool,
}

/// A snapshot `short` of `dataset`, its GUID, its transaction group, a size
/// of its own and its signature.
fn taken(dataset: &str, short: &str, guid: u64, createtxg: u64, signed: Option<&str>) -> Taken {
    Taken {
        dataset: dataset.to_owned(),
        short: short.to_owned(),
        guid,
        createtxg,
        // A size of its own for each, told apart in the list.
        referenced: createtxg * 1024,
        signed: signed.map(str::to_owned),
    }
}

impl Store for Model {
    fn snapshots(&self, dataset: &str) -> Result<Vec<Taken>, Unanswered> {
        if self.unanswering {
            return Err(Unanswered("ZFS did not answer".to_owned()));
        }
        Ok(self.snapshots.get(dataset).cloned().unwrap_or_default())
    }

    fn bookmarks(&self, dataset: &str) -> Result<Vec<Marked>, Unanswered> {
        Ok(self.bookmarks.get(dataset).cloned().unwrap_or_default())
    }

    fn children(&self, dataset: &str) -> Result<Vec<String>, Unanswered> {
        Ok(self.children.get(dataset).cloned().unwrap_or_default())
    }

    fn sealed(&self, dataset: &str) -> Result<bool, Unanswered> {
        Ok(!self.unsealed.contains(dataset))
    }

    fn send(&self, sent: &Sent, to: &mut (dyn Write + Send)) -> Result<(), Unsent> {
        let snapshot = sent.snapshot();
        if self.unheld {
            return Err(Unsent::Unbegun(Unanswered(format!(
                "{snapshot} could not be held"
            ))));
        }
        self.events.borrow_mut().push(format!("held {snapshot}"));
        let stream = format!("stream of {sent:?}\n");
        let written = match self.cut_after {
            Some(cut) => to.write_all(&stream.as_bytes()[..cut]).and_then(|()| {
                Err(std::io::Error::other(if self.failing {
                    "an I/O error of the pool's"
                } else {
                    "the client went"
                }))
            }),
            None => to.write_all(stream.as_bytes()),
        };
        self.events
            .borrow_mut()
            .push(format!("wrote while {snapshot} was held"));
        // Let go however the send ends, as the kernel lets go of a hold
        // whose descriptor is closed.
        self.events.borrow_mut().push(format!("let go {snapshot}"));
        written.map_err(|error| {
            let said = atomos_error::said(&error);
            if self.failing {
                Unsent::Failed(said)
            } else {
                Unsent::Cut(said)
            }
        })
    }
}

/// A machine's two datasets of the pool `data`, snapshotted twice and
/// bookmarked, one snapshot of another name besides.
fn machine() -> Model {
    let mut model = Model::default();
    model.snapshots.insert(
        "data/files".to_owned(),
        vec![
            taken(
                "data/files",
                "atomos-20261214T020000Z",
                11,
                100,
                Some("QQ=="),
            ),
            taken("data/files", "by-hand", 12, 105, None),
            taken(
                "data/files",
                "atomos-20261215T020000Z",
                13,
                110,
                Some("no base64!"),
            ),
        ],
    );
    model.bookmarks.insert(
        "data/files".to_owned(),
        vec![
            Marked {
                short: "atomos-20261215T020000Z".to_owned(),
                guid: 13,
                createtxg: 110,
            },
            Marked {
                short: "atomos-20261214T020000Z".to_owned(),
                guid: 11,
                createtxg: 100,
            },
        ],
    );
    model
}

/// `text` as a dataset.
fn dataset(text: &str) -> Dataset {
    text.parse().expect("a dataset")
}

/// Verifies: REQ-BACKUP-6, REQ-BACKUP-208, REQ-BACKUP-212. Technique:
/// partition. Oracle: specification -- docs/modules/backup.md's list: of
/// each dataset the machine sends, its snapshots of the backup's with their
/// GUIDs, sizes and signatures, oldest first,
/// then its bookmarks of the backup's, oldest first; a signature the
/// grammar does not take listed as none.
#[test]
fn a_machine_lists_its_own_snapshots_then_its_bookmarks_oldest_first() {
    let model = machine();
    let sent = [dataset("data/files"), dataset("data/empty")];
    let listed = scope::listed(&Reach::Own(&sent), &model).expect("listed");
    assert_eq!(
        listed.text(),
        "data/files@atomos-20261214T020000Z 11 102400 QQ==\n\
         data/files@atomos-20261215T020000Z 13 112640 -\n\
         data/files#atomos-20261214T020000Z 11\n\
         data/files#atomos-20261215T020000Z 13\n"
    );
}

/// A hub's part of the machine `files`: `data/files` received in two
/// generations, the name of 2026-12-15 in both, and a dataset of no
/// backup's name beside it.
fn hub() -> Model {
    let below = "tank/atomos-backups/files";
    let mut model = Model::default();
    model
        .children
        .insert(below.to_owned(), vec![format!("{below}/data")]);
    model.children.insert(
        format!("{below}/data"),
        vec![
            format!("{below}/data/files"),
            format!("{below}/data/Not-One"),
        ],
    );
    model.children.insert(
        format!("{below}/data/files"),
        vec![
            format!("{below}/data/files/atomos-20261214T020000Z"),
            format!("{below}/data/files/atomos-20261215T020000Z"),
            format!("{below}/data/files/atomos-20261216T020000Z"),
        ],
    );
    let first = format!("{below}/data/files/atomos-20261214T020000Z");
    let second = format!("{below}/data/files/atomos-20261215T020000Z");
    // A generation the hub holds that is not sealed -- in the clear, or
    // with a property an account of the hub's set: never the machine's.
    let third = format!("{below}/data/files/atomos-20261216T020000Z");
    model.unsealed.insert(third.clone());
    model.snapshots.insert(
        third.clone(),
        vec![
            taken(&third, "atomos-20261215T020000Z", 31, 400, None),
            taken(&third, "atomos-20261216T020000Z", 33, 410, None),
        ],
    );
    model.snapshots.insert(
        first.clone(),
        vec![
            taken(&first, "atomos-20261214T020000Z", 11, 200, Some("QQ==")),
            taken(&first, "atomos-20261215T020000Z", 13, 210, None),
        ],
    );
    model.snapshots.insert(
        second.clone(),
        vec![taken(&second, "atomos-20261215T020000Z", 21, 300, None)],
    );
    model
}

/// Verifies: REQ-BACKUP-6, REQ-BACKUP-208, REQ-BACKUP-212. Technique:
/// partition. Oracle: specification -- a hub lists what it received of the
/// machine, every generation's snapshots with the sizes it holds them at,
/// by the transaction group they were received in,
/// named as the machine names its datasets, no bookmark; a name held twice
/// is sent as the copy received last (backupmoments, M10.58).
#[test]
fn a_hub_lists_every_generation_by_receipt_and_sends_the_newest_copy_of_a_name() {
    let model = hub();
    let reach = Reach::Returned {
        below: "tank/atomos-backups/files".to_owned(),
    };
    let listed = scope::listed(&reach, &model).expect("listed");
    assert_eq!(
        listed.text(),
        "data/files@atomos-20261214T020000Z 11 204800 QQ==\n\
         data/files@atomos-20261215T020000Z 13 215040 -\n\
         data/files@atomos-20261215T020000Z 21 307200 -\n"
    );
    assert!(
        List::read(
            &listed.text(),
            &atomos_backup_endpoint_interface::Sender::Hub
        )
        .is_ok(),
        "a hub's list reads as a hub's"
    );
    let moment = "20261215T020000Z".parse().expect("a moment");
    let sent =
        scope::sent(&reach, &model, (&dataset("data/files"), &moment, None)).expect("answered");
    assert_eq!(
        sent,
        Ok(Sent::Whole(
            "tank/atomos-backups/files/data/files/atomos-20261215T020000Z@atomos-20261215T020000Z"
                .to_owned()
        ))
    );
    let from = atomos_backup_endpoint_interface::Guid::new(11);
    assert_eq!(
        scope::sent(&reach, &model, (&dataset("data/files"), &moment, from))
            .expect("answered")
            .map_err(|refused| atomos_error::said(&refused)),
        Err("a backup is sent back whole".to_owned())
    );
    let older = "20261213T020000Z".parse().expect("a moment");
    assert_eq!(
        scope::sent(&reach, &model, (&dataset("data/files"), &older, None))
            .expect("answered")
            .map_err(|refused| atomos_error::said(&refused)),
        Err("no backup of data/files is atomos-20261213T020000Z".to_owned())
    );
}

/// Verifies: REQ-BACKUP-208. Technique: partition -- a generation of
/// the machine's the hub holds that is not sealed (in the clear, or with a
/// property an account of the hub's set), received after every sealed one,
/// a snapshot of it of a moment no sealed generation holds and one of a
/// moment one does. Oracle: specification -- nothing of it is listed or
/// sent back, the moment it alone holds is none, and the other is sent
/// from the sealed generation.
#[test]
fn nothing_is_sent_back_from_a_generation_that_is_not_sealed() {
    let model = hub();
    let reach = Reach::Returned {
        below: "tank/atomos-backups/files".to_owned(),
    };
    let listed = scope::listed(&reach, &model).expect("listed").text();
    assert!(
        !listed.contains(" 31 ") && !listed.contains(" 33 "),
        "{listed}"
    );
    let unsealed = "20261216T020000Z".parse().expect("a moment");
    assert_eq!(
        scope::sent(&reach, &model, (&dataset("data/files"), &unsealed, None))
            .expect("answered")
            .map_err(|refused| atomos_error::said(&refused)),
        Err("no backup of data/files is atomos-20261216T020000Z".to_owned())
    );
    let both = "20261215T020000Z".parse().expect("a moment");
    assert_eq!(
        scope::sent(&reach, &model, (&dataset("data/files"), &both, None)).expect("answered"),
        Ok(Sent::Whole(
            "tank/atomos-backups/files/data/files/atomos-20261215T020000Z@atomos-20261215T020000Z"
                .to_owned()
        ))
    );
}

/// Verifies: REQ-BACKUP-208, REQ-BACKUP-209. Technique: partition. Oracle:
/// specification -- a machine sends its own snapshot whole, or from its
/// bookmark of the GUID asked -- or, where it keeps none, as a machine
/// restored does, from its snapshot of the backup's of it -- and refuses a
/// dataset outside its scope, a snapshot it does not hold and a GUID neither
/// a bookmark nor a snapshot of the backup's of its has.
#[test]
fn a_machine_sends_its_snapshot_whole_or_from_its_bookmark_and_refuses_the_rest() {
    let model = machine();
    let sent = [dataset("data/files")];
    let reach = Reach::Own(&sent);
    let newer = "20261215T020000Z".parse().expect("a moment");
    let ask = |dataset_named: &str, moment, from: Option<u64>| {
        scope::sent(
            &reach,
            &model,
            (
                &dataset(dataset_named),
                moment,
                from.and_then(atomos_backup_endpoint_interface::Guid::new),
            ),
        )
        .expect("answered")
        .map_err(|refused| atomos_error::said(&refused))
    };
    assert_eq!(
        ask("data/files", &newer, None),
        Ok(Sent::Whole("data/files@atomos-20261215T020000Z".to_owned()))
    );
    assert_eq!(
        ask("data/files", &newer, Some(11)),
        Ok(Sent::From {
            from: "data/files#atomos-20261214T020000Z".to_owned(),
            to: "data/files@atomos-20261215T020000Z".to_owned(),
        })
    );
    // A snapshot of another name than the backup's is no base.
    assert_eq!(
        ask("data/files", &newer, Some(12)),
        Err("no bookmark or snapshot of data/files is 12: send it whole".to_owned())
    );
    // A base no older than the snapshot asked is none: itself, or a newer.
    let older = "20261214T020000Z".parse().expect("a moment");
    for (moment, base) in [(&newer, 13), (&older, 13)] {
        assert_eq!(
            ask("data/files", moment, Some(base)),
            Err(format!(
                "no bookmark or snapshot of data/files is {base}: send it whole"
            ))
        );
    }
    let mut restored = machine();
    restored.bookmarks.clear();
    assert_eq!(
        scope::sent(
            &reach,
            &restored,
            (
                &dataset("data/files"),
                &newer,
                atomos_backup_endpoint_interface::Guid::new(11)
            ),
        )
        .expect("answered"),
        Ok(Sent::From {
            from: "data/files@atomos-20261214T020000Z".to_owned(),
            to: "data/files@atomos-20261215T020000Z".to_owned(),
        })
    );
    assert_eq!(
        ask("data/other", &newer, None),
        Err("data/other is no dataset of the scope".to_owned())
    );
    let unheld = "20261216T020000Z".parse().expect("a moment");
    assert_eq!(
        ask("data/files", &unheld, None),
        Err("no backup of data/files is atomos-20261216T020000Z".to_owned())
    );
    assert!(matches!(
        listed_entry(&model),
        Some(Listed::Snapshot { .. })
    ));
}

/// Verifies: REQ-BACKUP-209. Technique: partition. Oracle: specification
/// (coretech-r87 E-7) -- a refusal's entry says what kind of request it
/// refused in words that name no dataset and no snapshot, and keeps what was
/// asked and the words it was refused in, as they are, in two fields of its
/// own.
#[test]
fn a_refusal_s_entry_names_its_kind_and_keeps_a_peer_s_words_in_fields() {
    let files = dataset("data/files");
    let moment = "20261215T020000Z";
    for (refused, kind) in [
        (
            scope::Refused::Unreached(files.clone()),
            "a dataset outside its scope",
        ),
        (
            scope::Refused::Unbacked {
                dataset: files.clone(),
                name: format!("atomos-{moment}"),
            },
            "a snapshot it does not hold",
        ),
        (
            scope::Refused::Unmarked {
                dataset: files.clone(),
                from: atomos_backup_endpoint_interface::Guid::new(12).expect("a GUID"),
            },
            "an increment from a base it does not hold",
        ),
        (
            scope::Refused::Whole,
            "an increment of what is sent back whole",
        ),
    ] {
        assert_eq!(refused.kind(), kind);
        assert!(!kind.contains("data/files"), "{kind}");
    }
    let asked = "send data/files atomos-20261215T020000Z\u{1b}[2J";
    let fields = crate::refusal_fields(asked, "no backup of data/files");
    assert_eq!(
        fields.map(|field| (
            field.name().word().to_owned(),
            field.value().to_owned(),
            field.class()
        )),
        [
            (
                "ATOMOS_BACKUP_ASKED".to_owned(),
                asked.to_owned(),
                atomos_journal::field::Class::Personal
            ),
            (
                "ATOMOS_BACKUP_REFUSAL".to_owned(),
                "no backup of data/files".to_owned(),
                atomos_journal::field::Class::Personal
            ),
        ]
    );
}

/// Verifies: REQ-BACKUP-157, REQ-BACKUP-218. Technique: decision-table,
/// ZFS's send and the copy to the client each whole or not. Oracle:
/// specification -- ZFS failing of its own accord is the machine's fault
/// whatever the client did; a copy that stopped is the client's loss, the
/// send having met the pipe it closed; a closed pipe alone is the client's
/// too.
#[test]
fn a_send_zfs_fails_is_the_machine_s_fault_and_one_its_client_left_is_not() {
    use crate::store::{ended, met_the_closed_pipe};
    let gone = || Err(Unanswered("Broken pipe (os error 32)".to_owned()));
    let failed = |closed| Err(("sending data/files@a raw, whole: EIO".to_owned(), closed));
    let said = |ended: Result<(), Unsent>| format!("{ended:?}");
    let eio = "\"sending data/files@a raw, whole: EIO\"";
    let pipe = "\"Broken pipe (os error 32)\"";
    assert_eq!(said(ended(Ok(()), Ok(()))), "Ok(())");
    assert_eq!(
        said(ended(failed(false), Ok(()))),
        format!("Err(Failed({eio}))")
    );
    assert_eq!(
        said(ended(failed(false), gone())),
        format!("Err(Failed({eio}))")
    );
    assert_eq!(
        said(ended(failed(true), gone())),
        format!("Err(Cut({pipe}))")
    );
    assert_eq!(said(ended(Ok(()), gone())), format!("Err(Cut({pipe}))"));
    assert_eq!(
        said(ended(failed(true), Ok(()))),
        format!("Err(Cut({eio}))")
    );
    // A send interrupted as the pipe's reader went is the closed pipe's; an
    // interruption while the copy still takes is ZFS's own.
    assert!(met_the_closed_pipe(true, false, false));
    assert!(met_the_closed_pipe(false, true, true));
    assert!(!met_the_closed_pipe(false, true, false));
    assert!(!met_the_closed_pipe(false, false, true));
}

/// Verifies: REQ-BACKUP-157, REQ-BACKUP-218. Technique: partition.
/// Oracle: specification -- what the store says where ZFS, a name or the
/// system refuses, each in its own words; a copy given whole or refused by
/// its client; a copy that panicked the machine's fault; a hold's tag of
/// the moment it is taken.
#[test]
fn the_store_says_each_refusal_in_its_own_words() {
    use crate::store::{copy, held_at, panicked};
    assert_eq!(
        Unanswered::from(atomos_zfs::Error::Unreachable("no /dev/zfs".to_owned())).0,
        "ZFS cannot be reached: no /dev/zfs"
    );
    let refused = atomos_zfs_model::names::Dataset::new("").expect_err("no name");
    let said = atomos_error::said(&refused);
    assert_eq!(Unanswered::from(refused).0, said);
    let gone = || std::io::Error::from(std::io::ErrorKind::BrokenPipe);
    assert_eq!(Unanswered::from(gone()).0, atomos_error::said(&gone()));
    assert!(matches!(
        panicked(Box::new("a panic")),
        Unsent::Failed(why) if why == "the copy's thread ended in a panic"
    ));
    assert!(held_at() > 1_700_000_000_000_000_000);
    let mut given = Vec::new();
    assert!(copy(&mut &b"a stream"[..], &mut given).is_ok());
    assert_eq!(given, b"a stream");
    let mut full = [0_u8; 2];
    let mut short = &mut full[..];
    assert!(copy(&mut &b"a stream"[..], &mut short).is_err());
}

/// The first line a machine's model lists.
fn listed_entry(model: &Model) -> Option<Listed> {
    let sent = [dataset("data/files")];
    scope::listed(&Reach::Own(&sent), model)
        .ok()
        .and_then(|list| list.entries.into_iter().next())
}

/// Both sides over mutual TLS on the loopback: a machine's endpoint, its
/// settings and its key in a directory of its own, served one connection,
/// and the hub's client asking it.
mod over_tls {
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::path::Path;
    use std::thread::JoinHandle;

    use atomos_backup_endpoint_interface::settings::{Admitted, Reached, Reaching, Served};
    use atomos_backup_endpoint_interface::{
        HELD, Machine, REACHING, Request, SERVED, SHARE, Scope, Sender,
    };
    use atomos_cryptography::key::PrivateKey;
    use atomos_cryptography::tls::{Identity, Pin, Pinned, Uninterrupted, admission};

    use super::{Model, dataset, hub, machine, taken, unchecked};
    use crate::ask::{self, Answered};
    use crate::program::{self, DONE, FAILED, REFUSED};
    use crate::serve::{self, HANDSHAKE, IDLE};

    /// The loopback, where both sides of a test are.
    const LOOPBACK: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    /// A machine of a test's: its files below `root`, its credentials in
    /// `credentials`.
    struct Side {
        root: tempfile::TempDir,
        credentials: tempfile::TempDir,
    }

    impl Side {
        /// A machine whose key, the credential `key`, is `pem`.
        fn new(pem: &str) -> Self {
            let side = Self {
                root: tempfile::tempdir().expect("a directory"),
                credentials: tempfile::tempdir().expect("a directory"),
            };
            std::fs::write(side.credentials.path().join(crate::KEY), pem).expect("written");
            std::fs::create_dir_all(side.root.path().join("etc/atomos/backup")).expect("made");
            // The directory systemd makes for the endpoint's instances.
            std::fs::create_dir_all(side.root.path().join(HELD.trim_start_matches('/')))
                .expect("made");
            side
        }

        /// `text` written at `path`, as the build writes it below `/`.
        fn write(&self, path: &str, text: &str) {
            std::fs::write(self.root.path().join(path.trim_start_matches('/')), text)
                .expect("written");
        }

        /// Its files and its credentials, as a run takes them.
        fn place(&self) -> (&Path, Option<&Path>) {
            (self.root.path(), Some(self.credentials.path()))
        }
    }

    /// The Ed25519 key of `seed`, as the keyring gives it, and its public
    /// half.
    fn issuer(seed: u8) -> (String, [u8; 32]) {
        let key = PrivateKey::ed25519_from_seed(&[seed; 32]).expect("a key");
        let pem = key.pem().expect("written");
        let public = key
            .public()
            .and_then(|public| public.raw())
            .expect("its public half");
        (
            pem.expose_secret().to_owned(),
            public.try_into().expect("32 bytes"),
        )
    }

    /// The endpoint of the machine `name` -- its key, its settings
    /// admitting `admitted` -- and the hub `keeper`, which reaches it by
    /// the key it answers with, issuing its certificates with `seed`'s key.
    fn site(name: &str, admitted: Vec<Admitted>, sent: &[&str], seed: u8) -> (Side, Side) {
        let (key, public) = Identity::generated().expect("a key");
        let endpoint = Side::new(key.expose_secret());
        endpoint.write(
            SERVED,
            &Served {
                machine: name.to_owned(),
                sent: sent.iter().map(|one| dataset(one)).collect(),
                holding: (name == "keeper").then(|| "tank".to_owned()),
                admitted,
            }
            .text()
            .expect("written"),
        );
        let client = Side::new(&issuer(seed).0);
        client.write(
            REACHING,
            &Reaching {
                machine: "keeper".to_owned(),
                reached: vec![Reached {
                    name: name.to_owned(),
                    address: LOOPBACK,
                    spki: Pin::read(&public).expect("a pin").spki().to_vec(),
                }],
            }
            .text()
            .expect("written"),
        );
        // The hub's own endpoint's settings, which say the client is a
        // hub's: what it is given is a machine's list.
        client.write(SERVED, "machine keeper\nholding tank\n");
        (endpoint, client)
    }

    /// The machine `files`, as a scope names it.
    fn files() -> Machine {
        "files".parse().expect("a machine")
    }

    /// `keeper`, issuing with key 1, admitted from `address` to `scope`.
    fn keeper(scope: Scope, address: IpAddr) -> Admitted {
        Admitted {
            name: "keeper".to_owned(),
            scope,
            address,
            key: issuer(1).1,
        }
    }

    /// A connection being served: how serving it ended, and the model.
    type Serving = JoinHandle<(Result<(), String>, Model)>;

    /// `endpoint` serving one connection on a port of the loopback's,
    /// over `model`, as from `peer`: what serving it ended in, and the
    /// model, to see what it did.
    fn serving(endpoint: Side, model: Model, peer: Option<IpAddr>) -> (u16, Serving) {
        let listener = TcpListener::bind((LOOPBACK, 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let serving = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "a test's own server accepts its own client (decision 0381)"
            )]
            let (accepted, _) = listener.accept().expect("a connection");
            let mut stream = Uninterrupted::new(accepted, IDLE);
            stream.set_deadline(Some(std::time::Instant::now() + HANDSHAKE));
            let (root, credentials) = endpoint.place();
            let ended = serve::served(
                root,
                credentials,
                unchecked(),
                || Ok(&model),
                (stream, peer),
            )
            .map_err(|failed| atomos_error::said(&failed));
            (ended, model)
        });
        (port, serving)
    }

    /// `request` asked by `client` of `machine` on `port`: how it ended,
    /// and what it was given.
    fn asking(
        client: &Side,
        machine: &str,
        port: u16,
        request: &str,
    ) -> (Result<Answered, String>, String) {
        let request = Request::read(request).expect("a request");
        let (root, credentials) = client.place();
        let mut given = Vec::new();
        let answered = ask::asked(
            root,
            credentials,
            (machine, port, &request),
            unchecked(),
            &mut given,
        )
        .map_err(|failed| atomos_error::said(&failed));
        (answered, String::from_utf8(given).expect("text"))
    }

    /// Verifies: REQ-BACKUP-157. Technique: state-transition.
    /// Oracle: specification -- a send holds its snapshot from before the
    /// first byte to after the last, and lets it go however it ends:
    /// started, completed, cut short; a request refused takes no hold.
    #[test]
    fn a_send_holds_its_snapshot_while_it_is_written_and_lets_go_however_it_ends() {
        let snapshot = "data/files@atomos-20261215T020000Z";
        let send = "send data/files atomos-20261215T020000Z 11";
        let held = vec![
            format!("held {snapshot}"),
            format!("wrote while {snapshot} was held"),
            format!("let go {snapshot}"),
        ];
        // Completed: given whole, closed as TLS closes a connection.
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (answered, given) = asking(&client, "files", port, send);
        let (ended, model) = served.join().expect("served");
        assert_eq!(answered, Ok(Answered::Given));
        assert_eq!(
            given,
            "stream of From { from: \"data/files#atomos-20261214T020000Z\", to: \
             \"data/files@atomos-20261215T020000Z\" }\n"
        );
        assert_eq!(ended, Ok(()));
        assert_eq!(*model.events.borrow(), held);
        // Interrupted: cut short after ten bytes, which the client has and
        // takes for nothing; the hold let go all the same.
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let mut cut = machine();
        cut.cut_after = Some(10);
        let (port, served) = serving(endpoint, cut, Some(LOOPBACK));
        let (answered, given) = asking(&client, "files", port, send);
        let (ended, model) = served.join().expect("served");
        let why = answered.expect_err("cut short");
        assert!(
            why.starts_with("what was given by files at 127.0.0.1: "),
            "{why}"
        );
        assert_eq!(given, "stream of ");
        assert_eq!(
            ended,
            Ok(()),
            "a client's loss is no fault of the machine's"
        );
        assert_eq!(*model.events.borrow(), held);
        // Refused: no hold taken.
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (answered, given) = asking(
            &client,
            "files",
            port,
            "send data/files atomos-20261215T020000Z 12",
        );
        let (ended, model) = served.join().expect("served");
        assert_eq!(
            answered,
            Ok(Answered::Refused(
                "no bookmark or snapshot of data/files is 12: send it whole".to_owned()
            ))
        );
        assert_eq!(given, "");
        assert_eq!(ended, Ok(()));
        assert!(model.events.borrow().is_empty());
        // Unheld: ZFS refuses the hold, and nothing is given -- the
        // machine's fault, which fails its run.
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let mut unheld = machine();
        unheld.unheld = true;
        let (port, served) = serving(endpoint, unheld, Some(LOOPBACK));
        let (answered, given) = asking(&client, "files", port, send);
        let (ended, model) = served.join().expect("served");
        assert_eq!(
            answered,
            Ok(Answered::Refused(format!(
                "this machine could not answer: {snapshot} could not be held"
            )))
        );
        assert_eq!(given, "");
        assert_eq!(
            ended,
            Err(format!(
                "sending {snapshot} for keeper at 127.0.0.1: {snapshot} could not be held"
            ))
        );
        assert!(model.events.borrow().is_empty());
    }

    /// Verifies: REQ-BACKUP-157, REQ-BACKUP-218. Technique:
    /// fault-injection. Oracle: specification -- ZFS failing a send after the
    /// client was told it is given is the machine's fault, which fails its
    /// run; the client has nothing whole, and the hold is let go all the
    /// same.
    #[test]
    fn a_send_zfs_fails_once_it_began_fails_the_run_and_lets_its_hold_go() {
        let snapshot = "data/files@atomos-20261215T020000Z";
        let send = "send data/files atomos-20261215T020000Z 11";
        let held = vec![
            format!("held {snapshot}"),
            format!("wrote while {snapshot} was held"),
            format!("let go {snapshot}"),
        ];
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let mut failing = machine();
        failing.cut_after = Some(10);
        failing.failing = true;
        let (port, served) = serving(endpoint, failing, Some(LOOPBACK));
        let (answered, given) = asking(&client, "files", port, send);
        let (ended, model) = served.join().expect("served");
        let why = answered.expect_err("cut short");
        assert!(
            why.starts_with("what was given by files at 127.0.0.1: "),
            "{why}"
        );
        assert_eq!(given, "stream of ");
        assert_eq!(
            ended,
            Err(format!(
                "sending {snapshot} for keeper at 127.0.0.1: an I/O error of the pool's"
            ))
        );
        assert_eq!(*model.events.borrow(), held);
    }

    /// Verifies: REQ-BACKUP-216, REQ-BACKUP-208. Technique: partition. Oracle: specification
    /// -- the hub lists a machine's own datasets over TLS, and the machine
    /// fetching its backups back lists what the hub received of it alone.
    #[test]
    fn each_side_lists_over_tls_what_its_key_is_admitted_to() {
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (answered, given) = asking(&client, "files", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        assert_eq!(answered, Ok(Answered::Given));
        assert_eq!(
            given,
            "data/files@atomos-20261214T020000Z 11 102400 QQ==\n\
             data/files@atomos-20261215T020000Z 13 112640 -\n\
             data/files#atomos-20261214T020000Z 11\n\
             data/files#atomos-20261215T020000Z 13\n"
        );
        // The hub, the machine `files` admitted to what it received of it:
        // the client is `keeper` by its settings, `files` by its key.
        let files = Admitted {
            name: "files".to_owned(),
            ..keeper(Scope::Returned(files()), LOOPBACK)
        };
        let (endpoint, client) = site("keeper", vec![files], &[], 1);
        let mut reaching =
            std::fs::read_to_string(client.root.path().join(&REACHING[1..])).expect("read");
        reaching = reaching.replace("machine keeper", "machine files");
        client.write(REACHING, &reaching);
        client.write(SERVED, "machine files\nsent data/files\n");
        let (port, served) = serving(endpoint, hub(), Some(LOOPBACK));
        let (answered, given) = asking(&client, "keeper", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        assert_eq!(answered, Ok(Answered::Given));
        assert_eq!(
            given,
            "data/files@atomos-20261214T020000Z 11 204800 QQ==\n\
             data/files@atomos-20261215T020000Z 13 215040 -\n\
             data/files@atomos-20261215T020000Z 21 307200 -\n"
        );
    }

    /// `endpoint`, kept by the test, serving one connection on a port of
    /// the loopback's over `model`, as from `peer`: as [`serving`], for a
    /// test that serves one endpoint more than once.
    fn serving_kept(
        endpoint: &std::sync::Arc<Side>,
        model: Model,
        peer: Option<IpAddr>,
    ) -> (u16, Serving) {
        let listener = TcpListener::bind((LOOPBACK, 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let endpoint = std::sync::Arc::clone(endpoint);
        let serving = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "a test's own server accepts its own client (decision 0381)"
            )]
            let (accepted, _) = listener.accept().expect("a connection");
            let mut stream = Uninterrupted::new(accepted, IDLE);
            stream.set_deadline(Some(std::time::Instant::now() + HANDSHAKE));
            let (root, credentials) = endpoint.place();
            let ended = serve::served(
                root,
                credentials,
                unchecked(),
                || Ok(&model),
                (stream, peer),
            )
            .map_err(|failed| atomos_error::said(&failed));
            (ended, model)
        });
        (port, serving)
    }

    /// Verifies: REQ-BACKUP-219. Technique: state-transition, partition.
    /// Oracle: specification (attack-r57-2) -- two machines a hub pulls,
    /// taken over, each holding every connection of its own share open,
    /// leave a third machine its own: it lists what the hub received of it
    /// and fetches it back; a machine whose own share is held is refused
    /// the next connection in the endpoint's words, its run ending well, and
    /// served again once a place is let go.
    #[test]
    fn two_machines_holding_their_shares_full_leave_a_third_its_own_restore() {
        let admitted = |name: &str, seed: u8, last: u8| Admitted {
            name: name.to_owned(),
            scope: Scope::Returned(name.parse().expect("a machine")),
            address: IpAddr::V4(Ipv4Addr::new(127, 0, 0, last)),
            key: issuer(seed).1,
        };
        let (endpoint, client) = site(
            "keeper",
            vec![
                admitted("alpha", 5, 2),
                admitted("beta", 6, 3),
                admitted("files", 1, 1),
            ],
            &[],
            1,
        );
        let mut reaching =
            std::fs::read_to_string(client.root.path().join(&REACHING[1..])).expect("read");
        reaching = reaching.replace("machine keeper", "machine files");
        client.write(REACHING, &reaching);
        client.write(SERVED, "machine files\nsent data/files\n");
        let endpoint = std::sync::Arc::new(endpoint);
        let root = endpoint.root.path().to_path_buf();
        let place = |machine: &str| {
            crate::share::taken(&root, machine)
                .expect("asked")
                .expect("a place of its share")
        };
        // Every connection of alpha's and of beta's at once, held open.
        let mut taken_over = Vec::new();
        for machine in ["alpha", "beta"] {
            for _ in 0..SHARE {
                taken_over.push(place(machine));
            }
            assert!(
                crate::share::taken(&root, machine)
                    .expect("asked")
                    .is_none(),
                "{machine} holds its own share and no more"
            );
        }
        let (port, served) = serving_kept(&endpoint, hub(), Some(LOOPBACK));
        let (answered, given) = asking(&client, "keeper", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        assert_eq!(answered, Ok(Answered::Given));
        assert!(
            given.starts_with("data/files@atomos-20261214T020000Z 11 "),
            "{given}"
        );
        let (port, served) = serving_kept(&endpoint, hub(), Some(LOOPBACK));
        let (answered, given) = asking(
            &client,
            "keeper",
            port,
            "send data/files atomos-20261215T020000Z",
        );
        assert_eq!(served.join().expect("served").0, Ok(()));
        assert_eq!(answered, Ok(Answered::Given));
        assert!(given.starts_with("stream of Whole("), "{given}");
        // Its own share held: refused the next, in words.
        let own: Vec<_> = (0..SHARE).map(|_| place("files")).collect();
        let (port, served) = serving_kept(&endpoint, hub(), Some(LOOPBACK));
        let (answered, _) = asking(&client, "keeper", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        assert_eq!(
            answered,
            Ok(Answered::Refused(format!(
                "files is served {SHARE} connections at once"
            )))
        );
        drop(own);
        let (port, served) = serving_kept(&endpoint, hub(), Some(LOOPBACK));
        let (answered, _) = asking(&client, "keeper", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        assert_eq!(answered, Ok(Answered::Given));
        drop(taken_over);
        // No directory of the share's, which systemd makes for the
        // endpoint: the machine's fault, said with the file.
        let nowhere = tempfile::tempdir().expect("a directory");
        let why = crate::share::taken(nowhere.path(), "files")
            .map(|_| ())
            .map_err(|failed| atomos_error::said(&failed))
            .expect_err("no directory");
        assert!(
            why.starts_with("files's share of the connections, ")
                && why.contains("atomos-backup-endpoint/files.0: "),
            "{why}"
        );
    }

    /// Verifies: REQ-BACKUP-208, REQ-BACKUP-1, REQ-BACKUP-186. Technique:
    /// partition. Oracle: specification (the coordinator's Q2 (a),
    /// 2026-12-31; simpler-r77) -- a key admitted to a scope of the
    /// grammar's that this endpoint does not serve, a copy's or a hub's of a
    /// volume, is refused whatever it asks, in words that name the scope --
    /// a resumption in a copy's scope at another site, the one scope that
    /// admits it, among it; a resumption asked in a machine's own scope is
    /// refused as the grammar refuses it, and a volume's send there as no
    /// dataset of it; nothing is held or sent, and the run ends well.
    #[test]
    fn a_scope_or_a_request_the_endpoint_does_not_serve_is_refused_in_its_own_words() {
        let volume: atomos_backup_endpoint_interface::Volume =
            "forgejo-repositories".parse().expect("a volume");
        let resume = "resume data/atomos-volumes/forgejo-repositories@atomos-20261222T183500Z \
                      42 41 129 1048576";
        for (scope, asked, said) in [
            (
                Scope::Hub(volume.clone()),
                "list",
                "the scope hub forgejo-repositories is served by no endpoint of the backup's",
            ),
            (
                Scope::read("copy forgejo-repositories").expect("a scope"),
                "list",
                "the scope copy forgejo-repositories is served by no endpoint of the backup's",
            ),
            (
                Scope::read("copy forgejo-repositories other-site").expect("a scope"),
                resume,
                "the scope copy forgejo-repositories other-site is served by no endpoint of the \
                 backup's",
            ),
            (
                Scope::Own,
                resume,
                "a send is resumed only for a copy at another site",
            ),
        ] {
            let (endpoint, client) =
                site("files", vec![keeper(scope, LOOPBACK)], &["data/files"], 1);
            let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
            let (answered, given) = asking(&client, "files", port, asked);
            let (ended, model) = served.join().expect("served");
            assert_eq!(ended, Ok(()));
            assert_eq!(answered, Ok(Answered::Refused(said.to_owned())));
            assert_eq!(given, "");
            assert!(model.events.borrow().is_empty());
        }
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (answered, _) = asking(
            &client,
            "files",
            port,
            "send forgejo-repositories atomos-20261215T020000Z",
        );
        let (ended, model) = served.join().expect("served");
        assert_eq!(ended, Ok(()));
        assert_eq!(
            answered,
            Ok(Answered::Refused(
                "forgejo-repositories is no dataset of the scope".to_owned()
            ))
        );
        assert!(model.events.borrow().is_empty());
    }

    /// Verifies: REQ-BACKUP-207. Technique: partition. Oracle: specification
    /// -- a key the endpoint does not admit is refused at the handshake; an
    /// admitted key from another address is refused before anything is
    /// read; and either way the endpoint's run ends well, nothing of the
    /// machine's at fault.
    #[test]
    fn a_stranger_and_an_admitted_key_from_elsewhere_are_refused() {
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            2,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (answered, _) = asking(&client, "files", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        // Refused as TLS 1.3 refuses a client: in the handshake, or at the
        // first byte after the client finished its part of it.
        let why = answered.expect_err("refused");
        assert!(
            ["the handshake with", "asking"]
                .iter()
                .any(|stage| why.starts_with(&format!("{stage} files at 127.0.0.1: "))),
            "{why}"
        );
        let elsewhere = IpAddr::V4(Ipv4Addr::new(10, 9, 0, 2));
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, elsewhere)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (answered, given) = asking(&client, "files", port, "list");
        let (ended, model) = served.join().expect("served");
        assert_eq!(ended, Ok(()));
        assert_eq!(
            answered,
            Ok(Answered::Refused(
                "keeper is admitted from its own address alone".to_owned()
            ))
        );
        assert_eq!(given, "");
        assert!(model.events.borrow().is_empty());
    }

    /// Verifies: REQ-BACKUP-207, REQ-BACKUP-208. Technique: partition, a
    /// hub's pull key taken by an attacker. Oracle: specification
    /// (decision 0098 as amended 2026-12-30) -- the hub's key reads its own
    /// scope alone: on the machine that admits it, the datasets the machine
    /// sends and no other, though the pool holds others; at the hub's own
    /// endpoint, and at a machine that admits another hub, nothing, refused
    /// at the handshake.
    #[test]
    fn a_captured_hub_s_key_reads_its_own_scope_alone() {
        let refused_at_the_handshake = |answered: Result<Answered, String>, machine: &str| {
            let why = answered.expect_err("refused");
            assert!(
                ["the handshake with", "asking"]
                    .iter()
                    .any(|stage| why.starts_with(&format!("{stage} {machine} at 127.0.0.1: "))),
                "{why}"
            );
        };
        // The machine `files`, whose pool holds a dataset it does not send.
        let mut model = machine();
        model.snapshots.insert(
            "data/kept".to_owned(),
            vec![taken("data/kept", "atomos-20261215T020000Z", 31, 120, None)],
        );
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, model, Some(LOOPBACK));
        let (answered, given) = asking(&client, "files", port, "list");
        let (ended, model) = served.join().expect("served");
        assert_eq!((answered, ended), (Ok(Answered::Given), Ok(())));
        assert!(!given.contains("data/kept"), "{given}");
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, model, Some(LOOPBACK));
        let (answered, given) = asking(
            &client,
            "files",
            port,
            "send data/kept atomos-20261215T020000Z",
        );
        let (ended, model) = served.join().expect("served");
        assert_eq!(
            answered,
            Ok(Answered::Refused(
                "data/kept is no dataset of the scope".to_owned()
            ))
        );
        assert_eq!((given.as_str(), ended), ("", Ok(())));
        assert!(
            model.events.borrow().is_empty(),
            "nothing held, nothing sent"
        );
        // The hub's own endpoint, which admits each machine's own key alone.
        let files = Admitted {
            name: "files".to_owned(),
            key: issuer(4).1,
            ..keeper(Scope::Returned(files()), LOOPBACK)
        };
        let (endpoint, client) = site("keeper", vec![files], &[], 1);
        let (port, served) = serving(endpoint, hub(), Some(LOOPBACK));
        let (answered, _) = asking(&client, "keeper", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        refused_at_the_handshake(answered, "keeper");
        // A machine that another hub pulls.
        let elsewhere = Admitted {
            name: "elsewhere".to_owned(),
            key: issuer(3).1,
            ..keeper(Scope::Own, LOOPBACK)
        };
        let (endpoint, client) = site("other", vec![elsewhere], &["data/files"], 1);
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (answered, _) = asking(&client, "other", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        refused_at_the_handshake(answered, "other");
    }

    /// An endpoint of the machine `files` that answers anything at all:
    /// its key, as `endpoint` has it, admitting key 1 as `keeper`, the
    /// handshake made and the request read, `answer` written and the
    /// connection closed as TLS closes one where `closed`, and cut under it
    /// otherwise.
    fn answering(endpoint: &Side, answer: Vec<u8>, closed: bool) -> (u16, JoinHandle<()>) {
        use std::io::{BufRead as _, Write as _};
        let key = atomos_secret::credential::text(endpoint.place().1, crate::KEY).expect("a key");
        let shown =
            atomos_pki::profile::pinned("files", key.expose_secret().as_bytes(), crate::now())
                .expect("a certificate");
        let receiver = atomos_cryptography::tls::Receiver::new(
            &shown,
            &key,
            vec![atomos_cryptography::tls::admission::Admitted {
                name: "keeper".to_owned(),
                key: issuer(1).1,
                until: i64::MAX,
            }],
            vec![atomos_backup_endpoint_interface::principal("files")],
            unchecked(),
        )
        .expect("a receiver");
        let listener = TcpListener::bind((LOOPBACK, 0)).expect("a port of the loopback");
        let port = listener.local_addr().expect("its address").port();
        let answering = std::thread::spawn(move || {
            #[expect(
                clippy::disallowed_methods,
                reason = "a test's own server accepts its own client (decision 0381)"
            )]
            let (accepted, _) = listener.accept().expect("a connection");
            let (tls, _) = receiver
                .accept(Uninterrupted::new(accepted, IDLE))
                .expect("admitted");
            let mut reader = std::io::BufReader::new(tls);
            let mut line = String::new();
            reader.read_line(&mut line).expect("a request");
            let mut tls = reader.into_inner();
            tls.write_all(&answer)
                .and_then(|()| tls.flush())
                .expect("written");
            // Closed as TLS closes a connection, or the connection cut
            // under it.
            if closed {
                tls.close();
            } else {
                tls.get_mut()
                    .get_ref()
                    .shutdown(std::net::Shutdown::Both)
                    .expect("cut");
            }
        });
        (port, answering)
    }

    /// `listed` given as the endpoint gives it: `given`, in frames, ended
    /// by the frame of none.
    fn framed(listed: &str) -> Vec<u8> {
        use std::io::Write as _;
        let mut giving = atomos_backup_endpoint_interface::frame::Giving::new(Vec::new());
        giving.write_all(listed.as_bytes()).expect("written");
        giving.end().expect("ended")
    }

    /// Verifies: REQ-BACKUP-210. Technique: partition. Oracle:
    /// specification -- the client fails, saying why, where it has no
    /// endpoint of the machine, no key or a key of another form, nothing
    /// answers, or what answers is no answer of the endpoint's.
    #[test]
    fn the_client_fails_saying_why_where_it_reaches_no_answer() {
        let failed = |client: &Side, machine: &str, port: u16| {
            asking(client, machine, port, "list").0.expect_err("failed")
        };
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        // Nothing listening on a port of the loopback's held bound.
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let closed = refusing.port();
        let said = failed(&client, "files", closed);
        assert!(
            said.starts_with("connecting to files at 127.0.0.1: "),
            "{said}"
        );
        assert_eq!(
            failed(&client, "other", closed),
            "other is no machine whose backup's endpoint keeper reaches"
        );
        // What answers says something that is no answer.
        for (answer, said) in [
            (b"maybe\n".to_vec(), "the answer of files at 127.0.0.1: "),
            (
                vec![b'x'; 5000],
                "files at 127.0.0.1 answered no line of 4096 bytes or fewer",
            ),
        ] {
            let (port, answering) = answering(&endpoint, answer, true);
            let why = failed(&client, "files", port);
            answering.join().expect("answered");
            assert!(why.starts_with(said), "{why}");
        }
        // A key of another form, and none.
        let (other, _) = Identity::generated().expect("a key");
        std::fs::write(
            client.credentials.path().join(crate::KEY),
            other.expose_secret(),
        )
        .expect("written");
        let said = failed(&client, "files", closed);
        assert!(
            said.starts_with("the key keeper issues its certificates with, the credential key: ")
                && said.ends_with(
                    "; a key of the backup's in another form is made anew by `atomos key rotate \
                     backup`"
                ),
            "{said}"
        );
        std::fs::remove_file(client.credentials.path().join(crate::KEY)).expect("removed");
        let said = failed(&client, "files", closed);
        assert!(
            said.starts_with("the key keeper issues its certificates with, the credential key: "),
            "{said}"
        );
        // An endpoint's key that is no key.
        client.write(
            REACHING,
            "machine keeper\nreached files 127.0.0.1 MAMBAgM=\n",
        );
        let said = failed(&client, "files", closed);
        assert!(
            said.starts_with("the key files's endpoint answers with: "),
            "{said}"
        );
    }

    /// Verifies: REQ-BACKUP-210, REQ-BACKUP-222. Technique: partition,
    /// fault-injection. Oracle: specification -- the client takes the
    /// endpoint by its one key alone, and fails, saying why, where another
    /// key answers; a list cut under it before its frame of none is no list
    /// -- a cut at a line's end, TLS closed as it closes a connection, among
    /// them (D-20270101-1455-7) --, more after that frame is no answer, a
    /// list longer than the longest is refused one byte past it, and what
    /// it cannot write out fails it too.
    #[test]
    fn the_client_fails_where_another_key_answers_or_a_list_is_cut_or_unwritten() {
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        // Another key's pin: the endpoint is no longer taken by its own.
        let (_, other) = Identity::generated().expect("a key");
        let reaching = Reaching {
            machine: "keeper".to_owned(),
            reached: vec![Reached {
                name: "files".to_owned(),
                address: LOOPBACK,
                spki: Pin::read(&other).expect("a pin").spki().to_vec(),
            }],
        };
        let pinned =
            std::fs::read_to_string(client.root.path().join(&REACHING[1..])).expect("read");
        client.write(REACHING, &reaching.text().expect("written"));
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (answered, _) = asking(&client, "files", port, "list");
        assert_eq!(served.join().expect("served").0, Ok(()));
        let why = answered.expect_err("refused");
        assert!(
            why.starts_with("the handshake with files at 127.0.0.1: "),
            "{why}"
        );
        client.write(REACHING, &pinned);
        // A list cut under the client inside a frame, and one cut at a
        // line's end between two frames, closed as TLS closes a connection:
        // a shorter list to a reader that took the connection's end for the
        // answer's.
        let first = "data/files#atomos-20261214T020000Z 11\n";
        let whole = framed(&format!("{first}data/files#atomos-20261215T020000Z 13\n"));
        let mut at_a_line_s_end = framed(first);
        at_a_line_s_end.truncate(at_a_line_s_end.len() - "0\n".len());
        let mut more = whole.clone();
        more.extend_from_slice(b"given\n0\n");
        // A list one byte longer than the longest, whole: refused at that
        // byte, never taken.
        let longest = usize::try_from(ask::LONGEST_LIST).expect("a size");
        let long = framed(&"a".repeat(longest + 1));
        let past_the_longest = format!(
            "what was given by files at 127.0.0.1: the source holds more than the {} bytes it is \
             read to",
            ask::LONGEST_LIST
        );
        for (answer, closed, said) in [
            (
                whole[..20].to_vec(),
                false,
                "what was given by files at 127.0.0.1: ",
            ),
            (
                at_a_line_s_end,
                true,
                "what was given by files at 127.0.0.1: ",
            ),
            (
                more,
                true,
                "what was given by files at 127.0.0.1: more followed its answer's frame of none",
            ),
            (long, true, past_the_longest.as_str()),
        ] {
            let (endpoint, client) = site("files", vec![], &[], 1);
            let (port, answering) = answering(&endpoint, answer, closed);
            let (answered, given) = asking(&client, "files", port, "list");
            answering.join().expect("answered");
            let why = answered.expect_err("cut");
            assert!(why.starts_with(said), "{why}");
            assert_eq!(given, "");
        }
        // What is given, which cannot be written out.
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let (root, credentials) = client.place();
        let mut nowhere: &mut [u8] = &mut [];
        let answered = ask::asked(
            root,
            credentials,
            ("files", port, &Request::List),
            unchecked(),
            &mut nowhere,
        );
        assert_eq!(served.join().expect("served").0, Ok(()));
        let why = atomos_error::said(&answered.expect_err("unwritten"));
        assert!(
            why.starts_with("writing what was given by files at 127.0.0.1: "),
            "{why}"
        );
    }

    /// The connection of a client of `client`'s settings, issuing with key 1
    /// as `keeper`, to the endpoint of `files` on `port`, the handshake made
    /// and `written` written: held, for the test to end.
    fn raw(
        client: &Side,
        port: u16,
        written: &[u8],
    ) -> atomos_cryptography::tls::Stream<Uninterrupted<std::net::TcpStream>> {
        use std::io::Write as _;
        let text = std::fs::read_to_string(client.root.path().join(&REACHING[1..])).expect("read");
        let reaching = Reaching::read(&text).expect("settings");
        let pin = Pin::of_spki(&reaching.of("files").expect("files").spki).expect("a pin");
        let key = PrivateKey::read_pem(issuer(1).0.as_bytes()).expect("a key");
        let now = crate::now();
        let asked = admission::Asked {
            administrator: "keeper",
            principal: &atomos_backup_endpoint_interface::principal("files"),
            from: now - ask::BEFORE,
            until: now + ask::AFTER,
        };
        let credential = atomos_pki::profile::admitted(&key, &asked).expect("issued");
        let pinned = Pinned::new(&pin, &credential, unchecked()).expect("a client");
        let socket = std::net::TcpStream::connect((LOOPBACK, port)).expect("connected");
        let mut tls = pinned
            .connect("files", Uninterrupted::new(socket, IDLE))
            .expect("the handshake");
        tls.write_all(written)
            .and_then(|()| tls.flush())
            .expect("written");
        tls
    }

    /// Verifies: REQ-BACKUP-216. Technique: partition. Oracle:
    /// specification -- an admitted client that asks nothing in a line --
    /// words of no request, a line longer than any, nothing until the
    /// handshake's bound -- is refused, nothing of ZFS's asked, and the
    /// endpoint's run ends well.
    #[test]
    fn a_client_that_asks_no_request_in_a_line_is_refused_and_the_endpoint_ends_well() {
        for written in [&b"hello\n"[..], &[b'x'; 5000][..], &b""[..]] {
            let (endpoint, client) = site(
                "files",
                vec![keeper(Scope::Own, LOOPBACK)],
                &["data/files"],
                1,
            );
            let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
            let held = raw(&client, port, written);
            let (ended, model) = served.join().expect("served");
            drop(held);
            assert_eq!(ended, Ok(()), "{written:?}");
            assert!(model.events.borrow().is_empty());
        }
    }

    /// Verifies: REQ-BACKUP-216, REQ-BACKUP-208. Technique: partition.
    /// Oracle: specification -- what is wrong with the machine itself fails
    /// the endpoint's run, saying what: its key not there or none, its
    /// settings that do not read, a key admitted to what a hub received on
    /// a machine that holds nothing received, the shares' directory not
    /// there, and ZFS not answering a list or what a send asks; once the
    /// handshake stands, the client is told the machine could not answer.
    #[test]
    fn the_endpoint_fails_where_the_machine_itself_is_at_fault() {
        let ended = |endpoint: Side, model: Model, request: &str, client: &Side| {
            let (port, served) = serving(endpoint, model, Some(LOOPBACK));
            let (answered, _) = asking(client, "files", port, request);
            (served.join().expect("served").0, answered)
        };
        let fresh = || {
            site(
                "files",
                vec![keeper(Scope::Own, LOOPBACK)],
                &["data/files"],
                1,
            )
        };
        let (endpoint, client) = fresh();
        std::fs::remove_file(endpoint.credentials.path().join(crate::KEY)).expect("removed");
        let (failed, _) = ended(endpoint, machine(), "list", &client);
        let why = failed.expect_err("no key");
        assert!(
            why.starts_with("the endpoint's key, the credential key: "),
            "{why}"
        );
        let (endpoint, client) = fresh();
        std::fs::write(endpoint.credentials.path().join(crate::KEY), "no key").expect("written");
        let (failed, _) = ended(endpoint, machine(), "list", &client);
        let why = failed.expect_err("no key");
        assert!(why.starts_with("the endpoint: "), "{why}");
        let (endpoint, client) = fresh();
        endpoint.write(SERVED, "nothing the endpoint reads\n");
        let (failed, _) = ended(endpoint, machine(), "list", &client);
        let why = failed.expect_err("no settings");
        assert!(why.contains("etc/atomos/backup/endpoint: "), "{why}");
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Returned(files()), LOOPBACK)],
            &["data/files"],
            1,
        );
        let (failed, answered) = ended(endpoint, machine(), "list", &client);
        let unheld = "keeper is admitted to what this hub received of it, and its settings name \
                      no pool that holds it";
        assert_eq!(
            (failed, answered),
            (
                Err(unheld.to_owned()),
                Ok(Answered::Refused(format!(
                    "this machine could not answer: {unheld}"
                )))
            )
        );
        // No directory of the shares', which systemd makes for the
        // endpoint: the client is told before the run fails.
        let (endpoint, client) = fresh();
        std::fs::remove_dir(endpoint.root.path().join(HELD.trim_start_matches('/')))
            .expect("removed");
        let (failed, answered) = ended(endpoint, machine(), "list", &client);
        let why = failed.expect_err("no share");
        assert!(
            why.starts_with("keeper's share of the connections, ")
                && why.contains("atomos-backup-endpoint/keeper.0: "),
            "{why}"
        );
        assert_eq!(
            answered,
            Ok(Answered::Refused(format!(
                "this machine could not answer: {why}"
            )))
        );
        let mut unanswering = machine();
        unanswering.unanswering = true;
        let (endpoint, client) = fresh();
        let (failed, answered) = ended(endpoint, unanswering, "list", &client);
        assert_eq!(
            (failed, answered),
            (
                Err("listing for keeper at 127.0.0.1: ZFS did not answer".to_owned()),
                Ok(Answered::Refused(
                    "this machine could not answer: ZFS did not answer".to_owned()
                ))
            )
        );
        let mut unanswering = machine();
        unanswering.unanswering = true;
        let (endpoint, client) = fresh();
        let send = "send data/files atomos-20261215T020000Z";
        let (failed, _) = ended(endpoint, unanswering, send, &client);
        assert_eq!(
            failed,
            Err("finding what keeper at 127.0.0.1 asked to be sent: ZFS did not answer".to_owned())
        );
    }

    /// Verifies: REQ-BACKUP-6, REQ-BACKUP-210. Technique: partition.
    /// Oracle: specification (archreview-r35) -- a list the client is given
    /// is read whole by the backup's one reader before a byte of it is
    /// written out: a line of no list, a bookmark in a hub's list, and a
    /// list whose reader the client cannot tell fail it, nothing written;
    /// a list longer than its bound or no text is no list.
    #[test]
    fn the_client_writes_out_a_list_only_once_the_one_reader_took_it_whole() {
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let unread = |client: &Side, listed: &str| {
            let (port, answering) = answering(&endpoint, framed(listed), true);
            let (answered, given) = asking(client, "files", port, "list");
            answering.join().expect("answered");
            (answered.expect_err("refused"), given)
        };
        // The list of the days before sizes were listed: no line of it.
        let (why, given) = unread(&client, "data/files@atomos-20261214T020000Z 11 -\n");
        assert_eq!(
            why,
            "files at 127.0.0.1: it listed what no backup's list is: its line 1 is no line \
             of a backup's list: not `<pool>/<dataset>@atomos-<moment> <guid> <size> \
             <signature|->`, `<pool>/<dataset>#atomos-<moment> <guid>`, \
             `<volume>@atomos-<moment> <guid> <generation> <signature>`, \
             `<volume>#atomos-<moment> <guid>` or `deposit <pool>[/<dataset>] \
             SHA256:<fingerprint> <share> <key> <signature>`"
        );
        assert_eq!(given, "");
        // A machine's client is given the hub's list, which holds no
        // bookmark.
        client.write(SERVED, "machine keeper\n");
        let (why, given) = unread(&client, "data/files#atomos-20261214T020000Z 11\n");
        assert_eq!(
            why,
            "files at 127.0.0.1: it listed what no backup's list is: its line 1 is a \
             bookmark, which only a machine lists"
        );
        assert_eq!(given, "");
        // A client whose own endpoint's settings are not there.
        std::fs::remove_file(client.root.path().join(&SERVED[1..])).expect("removed");
        let (why, given) = unread(&client, "");
        assert!(
            why.ends_with("etc/atomos/backup/endpoint: No such file or directory (os error 2)"),
            "{why}"
        );
        assert_eq!(given, "");
        let none = ask::read_list(b"\xff\n", &Sender::Machine).expect_err("no text");
        let why = atomos_error::said(&none);
        assert_eq!(why, "it listed what is no text from its byte 0 on");
        assert_eq!(
            ask::read_list(b"", &Sender::Hub)
                .map(|list| list.entries.len())
                .ok(),
            Some(0)
        );
    }

    /// Verifies: REQ-BACKUP-216, REQ-BACKUP-211. Technique: error
    /// guessing, a machine whose ZFS cannot be reached. Oracle:
    /// specification -- the program serves the socket it is handed: a
    /// stranger is refused at the handshake and the run ends well, ZFS never
    /// asked; an admitted key's request is refused with what the machine
    /// could not reach, and the run fails, the machine's fault; a socket it
    /// cannot hold is that fault too.
    #[test]
    fn the_program_serves_the_socket_it_is_handed_and_reaches_zfs_only_for_a_request() {
        use std::os::fd::AsFd as _;
        // Where this machine's ZFS opens, the libraries' own tests hold it
        // (`atomos_zfs`'s, on the pooled machine).
        let zfs_opens = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/zfs")
            .is_ok();
        let program_serving = |endpoint: Side| {
            let listener = TcpListener::bind((LOOPBACK, 0)).expect("a port of the loopback");
            let port = listener.local_addr().expect("its address").port();
            let serving = std::thread::spawn(move || {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a test's own server accepts its own client (decision 0381)"
                )]
                let (accepted, _) = listener.accept().expect("a connection");
                let (root, credentials) = endpoint.place();
                program::served(root, credentials, unchecked(), accepted.as_fd())
            });
            (port, serving)
        };
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, serving) = program_serving(endpoint);
        let (answered, given) = asking(&client, "files", port, "list");
        let ended = serving.join().expect("served");
        assert!(
            zfs_opens
                || matches!(&answered, Ok(Answered::Refused(why))
                    if why.starts_with("this machine could not answer: ZFS: ZFS cannot be reached")),
            "{answered:?}"
        );
        assert!(
            zfs_opens || (ended == FAILED && given.is_empty()),
            "{ended}"
        );
        // A stranger, issuing with key 2.
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            2,
        );
        let (port, serving) = program_serving(endpoint);
        let (answered, _) = asking(&client, "files", port, "list");
        assert_eq!(serving.join().expect("served"), DONE);
        assert!(answered.is_err(), "{answered:?}");
        assert_eq!(
            atomos_error::said(&program::unaccepted(std::io::Error::other("it is closed"))),
            "the connection systemd accepted: it is closed"
        );
    }

    /// Verifies: REQ-BACKUP-210. Technique: partition. Oracle:
    /// specification -- what the program is asked to do by its command
    /// line: `ask` of an endpoint, given, refused or failed, each its own
    /// end; words that are no request, refused before anything is reached;
    /// and `serve` with no connection.
    #[test]
    fn the_program_ends_given_refused_or_failed_as_its_ask_did() {
        let invoked = |text: &str| {
            let words: Vec<&str> = text.split(' ').collect();
            atomos_testkit::command_line::started(&crate::command_line::COMMAND_LINE, &words)
                .unwrap_or_else(|why| panic!("{why}"))
        };
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let mut given = Vec::new();
        let ended = program::run(
            &invoked("ask files list"),
            client.place(),
            Ok(unchecked()),
            port,
            &mut given,
        );
        assert_eq!(served.join().expect("served").0, Ok(()));
        assert_eq!(ended, DONE);
        assert!(given.starts_with(b"data/files@atomos-20261214T020000Z 11 102400 QQ==\n"));
        let (endpoint, client) = site(
            "files",
            vec![keeper(Scope::Own, LOOPBACK)],
            &["data/files"],
            1,
        );
        let (port, served) = serving(endpoint, machine(), Some(LOOPBACK));
        let ended = program::run(
            &invoked("ask files send data/other atomos-20261215T020000Z"),
            client.place(),
            Ok(unchecked()),
            port,
            &mut Vec::new(),
        );
        assert_eq!(served.join().expect("served").0, Ok(()));
        assert_eq!(ended, REFUSED);
        let nowhere = Side::new("");
        for (asked, end) in [
            // Its standard input, which is no connection systemd accepted,
            // served on a machine with no settings.
            ("serve", FAILED),
            ("ask files list", FAILED),
            ("ask files list everything", REFUSED),
        ] {
            assert_eq!(
                program::run(
                    &invoked(asked),
                    nowhere.place(),
                    Ok(unchecked()),
                    1,
                    &mut Vec::new()
                ),
                end,
                "{asked}"
            );
        }
        // No revocation source made: no peer is taken unjudged, whatever
        // the command, and nothing is reached -- not even the grammar, which
        // refuses the last words above once a source is made.
        for asked in ["serve", "ask files list", "ask files list everything"] {
            assert_eq!(
                program::run(
                    &invoked(asked),
                    nowhere.place(),
                    Err(atomos_revocation::machine::Unopened::Twice),
                    1,
                    &mut Vec::new()
                ),
                FAILED,
                "{asked}"
            );
        }
    }
}
