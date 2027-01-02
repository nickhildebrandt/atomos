// SPDX-License-Identifier: Apache-2.0

//! The delegation of the backup's programs (Q-454): what grants the
//! backup's accounts their powers over ZFS as the machine starts, on a
//! machine backed up and on its hub, and reads the hub's tree the import
//! of its pool made once (D-20261225-0413-3).

/// What grants the backup's accounts their powers over ZFS as the machine
/// starts (Q-454): what any of them held taken back first, so that a power
/// the image no longer grants is gone; a hold a send left -- a send cut
/// short by a crash -- let go; then, on a machine backed up, its staging
/// dataset made where it is not -- never mounted -- and each account given
/// its powers where it needs them and nowhere else; the datasets a stream
/// is received below given `volmode=none`, set again at every start, which
/// what is received below inherits and no account the backup delegates to
/// may change, so that a volume a stream makes is never a device the
/// kernel and udev read (attack-r5-2). On a machine, each dataset backed up
/// bounded by a quota that leaves the pool
/// [`HEADROOM`](atomos_config::schema::backup::HEADROOM) free when its
/// service fills it, so that the snapshot and the other datasets' markers
/// are still written (the review's finding 1). On a hub, the tree its
/// backups are received below is the import's of its pool to make, once
/// ([`Holding::tree`](atomos_config::schema::backup::Holding::tree)): a
/// part of it not there is said as an error, never made anew, empty (the
/// owner's D-20261225-0413-3), and the machine it is of given no power to
/// receive -- the rest of the hub's are, and the program ends well, as
/// every pull and the thinning require it: that machine's pull says the
/// loss again and ends failed. Where the tree's root is not there, nothing
/// is granted and it ends failed. The import made the tree apart -- never
/// mounted, written by a receive alone --, which is read here: a departure
/// said as a warning, never set back (D-20261223-0423-2). Each machine's
/// part bounded by a quota, its share of nine tenths of the room the pool's
/// datasets have beside its headroom -- reckoned and set by `atomos-pools
/// shared` through ZFS's library, the one reckoning of it
/// (`atomos_zfs_model::state::Room::shared`) -- so that one machine that
/// sends without end fills its own share and nobody else's. Its arguments
/// are what the build wrote: `machine <pool>...` for a machine backed up,
/// `hub <pool>` for a hub, whose machines are the files below
/// [`SOURCES`](super::SOURCES).
pub(super) const DELEGATION: &str = r#"#!/bin/sh
# Written by atomos: grants the backup's accounts their powers over ZFS, and
# nothing more (Q-454).
# Changes here are replaced on the next build; change the configuration instead.
set -euf
made() {
    dataset=$1; shift
    zfs list -H -o name "$dataset" >/dev/null 2>&1 || zfs create -u "$@" "$dataset"
}
@THERE@
# What the import made apart, read: a departure said, never set back.
apart() {
    for dataset; do
        mountpoint=$(zfs get -H -o value mountpoint "$dataset")
        readonly=$(zfs get -H -o value readonly "$dataset")
        [ "$mountpoint $readonly" = "none on" ] ||
            echo "<4>$dataset has mountpoint=$mountpoint and readonly=$readonly, where the import of its pool made it apart, none and on: a departure, said, and not set back"
    done
}
all_there() {
    every=0
    for dataset; do there "$dataset" || every=1; done
    return "$every"
}
taken_back() {
    for account in @ACCOUNTS@; do zfs unallow -r -u "$account" "$1"; done
}
sends_let_go() {
    zfs list -H -o name,userrefs -t snapshot -r "$1" |
    while read -r snapshot count; do
        [ "$count" -gt 0 ] || continue
        zfs holds -H "$snapshot" | while read -r _ tag _; do
            case $tag in
                atomos-send-*) zfs release "$tag" "$snapshot"; echo "$snapshot is let go of by $tag, a send that ended before it" ;;
            esac
        done
    done
}
role=$1; shift
case $role in
    machine)
        for pool; do
            taken_back "$pool"
            sends_let_go "$pool"
            made "$pool/@STAGING@" -o canmount=off -o mountpoint=none -o volmode=none
            # Made before it had one, or changed since: set at every start.
            zfs set volmode=none "$pool/@STAGING@"
            # Each dataset backed up bounded by a quota: what it holds and
            # what the pool has free but the headroom, so that a service
            # that fills its dataset leaves the pool room for the snapshot
            # and the other datasets' markers. Set at every start: it
            # follows the pool's size, a disk added to it too.
            available=$(zfs get -H -p -o value available "$pool")
            room=$(( available > @HEADROOM@ ? available - @HEADROOM@ : 0 ))
            [ "$room" -gt 0 ] || echo "<4>$pool has $available bytes free, less than the headroom of @HEADROOM@ bytes its backup keeps: each dataset backed up is bounded by what it holds"
            while read -r name _ _; do
                case $name in '#'*|'') continue ;; esac
                # Local and descendent: ZFS holds a snapshot's powers to
                # those its dataset grants its descendents.
                zfs allow -u @ENDPOINT_ACCOUNT@ @SENDS@ "$pool/$name"
                zfs allow -u @SNAPSHOT_ACCOUNT@ @SNAPSHOTS@ "$pool/$name"
                # What it takes of the pool: what it holds, or what it has
                # reserved where that is more -- ZFS refuses a quota below a
                # reservation, and the journal's dataset keeps one (Q-287).
                used=$(zfs get -H -p -o value used "$pool/$name")
                reserved=$(zfs get -H -p -o value reservation "$pool/$name")
                quota=$(( (used > reserved ? used : reserved) + room ))
                said=$(zfs set "quota=$quota" "$pool/$name" 2>&1) ||
                    echo "<4>$pool/$name is bounded by no new quota: $said"
            done < "@DATASETS@/$pool"
            echo "each dataset of $pool backed up is bounded by a quota $room bytes above what it holds or has reserved"
            zfs allow -u @RESTORE_ACCOUNT@ @RESTORES@ "$pool/@STAGING@"
            echo "the backup's accounts hold their powers over $pool"
        done ;;
    hub)
        pool=$1
        set +f
        sources=$(for file in @SOURCES@/*; do [ -f "$file" ] && echo "$file"; done)
        set -f
        for file in $sources; do (. "$file"; zfs unallow -r -u "$account" "$pool"); done
        taken_back "$pool"
        there "$pool/@RECEIVED@" || exit 1
        apart "$pool/@RECEIVED@"
        # Made by the import before it had one, or changed since: set at
        # every start (attack-r5-2).
        zfs set volmode=none "$pool/@RECEIVED@"
        sends_let_go "$pool/@RECEIVED@"
        received=
        for file in $sources; do
            machine=${file##*/}
            tree=$(. "$file"; echo "$tree")
            # Said, and that machine given no power to receive: its pull
            # holds itself, said again, while the rest of the hub runs --
            # every pull and the thinning require this unit.
            all_there $tree || continue
            apart $tree
            received="$received $pool/@RECEIVED@/$machine"
        done
        # Each machine's quota, its even share of nine tenths of the room
        # the pool's datasets have beside its headroom (Q-454, Q-509),
        # reckoned and set by the pools' program through ZFS's library.
        [ -z "$received" ] || @POOLS@ shared "$pool" $received
        for dataset in $received; do
            machine=${dataset##*/}
            (
                . "@SOURCES@/$machine"
                zfs allow -u "$account" @RECEIVES@ "$dataset"
                echo "$machine is received as $account"
            )
        done
        zfs allow -u @THIN_ACCOUNT@ @THINS@ "$pool/@RECEIVED@"
        zfs allow -d -u @ENDPOINT_ACCOUNT@ @SENDS@ "$pool/@RECEIVED@"
        echo "the hub's accounts hold their powers over $pool/@RECEIVED@"
        ;;
    *) echo "<3>$role is neither machine nor hub"; exit 2 ;;
esac
"#;

#[cfg(test)]
mod tests {
    use atomos_config::schema::backup::HEADROOM;

    use super::super::tests::{MONDAY, Machine, files, site, snapshotted, told};

    /// The hub's tree as it is: each dataset below the pool, by name.
    fn tree(hub: &Machine) -> String {
        hub.zfs(&[
            "list",
            "-H",
            "-o",
            "name",
            "-t",
            "filesystem",
            "-r",
            "backups",
        ])
    }

    /// Verifies: D-20261225-0413-3 (item 3). Technique: state transition --
    /// the tree made; a dataset's parent lost; its machine's pool's part
    /// lost; the whole tree lost. Oracle: the owner's decision ("never made
    /// again empty; a loss is said and what hangs on it held") and the
    /// coordinator's decision 5 of 2026-12-30 on madeonce (each dataset's
    /// parent from the project, never made by a pull): each part not there
    /// said as an error, nothing of the backup's making one anew, the
    /// machine it is of given no power to receive -- the delegation ending
    /// well for the rest of the hub -- and pulled not at all, never a first
    /// pull into an empty tree -- `zfs list` the same before and after; the
    /// tree's root lost, nothing granted and the delegation failed.
    #[test]
    fn a_part_of_the_hub_s_tree_lost_is_said_and_never_made_anew_nor_pulled_into() {
        let (machine, hub) = site();
        snapshotted(&machine, MONDAY);
        // A dataset's parent lost alone -- the first the pull takes, so
        // that nothing is received before it: said, and never made by the
        // pull.
        hub.zfs(&[
            "destroy",
            "-r",
            "backups/atomos-backups/files/data/atomos-journal",
        ]);
        let before = tree(&hub);
        let made = hub.calls().matches("zfs create").count();
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert!(
            told(&delegated).contains(
                "<3>backups/atomos-backups/files/data/atomos-journal, which the import of its \
                 pool makes once, is not there"
            ),
            "{}",
            told(&delegated)
        );
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1), "{}", told(&pull));
        assert!(
            told(&pull)
                .contains("<3>backups/atomos-backups/files/data/atomos-journal, which the import"),
            "{}",
            told(&pull)
        );
        assert_eq!(
            hub.calls().matches("zfs create").count(),
            made,
            "nothing made"
        );
        assert_eq!(tree(&hub), before, "nothing made anew");
        // Lost before anything was received below it: a generation's held
        // snapshot is never destroyed by `destroy -r`.
        hub.zfs(&["destroy", "-r", "backups/atomos-backups/files/data"]);
        let before = tree(&hub);
        let granted = hub
            .calls()
            .matches("zfs allow -u atomos-receive-1 ")
            .count();
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        // The rest of the hub runs: every pull and the thinning require the
        // delegation, which ends well.
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert!(
            told(&delegated).contains(
                "<3>backups/atomos-backups/files/data, which the import of its pool makes once, \
                 is not there: nothing is received below it, and it is not made anew, empty"
            ),
            "{}",
            told(&delegated)
        );
        assert_eq!(
            hub.calls()
                .matches("zfs allow -u atomos-receive-1 ")
                .count(),
            granted,
            "no power to receive below a tree that is not whole"
        );
        assert!(
            told(&delegated).contains("the hub's accounts hold their powers"),
            "the rest of the hub's granted"
        );
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1), "{}", told(&pull));
        assert!(
            told(&pull)
                .contains("<3>backups/atomos-backups/files/data/atomos-journal, which the import"),
            "{}",
            told(&pull)
        );
        assert!(!told(&pull).contains("pulled"), "{}", told(&pull));
        assert_eq!(tree(&hub), before, "nothing made anew");

        hub.zfs(&["destroy", "-r", "backups/atomos-backups"]);
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert_eq!(delegated.status.code(), Some(1), "{}", told(&delegated));
        assert!(told(&delegated).contains("<3>backups/atomos-backups, which the import"));
        let pull = hub.run("pull-a-backup", &["files"], None);
        assert_eq!(pull.status.code(), Some(1), "{}", told(&pull));
        assert_eq!(tree(&hub), "backups\n", "nothing made anew");
    }

    /// Verifies: D-20261223-0423-2 and D-20261225-0413-3. Technique: state
    /// transition -- the tree as the import made it apart; a person's
    /// `readonly=off` and `mountpoint` on parts of it; the delegation at
    /// the next start. Oracle: the review of madeonce, finding 7 -- the
    /// tree's properties are set once, by its making, and the delegation
    /// reads them: a departure said as a warning, never set back, and the
    /// machine still given its powers.
    #[test]
    fn a_departure_from_the_tree_made_apart_is_said_and_never_set_back() {
        let (_machine, hub) = site();
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert!(!told(&delegated).contains("<4>"), "{}", told(&delegated));
        hub.zfs(&["set", "readonly=off", "backups/atomos-backups/files"]);
        hub.zfs(&["set", "mountpoint=/srv/backups", "backups/atomos-backups"]);
        let delegated = hub.run("delegate-the-backup", &["hub", "backups"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        let said = told(&delegated);
        for (dataset, mountpoint, readonly) in [
            ("backups/atomos-backups", "/srv/backups", "on"),
            ("backups/atomos-backups/files", "none", "off"),
        ] {
            assert!(
                said.contains(&format!(
                    "<4>{dataset} has mountpoint={mountpoint} and readonly={readonly}, where the \
                     import of its pool made it apart, none and on: a departure, said, and not \
                     set back\n"
                )),
                "{said}"
            );
            assert_eq!(hub.property(dataset, "readonly"), readonly);
            assert_eq!(hub.property(dataset, "mountpoint"), mountpoint);
        }
        assert!(
            said.contains("files is received as atomos-receive-1"),
            "{said}"
        );
    }

    #[test]
    fn a_machine_s_accounts_get_their_powers_back_anew_and_a_send_s_hold_is_let_go() {
        let machine = files();
        // The staging made by the delegation, as at a machine's first start.
        machine.zfs(&["destroy", "data/atomos-restore"]);
        machine.zfs(&["snapshot", "data/srv@atomos-20261215T020000Z"]);
        machine.zfs(&["hold", "atomos-send-41", "data/srv@atomos-20261215T020000Z"]);
        machine.zfs(&["hold", "keep", "data/srv@atomos-20261215T020000Z"]);
        let delegated = machine.run("delegate-the-backup", &["machine", "data"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert!(told(&delegated).contains("is let go of by atomos-send-41"));
        assert_eq!(
            machine.property("data/srv@atomos-20261215T020000Z", "userrefs"),
            "1",
            "another's hold stays"
        );
        let calls = machine.calls();
        let first_grant = calls.find("zfs allow").expect("granted");
        for account in [
            "atomos-backup",
            "atomos-snapshot",
            "atomos-thin",
            "atomos-restore",
        ] {
            let taken = calls
                .find(&format!("zfs unallow -r -u {account} data"))
                .expect(account);
            assert!(
                taken < first_grant,
                "{account} taken back before anything is granted"
            );
        }
        for grant in [
            "zfs allow -u atomos-backup hold,release,send:encrypted data/srv",
            "zfs allow -u atomos-snapshot bookmark,destroy,mount,snapshot,userprop data/atomos-journal",
            "zfs allow -u atomos-restore create,destroy,mount,receive:append,userprop data/atomos-restore",
        ] {
            assert!(calls.contains(grant), "{grant}: {calls}");
        }
        assert!(
            !calls.contains(" send data") && !calls.contains(",receive,"),
            "{calls}"
        );
        // Made with `volmode=none`, which what is received below inherits:
        // a volume a stream makes is never a device (attack-r5-2).
        assert!(
            calls.contains(
                "zfs create -u -o canmount=off -o mountpoint=none -o volmode=none \
                 data/atomos-restore"
            ),
            "{calls}"
        );
        assert_eq!(machine.property("data/atomos-restore", "volmode"), "none");
    }

    #[test]
    fn each_dataset_backed_up_is_bounded_by_a_quota_that_leaves_the_pool_its_headroom() {
        let machine = files();
        machine.zfs(&["set", "used=5000000", "data/srv"]);
        // The journal's dataset keeps a reservation above what it holds
        // (Q-287): ZFS refuses a quota below it, so it is bounded above it.
        machine.zfs(&["set", "reservation=134217728", "data/atomos-journal"]);
        let free = 1_073_741_824;
        let delegated = machine.run("delegate-the-backup", &["machine", "data"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        let room = free - HEADROOM;
        assert!(told(&delegated).contains(&format!(
            "each dataset of data backed up is bounded by a quota {room} bytes above what it holds \
             or has reserved"
        )));
        assert_eq!(
            machine.property("data/srv", "quota"),
            (5_000_000 + room).to_string()
        );
        assert_eq!(
            machine.property("data/atomos-journal", "quota"),
            (134_217_728 + room).to_string()
        );
        machine.zfs(&["set", "reservation=0", "data/atomos-journal"]);

        // A disk added: the quota follows the pool's size at the next
        // start.
        machine.zfs(&["set", &format!("available={}", 2 * free), "data"]);
        let delegated = machine.run("delegate-the-backup", &["machine", "data"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        assert_eq!(
            machine.property("data/srv", "quota"),
            (5_000_000 + 2 * free - HEADROOM).to_string()
        );

        // Less free than the headroom: each holds what it holds and no
        // more, said; and a quota ZFS refuses said, every power granted.
        machine.zfs(&["set", &format!("available={}", HEADROOM - 1), "data"]);
        machine.fails(
            "set quota=98304 data/atomos-journal",
            "cannot set property for 'data/atomos-journal': size is less than current used or reserved space",
        );
        let delegated = machine.run("delegate-the-backup", &["machine", "data"], None);
        assert!(delegated.status.success(), "{}", told(&delegated));
        let said = told(&delegated);
        assert!(
            said.contains(&format!(
                "<4>data has {} bytes free, less than the headroom of {HEADROOM} bytes its backup keeps",
                HEADROOM - 1
            )),
            "{said}"
        );
        assert_eq!(machine.property("data/srv", "quota"), "5000000");
        assert!(
            said.contains("<4>data/atomos-journal is bounded by no new quota: cannot set property"),
            "{said}"
        );
        assert!(said.contains("the backup's accounts hold their powers over data"));
    }

    #[test]
    fn a_hub_bounds_each_machine_by_its_share_and_grants_it_its_own_part_alone() {
        let (_machine, hub) = site();
        // The calls the delegation made, before the test's own reading of a
        // property below adds one of its own.
        let calls = hub.calls();
        assert_eq!(hub.property("backups/atomos-backups", "readonly"), "on");
        assert_eq!(hub.property("backups/atomos-backups", "volmode"), "none");
        // Each machine's share reckoned and set by the pools' program
        // before its account is granted it -- never by a reckoning of the
        // script's own, nor a `zfs get` of it (the review of poolhardening,
        // finding 4) -- its dataset made by the import alone, never here.
        let shared = calls
            .find("atomos-pools shared backups backups/atomos-backups/files\n")
            .expect(&calls);
        let granted = calls.find("zfs allow -u atomos-receive-1 ").expect(&calls);
        assert!(shared < granted, "{calls}");
        // What it reads of the tree is whether the import made it apart.
        assert!(
            calls
                .lines()
                .filter(|call| call.starts_with("zfs get"))
                .all(|call| call.starts_with("zfs get -H -o value mountpoint ")
                    || call.starts_with("zfs get -H -o value readonly ")),
            "{calls}"
        );
        // Nothing made from the delegation's first call on: the test's own
        // making of the tree, as the import makes it, comes before.
        let delegation = &calls[calls.find("zfs unallow ").expect("taken back")..];
        assert!(!delegation.contains("zfs create"), "{calls}");
        for call in [
            "zfs unallow -r -u atomos-receive-1 backups",
            "zfs allow -u atomos-receive-1 create,hold,mount,receive:append,release,userprop backups/atomos-backups/files",
            "zfs allow -u atomos-thin destroy,mount,userprop backups/atomos-backups",
            "zfs allow -d -u atomos-backup hold,release,send:encrypted backups/atomos-backups",
        ] {
            assert!(calls.contains(call), "{call}: {calls}");
        }
        // The thinning's powers, exactly those named and granted once
        // (the coordinator's ruling of 2026-12-27 on `userprop`): none
        // more beside them, none granted by another call.
        let thinning: Vec<&str> = calls
            .lines()
            .filter(|call| call.starts_with("zfs allow ") && call.contains(" atomos-thin "))
            .collect();
        assert_eq!(
            thinning,
            ["zfs allow -u atomos-thin destroy,mount,userprop backups/atomos-backups"]
        );
        // The tree is read, never set: the import made it apart.
        assert!(
            !calls.contains("zfs set mountpoint")
                && !calls.contains("zfs set readonly")
                && !calls.contains("zfs set canmount"),
            "{calls}"
        );
        let neither = Machine::new("machine=x\n");
        let said = neither.run("delegate-the-backup", &["both"], None);
        assert_eq!(said.status.code(), Some(2));
        assert!(told(&said).contains("is neither machine nor hub"));
    }
}
