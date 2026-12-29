// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-backup, the backup's programs in Rust: the check
//! of what a restore fetched back from the hub, each dataset judged alone,
//! and the directory of each dataset's moment marker, made once where no
//! account but root's reaches it.

use super::declaration::messages;

messages! {
    /// `atomos-backup` was asked for no act it does.
    BACKUP_ACT_REFUSED = {
        id: "backup-act-refused",
        message_id: 0x3a03_5161_4ff1_4725_8104_1ed1_2809_bc4f,
        kind: Operational,
        category: Reliability,
        title: "atomos-backup was asked for no act it does",
        explanation: "atomos-backup is run by the backup's units alone, each \
                      with the act it asks for: `check <pool> asked`, \
                      `check <pool> ordered`, `mark <pool>` or \
                      `moment <pool> <snapshot>`. Its arguments \
                      were none of these, so it did nothing. The entry says \
                      what it was given.",
        remedy: "A unit atomos wrote never asks so: report it to atomos, \
                 with the unit that ran the program.",
        finding: None,
    };

    /// What the image tells the backup's programs -- a pool's list of its
    /// datasets, the settings, the signers, a restore order -- could not be
    /// read.
    BACKUP_IMAGE_UNREAD = {
        id: "backup-image-unread",
        message_id: 0x8895_42f8_6ac4_4341_abd6_3f2b_3681_495e,
        kind: Operational,
        category: Reliability,
        title: "What the image tells the backup could not be read",
        explanation: "atomos-backup reads what the build wrote into the image \
                      for it: each pool's list of the datasets it backs up, \
                      the backup's settings, the machine's signers and the \
                      pool's restore order. One of them is not there or not \
                      as the build writes it, so the program did nothing. The \
                      entry names the file and why.",
        remedy: "The image was changed by hand, or a unit names a pool the \
                 image backs up nothing of: build and update the image \
                 again; where it stays, report it to atomos.",
        finding: None,
    };

    /// A key a check cut short left loaded below the restore's staging was
    /// let go of before this check loaded any.
    RESTORE_KEY_LET_GO = {
        id: "restore-key-let-go",
        message_id: 0x01f3_c9de_3f4a_4ecd_a494_c05d_0d8a_f932,
        kind: Information,
        category: Build,
        title: "A key an earlier check left loaded is let go of",
        explanation: "A check of what a restore fetched loads the pool's key \
                      into each dataset it reads, and lets it go when it is \
                      done. A check stopped before then -- its unit stopped, \
                      the machine turned off -- leaves the key loaded, and \
                      ZFS loads no key twice: so every check first lets go of \
                      each key it finds loaded below the restore's staging. \
                      The entry names the dataset.",
        remedy: "Nothing: the check goes on. An earlier check was stopped; \
                 its own entries say where.",
        finding: None,
    };

    /// What a check read could not be let go of as its read ended: its
    /// mount, or its key.
    RESTORE_NOT_LET_GO = {
        id: "restore-not-let-go",
        message_id: 0xf8b4_06ec_1735_afa4_9537_a866_b805_0b0e,
        kind: Operational,
        category: Reliability,
        title: "A check could not let go of what it read",
        explanation: "A check of what a restore fetched mounts each dataset's \
                      snapshot in a mount namespace of its own and loads the \
                      pool's key into it, and lets both go as the dataset's \
                      read ends. Here one could not be let go of. A mount ends \
                      with the check's namespace at the latest, and the next \
                      check lets go first of every key it finds loaded below \
                      the staging. The entry names the dataset or the place, \
                      and why.",
        remedy: "Nothing, as a rule: the next check lets the key go. Where it \
                 says so again, look at what holds the dataset (`zfs \
                 get keystatus`, the mounts of the check's unit).",
        finding: None,
    };

    /// One dataset fetched back from the hub is whole, this machine's own
    /// and of the moment asked, and restores.
    RESTORE_DATASET_READ = {
        id: "restore-dataset-read",
        message_id: 0xa017_3c30_ce58_4de7_a1b9_c454_dba2_af52,
        kind: Information,
        category: Build,
        title: "A dataset fetched back from the hub is whole and restores",
        explanation: "The dataset is sealed -- encrypted, its own encryption \
                      root, under a raw key -- a filesystem, a snapshot this \
                      machine took and of the moment asked, as the moment \
                      marker inside its encrypted data says, and every block \
                      of it that holds data was read with the pool's key, \
                      which checks each block's MAC: a hub that changed a \
                      block would have made that read fail. Holes, which hold \
                      nothing, are not read. The entry names the dataset, the \
                      moment, the files and bytes read, and how the machine \
                      knows the snapshot as its own.",
        remedy: "Nothing.",
        finding: None,
    };

    /// One dataset fetched back from the hub is refused, and holds back
    /// nothing but itself.
    RESTORE_DATASET_REFUSED = {
        id: "restore-dataset-refused",
        message_id: 0xf3a4_a7be_e314_404c_9cf0_0419_70d8_13f3,
        kind: Operational,
        category: Reliability,
        title: "A dataset fetched back from the hub is refused",
        explanation: "The check judges each dataset of the pool alone. This \
                      one was not fetched, or is not what a backup of this \
                      machine's is -- in the clear, under another key, a \
                      volume, a snapshot this machine never took, one of \
                      another moment, or one whose blocks fail their MAC when \
                      read with the pool's key -- or reading it failed. It is \
                      not put in place; the live dataset stays as it is, and \
                      the pool's other datasets that the check found whole \
                      are restored. The entry names the dataset and why.",
        remedy: "Read why. A dataset changed on the hub, or one of another \
                 moment, means the hub cannot be trusted: restore it from \
                 another copy, and look at the hub. A dataset whose marker \
                 names an older moment was full when that snapshot was \
                 taken: restore it as of an earlier moment, or free room in \
                 it before its next snapshot.",
        finding: None,
    };

    /// A dataset is still being read: how far.
    RESTORE_READING = {
        id: "restore-reading",
        message_id: 0x487b_ae3f_e240_4c3b_a83d_f17e_fc23_cd1a,
        kind: Information,
        category: Build,
        title: "A dataset fetched back from the hub is still being read",
        explanation: "The check reads every block of each dataset that holds \
                      data, with the pool's key, and says every minute how \
                      far it is with each dataset it is still reading: the \
                      bytes read, and the bytes the snapshot holds as ZFS \
                      counts them before compression. A dataset is read in \
                      the time its data takes; holes are not read, so a file \
                      that only says it is large costs nothing. The check \
                      has no time limit: a slow read is slow, never refused. \
                      For a restore order, once a dataset is whole and a \
                      minute passes in which no other read ends, the reads \
                      still going are stopped and follow at a later start.",
        remedy: "Nothing: wait. The entry names the dataset and how far it \
                 is.",
        finding: None,
    };

    /// The check could not run at all: ZFS, the image's files or the
    /// pool's key could not be reached.
    RESTORE_CHECK_FAILED = {
        id: "restore-check-failed",
        message_id: 0xb964_2e90_aeb3_46f2_b1d9_322e_4f34_1914,
        kind: Operational,
        category: Reliability,
        title: "The check of what was fetched back from the hub could not run",
        explanation: "Before it judges any dataset, the check reads what the \
                      image tells it, opens ZFS's libraries, reads the pool's \
                      key and makes where it mounts what it reads; one of \
                      these failed, so no dataset was judged, nothing marked \
                      and nothing put in place. The entry names the pool and \
                      what failed.",
        remedy: "Mend what the entry names -- a vault not open leaves the \
                 pool's key out -- and check again: `atomos restore`, or the \
                 next start where an order waits.",
        finding: None,
    };

    /// There was nothing to check for the pool's restore order.
    RESTORE_NOTHING_TO_CHECK = {
        id: "restore-nothing-to-check",
        message_id: 0x177e_4299_8fd9_4c68_85f6_a18f_fe10_25d9,
        kind: Information,
        category: Build,
        title: "There is nothing to check for the pool's restore order",
        explanation: "The check of a restore order runs at every start, and \
                      checks only where the image carries a restore the pool \
                      has not carried out, and that it was not checked for \
                      yet. The entry says which of these is so.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Nothing of the pool was fetched for the check to check.
    RESTORE_NOTHING_FETCHED = {
        id: "restore-nothing-fetched",
        message_id: 0x22da_9c8a_275c_464e_a75f_d4ea_8ad2_4add,
        kind: Operational,
        category: Reliability,
        title: "Nothing of the pool was fetched back from the hub",
        explanation: "The check reads what a fetch left below the pool's \
                      staging, and the staging names no moment it was \
                      fetched as of: no fetch ended, or a release took away \
                      what one left.",
        remedy: "Fetch the pool's backups first, then check them: `atomos \
                 restore` does both. Where a fetch was started, its own \
                 entries say why it ended.",
        finding: None,
    };

    /// The pool's backups were checked for its restore order: the machine
    /// starts again to put in place what the check found whole.
    RESTORE_CHECKED_FOR_ORDER = {
        id: "restore-checked-for-order",
        message_id: 0x0118_d7a5_5199_4e51_ab0c_88fd_8936_2a9f,
        kind: Information,
        category: Build,
        title: "The pool's backups are checked for its restore order",
        explanation: "Every dataset the restore order puts back and has not \
                      put in place yet was judged, each alone, and those \
                      found whole are marked for the order on the pool's own \
                      dataset, where only root marks: the machine starts \
                      again, and puts them in place before it mounts the \
                      pool. A dataset the check refused, or whose slow read \
                      it stopped, is not marked: the order stays pending for \
                      it, its reason kept on the pool, and it is fetched and \
                      checked again at the next start. The entry names the \
                      order, the moment, the datasets marked and those left.",
        remedy: "Nothing, where every dataset is marked. Otherwise read the \
                 entries that refused a dataset; a dataset refused again at \
                 each start needs its backup looked at on the hub.",
        finding: None,
    };

    /// A read still going was stopped for a restore order, so that the
    /// datasets found whole are put in place now: it follows at a later
    /// start.
    RESTORE_DATASET_LATER = {
        id: "restore-dataset-later",
        message_id: 0x995a_eb3e_7796_6678_15ee_ee41_1a6e_01f1,
        kind: Information,
        category: Build,
        title: "A slow dataset of a restore order follows at a later start",
        explanation: "For a restore order, the check puts in place what it \
                      found whole without waiting for the slowest read: once \
                      a dataset is whole and a minute passes in which no \
                      other read ends, it stops the reads still going and \
                      marks the whole ones, so that the machine starts again \
                      and their services start. A dataset whose read was \
                      stopped is kept as fetched, the order stays pending \
                      for it, and the check reads it again at the next \
                      start, alone or with others left. The entry names the \
                      dataset and how far its read was.",
        remedy: "Nothing: the restore takes it up at the next start, and \
                 says when it is in place.",
        finding: None,
    };

    /// The check for the order found nothing whole: nothing is marked and
    /// the machine does not start again for it.
    RESTORE_NOTHING_WHOLE = {
        id: "restore-nothing-whole",
        message_id: 0xbf99_3dd7_062b_48f7_bef5_2c57_3eee_3ff1,
        kind: Operational,
        category: Reliability,
        title: "No dataset fetched for the restore order is whole",
        explanation: "The check refused every dataset the restore order puts \
                      back, so nothing is marked for the order, nothing is \
                      put in place, and the machine does not start again for \
                      it. The pool keeps its datasets as they are. The \
                      entries before this one say why each was refused.",
        remedy: "Read why each dataset was refused. Restore from another \
                 copy, or as of another moment, with a new restore order.",
        finding: None,
    };

    /// The pool's directory of a dataset's moment marker was made, once,
    /// where no account but root's can rename or replace it.
    MARKER_DIRECTORY_MADE = {
        id: "marker-directory-made",
        message_id: 0xa6b0_bfd1_6759_4cae_87c1_017f_aba9_27e6,
        kind: Information,
        category: Build,
        title: "A dataset's moment marker has its directory",
        explanation: "Each dataset a restore puts back holds a moment marker, \
                      which each snapshot writes inside its encrypted data, so \
                      that a restore knows the moment it is of. Its directory \
                      is root's, made once, and immutable: no account -- not \
                      the service whose dataset it is in -- can rename, \
                      replace or fill it, while the snapshots' account writes \
                      the marker in it. The entry names the directory.",
        remedy: "Nothing.",
        finding: None,
    };

    /// Something other than the backup's stood where a dataset's moment
    /// marker's directory belongs: moved aside, never removed, and the
    /// backup's made in its place.
    MARKER_DIRECTORY_MOVED_ASIDE = {
        id: "marker-directory-moved-aside",
        message_id: 0x5eb1_486a_2201_4182_ad8e_a774_9713_e42c,
        kind: Operational,
        category: Reliability,
        title: "Something stood where a moment marker belongs, and was moved aside",
        explanation: "Where a dataset's moment marker's directory belongs \
                      stood something the backup did not make -- a link, a \
                      file, or a directory of another account's -- before \
                      the backup's own was made there. It was renamed \
                      beside it, never removed or followed, and the backup's \
                      directory made in its place, immutable from then on. \
                      The entry names the place and the name it was moved \
                      to.",
        remedy: "Look at what was moved aside: a service whose dataset it \
                 is, or a person, put it there. Take it away when it is not \
                 needed.",
        finding: None,
    };

    /// The directory of a dataset's moment marker could not be made: its
    /// snapshots carry no marker, and a restore refuses that dataset
    /// alone.
    MARKER_DIRECTORY_UNMADE = {
        id: "marker-directory-unmade",
        message_id: 0x7400_6cda_2c20_475d_9400_a246_b409_e4b2,
        kind: Operational,
        category: Reliability,
        title: "A dataset's moment marker has no directory",
        explanation: "The directory of the dataset's moment marker could not \
                      be made: the dataset is full, or something is renamed \
                      into its place again each time. Its snapshots are taken \
                      with the pool's others, but carry no marker of their \
                      moment, so a restore refuses that dataset alone; the \
                      pool's other datasets are backed up and restored as \
                      before. The entry names the place and why.",
        remedy: "Free room in the dataset, or find what renames something \
                 into the place; the directory is made before the next \
                 snapshot.",
        finding: None,
    };

    /// `atomos-backup mark` could not make `CAP_LINUX_IMMUTABLE`
    /// ineffective, as it started or after a directory's flag, so it
    /// marked nothing more.
    MARKER_CAPABILITY_KEPT = {
        id: "marker-capability-kept",
        message_id: 0xfcfe_f2f9_ee29_4c73_9cc8_637e_8fa0_e937,
        kind: Operational,
        category: Security,
        title: "The backup's marks were not made: a capability could not be lowered",
        explanation: "atomos-backup makes each dataset's marker directory \
                      immutable, and holds the capability that sets the flag \
                      effective only for that call. As it started, or after it \
                      set a directory's flag, the kernel refused to make it \
                      ineffective, so it made no directory more for the pool \
                      and failed; the pool's snapshots are not taken until it \
                      runs again. The entry names the pool, the directory \
                      where it was after a flag, and the kernel's answer.",
        remedy: "A unit atomos wrote never runs it so: report it to atomos, \
                 with the entry.",
        finding: None,
    };

    /// A dataset's moment marker could not be written as its snapshot was
    /// about to be taken: that snapshot carries none, and a restore of it
    /// refuses that dataset alone.
    MARKER_UNWRITTEN = {
        id: "marker-unwritten",
        message_id: 0xd506_373b_5c02_34d9_2175_dd19_ff78_ccff,
        kind: Operational,
        category: Reliability,
        title: "A dataset's moment marker could not be written",
        explanation: "As the pool's snapshot was about to be taken, the \
                      dataset's moment marker could not be written: the \
                      dataset is full, or the marker's directory is not the \
                      one the backup made and made immutable. The snapshot is \
                      taken with the pool's others, but carries no marker of \
                      its moment, so a restore of it refuses that dataset \
                      alone. The entry names the dataset, the place and why.",
        remedy: "Free room in the dataset; where the directory is not the \
                 backup's, its mark unit moves what stands there aside before \
                 the next snapshot.",
        finding: None,
    };
}
