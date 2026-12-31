// SPDX-License-Identifier: Apache-2.0

//! A deposit's line of the backup's list ([`Listed::Deposit`]): what the
//! key deposited opens ([`Opens`]), the line's words read, and a list's one
//! deposit of each pool and dataset. The deposit itself, its wrap and the
//! signature's check, is [`atomos_vault::deposit`]'s.

use std::fmt;
use std::str::FromStr;

use atomos_vault::deposit::Deposit;

use super::{Dataset, Listed, Mislisted, Unlisted, is_pool};
use crate::schema::units::Malformed;

/// What a key deposited with the project's backup key opens on its machine
/// ([`atomos_vault::deposit::Place`]): a pool, or a dataset with a key of
/// its own. The kind of key is what it opens, so a later kind is a variant
/// here and nothing else -- the vault master key `atomos machine
/// recover-vault` wraps (roadmap M8.24) is spelled with a character no name
/// of the one grammar holds (`vault:master`, say), so that its line and its
/// label are never a pool's.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Opens {
    /// A pool, by its name.
    Pool(String),
    /// A dataset with a key of its own, `<pool>/<dataset>`.
    Dataset(Dataset),
}

impl FromStr for Opens {
    type Err = Malformed;

    /// A pool's name, or a pool's name, `/`, and a dataset's name.
    fn from_str(text: &str) -> Result<Self, Malformed> {
        if is_pool(text) {
            return Ok(Self::Pool(text.to_owned()));
        }
        text.parse().map(Self::Dataset).map_err(|_| Malformed {
            expected: "a pool's name, or a dataset, <pool>/<dataset>, each a name",
        })
    }
}

impl fmt::Display for Opens {
    /// `data`, or `data/home`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pool(pool) => formatter.write_str(pool),
            Self::Dataset(dataset) => fmt::Display::fmt(dataset, formatter),
        }
    }
}

impl Listed {
    /// The deposit of the key that `opens` names, `words` the three after
    /// it, as [`Deposit::read`] reads them, and `signed` the machine's
    /// signature over it, which no deposit's line is without.
    pub(super) fn deposit(opens: &str, words: &str, signed: &str) -> Result<Self, Unlisted> {
        Ok(Self::Deposit {
            opens: opens
                .parse()
                .map_err(|_| Unlisted::NoOpens(opens.to_owned()))?,
            deposit: Deposit::read(words).map_err(|_| Unlisted::NoDeposit)?,
            signature: match signed {
                "-" => return Err(Unlisted::UnsignedDeposit),
                signed => signed.parse().map_err(|_| Unlisted::NoSignature)?,
            },
        })
    }

    /// Nothing where it is no deposit, or where no line of `kept` deposits
    /// what it opens; else refused as line `number`: a list holds one
    /// deposit of each pool and of each dataset with a key of its own.
    pub(super) fn once_among(&self, kept: &[Self], number: usize) -> Result<(), Mislisted> {
        let Self::Deposit { opens, .. } = self else {
            return Ok(());
        };
        let again = |line: &Self| matches!(line, Self::Deposit { opens: its, .. } if its == opens);
        if kept.iter().any(again) {
            return Err(Mislisted::Deposited {
                number,
                opens: opens.to_string(),
            });
        }
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use atomos_vault::deposit::{BackupKeys, Deposit};

    use super::Opens;
    use crate::schema::backup::tests::{SIGNED, said};
    use crate::schema::backup::{
        List, Listed, Machine, Mislisted, NAMESPACE, Sender, Signature, Unlisted,
    };

    /// A deposit's share as its line carries it: the unpadded base64 of 32
    /// bytes.
    const SHARE: &str = "w7xFrDUv5D/48KHMJtbMKfcfU23EF5BvhRPqRO1LsWE";

    /// A deposit's key as its line carries it: the unpadded base64 of 48
    /// bytes, a key and its tag.
    const WRAPPED: &str = "gzX6VtSHVi3iSPR778cnQzNAUd3/zCwJJ19mVFSZAxdZR0XuF8CPeYzX3OC6gVXc";

    /// A deposit's last three words: the fingerprint of a backup key made
    /// for this alone, [`SHARE`] and [`WRAPPED`]. A key is not wrapped here,
    /// which would need the secret's own type: the list carries a deposit's
    /// words, and what is wrapped in them is the vault's to open.
    pub(crate) fn deposit_words() -> String {
        let keys = BackupKeys::made().expect("a backup key");
        let fingerprint = keys.public().expect("its public half").fingerprint();
        format!("{fingerprint} {SHARE} {WRAPPED}")
    }

    /// Verifies: REQ-BACKUP-6, REQ-BACKUP-19, REQ-BACKUP-205. Technique:
    /// partition, syntax. Oracle: specification -- a deposit of a pool's
    /// key and of a dataset's own (docs/modules/backup.md), its line written
    /// again as itself, and what the machine signs of it (attack-r28-3).
    #[test]
    fn a_deposit_s_line_reads_as_it_is_written_and_signs_as_the_spec_says() {
        let words = deposit_words();
        let deposit = Deposit::read(&words).expect("a deposit");
        for (line, listed) in [
            (
                format!("deposit data {words} {SIGNED}"),
                Listed::Deposit {
                    opens: Opens::Pool("data".to_owned()),
                    deposit: deposit.clone(),
                    signature: SIGNED.parse().expect("a signature"),
                },
            ),
            (
                format!("deposit data/home {words} {SIGNED}"),
                Listed::Deposit {
                    opens: Opens::Dataset("data/home".parse().expect("a dataset")),
                    deposit,
                    signature: SIGNED.parse().expect("a signature"),
                },
            ),
        ] {
            assert_eq!(Listed::read(&line), Ok(listed.clone()), "{line}");
            assert_eq!(listed.line(), line);
        }
        // What the machine signs of a deposit: its line after the namespace
        // and the machine, without the signature (attack-r28-3).
        let office: Machine = "office".parse().expect("a machine");
        let listed = Listed::read(&format!("deposit data/home {words} {SIGNED}")).expect("read");
        assert_eq!(
            listed.signed(&office),
            Some(format!("{NAMESPACE} office deposit data/home {words}\n"))
        );
        for text in ["data", "data/home"] {
            let read: Opens = text.parse().expect(text);
            assert_eq!(read.to_string(), text);
        }
    }

    /// Verifies: REQ-BACKUP-6, REQ-BACKUP-19, REQ-BACKUP-205. Technique:
    /// partition, boundary, syntax. Oracle: specification -- a deposit's
    /// line (docs/modules/backup.md) of a word too few or too many, what it
    /// opens neither a pool nor a dataset, its fingerprint, share and key no
    /// deposit, or its signature `-` or none, the first fault in the
    /// fields' order said: no deposit is listed unsigned (attack-r28-3).
    #[test]
    fn a_deposit_s_line_that_is_none_is_refused_for_its_first_fault() {
        let words = deposit_words();
        let three = words.split(' ').collect::<Vec<_>>();
        let short = "A".repeat(42);
        for (line, refusal) in [
            ("deposit".to_owned(), Unlisted::Unshaped),
            (
                format!("deposit data {} {} {SIGNED}", three[0], three[1]),
                Unlisted::Unshaped,
            ),
            (format!("deposit data {words}"), Unlisted::Unshaped),
            (
                format!("deposit data {words} {SIGNED} x"),
                Unlisted::Unshaped,
            ),
            (format!("deposit {words} {SIGNED}"), Unlisted::Unshaped),
            (format!("deposit data  {words} {SIGNED}"), Unlisted::Spaced),
            (
                format!("deposit Data {words} {SIGNED}"),
                Unlisted::NoOpens("Data".to_owned()),
            ),
            (
                format!("deposit data/ {words} {SIGNED}"),
                Unlisted::NoOpens("data/".to_owned()),
            ),
            (
                format!("deposit /x {words} {SIGNED}"),
                Unlisted::NoOpens("/x".to_owned()),
            ),
            (
                format!("deposit data/home/more {words} {SIGNED}"),
                Unlisted::NoOpens("data/home/more".to_owned()),
            ),
            (
                format!("deposit Data md5:x {} {} -", three[1], three[2]),
                Unlisted::NoOpens("Data".to_owned()),
            ),
            (
                format!("deposit data md5:x {} {} -", three[1], three[2]),
                Unlisted::NoDeposit,
            ),
            (
                format!(
                    "deposit data SHA256:{short} {} {} {SIGNED}",
                    three[1], three[2]
                ),
                Unlisted::NoDeposit,
            ),
            (
                format!("deposit data {} {short} {} {SIGNED}", three[0], three[2]),
                Unlisted::NoDeposit,
            ),
            (
                format!(
                    "deposit data {} {} {} {SIGNED}",
                    three[0], three[1], three[1]
                ),
                Unlisted::NoDeposit,
            ),
            (format!("deposit data {words} -"), Unlisted::UnsignedDeposit),
            (format!("deposit data {words} !!!!"), Unlisted::NoSignature),
        ] {
            assert_eq!(Listed::read(&line), Err(refusal), "{line:?}");
        }
        for (refusal, said_as) in [
            (
                Unlisted::Unshaped,
                "not `<pool>/<dataset>@atomos-<moment> <guid> <signature|->`, \
                 `<pool>/<dataset>#atomos-<moment> <guid>`, \
                 `<volume>@atomos-<moment> <guid> <generation> <signature>`, \
                 `<volume>#atomos-<moment> <guid>` or \
                 `deposit <pool>[/<dataset>] SHA256:<fingerprint> <share> <key> <signature>`",
            ),
            (
                Unlisted::NoOpens("/x".to_owned()),
                "\"/x\" is neither a pool's name nor a dataset as the machine names it, \
                 <pool>/<dataset>",
            ),
            (
                Unlisted::NoDeposit,
                "its deposit is not a key's fingerprint, `SHA256:` and 43 characters of base64, \
                 then the base64 of a share of 32 bytes and of a key wrapped in 48",
            ),
            (
                Unlisted::UnsignedDeposit,
                "a deposit is listed with the signature of the machine whose key it is, never `-`",
            ),
        ] {
            assert_eq!(said(&refusal), said_as);
        }
        assert_eq!(
            "Data"
                .parse::<Opens>()
                .map_err(|refused| refused.to_string()),
            Err("expected a pool's name, or a dataset, <pool>/<dataset>, each a name".to_owned())
        );
    }

    /// Verifies: REQ-BACKUP-6, REQ-BACKUP-7, REQ-BACKUP-19. Technique:
    /// partition. Oracle: specification -- a list holds one deposit of each
    /// pool and dataset, from a machine or the hub and never from a volume's
    /// holder (docs/modules/backup.md; the coordinator's ruling of 2026-12-30
    /// on simpler-r16's finding 3): beside a snapshot it is read whole and
    /// written again as itself, a second of the pool is refused from either
    /// sender, and a dataset's own beside the pool's reads.
    #[test]
    fn a_list_holds_one_deposit_of_each_pool_and_dataset_and_none_from_a_holder() {
        let snapshot = "data/files@atomos-20261215T020000Z 9216473215066402315 -\n";
        let deposit = format!("deposit data {} {SIGNED}\n", deposit_words());
        let again = format!("deposit data {} {SIGNED}\n", deposit_words());
        for sender in [Sender::Machine, Sender::Hub] {
            let whole = format!("{snapshot}{deposit}");
            let list = List::read(&whole, &sender).expect("a snapshot and a deposit");
            assert_eq!(list.text(), whole);
            assert!(
                matches!(
                    &list.entries[..],
                    [Listed::Snapshot { .. }, Listed::Deposit { .. }]
                ),
                "{list:?}"
            );
            let twice = format!("{deposit}{snapshot}{again}");
            let refused = List::read(&twice, &sender).expect_err("the pool's key deposited twice");
            assert_eq!(
                refused,
                Mislisted::Deposited {
                    number: 3,
                    opens: "data".to_owned()
                }
            );
            assert_eq!(
                said(&refused),
                "its line 3 deposits the key of data again, where a list holds one of each"
            );
            let beside = format!("{deposit}deposit data/home {} {SIGNED}\n", deposit_words());
            assert_eq!(
                List::read(&beside, &sender).map(|list| list.entries.len()),
                Ok(2)
            );
        }
        let holder = Sender::Holder("forgejo".parse().expect("a volume"));
        assert_eq!(
            List::read(&deposit, &holder),
            Err(Mislisted::Foreign { number: 1 })
        );
        let bookmark = "data/files#atomos-20261215T020000Z 9216473215066402315\n";
        assert_eq!(
            List::read(&format!("{deposit}{bookmark}"), &Sender::Hub),
            Err(Mislisted::Bookmark { number: 2 })
        );
    }

    /// Verifies: REQ-BACKUP-187. Technique: partition. Oracle: the
    /// snapshots' program's signed text (atomos-modules,
    /// `backup/programs.rs`, SNAPSHOT: `printf '%s\n' "atomos-backup
    /// $machine $one $guid"`) for a dataset's snapshot, and the same with
    /// [`REPLICATED`](crate::schema::backup::REPLICATED) first, and the
    /// generation after it, for a volume's.
    #[test]
    fn a_snapshot_s_signature_is_over_its_machine_name_guid_and_generation() {
        let machine: Machine = "files".parse().expect("a machine");
        let dataset = Listed::read("data/files@atomos-20261215T020000Z 9 -").expect("a line");
        assert_eq!(
            dataset.signed(&machine).as_deref(),
            Some("atomos-backup files data/files@atomos-20261215T020000Z 9\n")
        );
        let volume = Listed::read(&format!("forgejo@atomos-20261215T020000Z 9 3.7 {SIGNED}"))
            .expect("a line");
        assert_eq!(
            volume.signed(&machine).as_deref(),
            Some("atomos-replication files forgejo@atomos-20261215T020000Z 9 3.7\n")
        );
        for bookmark in [
            "data/files#atomos-20261215T020000Z 9",
            "forgejo#atomos-20261215T020000Z 9",
        ] {
            assert_eq!(
                Listed::read(bookmark).expect("a line").signed(&machine),
                None
            );
        }
        assert_eq!(
            "Files"
                .parse::<Machine>()
                .map_err(|refused| refused.expected),
            Err("a machine, a name")
        );
        assert_eq!(
            "files"
                .parse::<Machine>()
                .map(|machine| machine.to_string()),
            Ok("files".to_owned())
        );
    }

    /// A real SSHSIG, made as `ssh-keygen -Y sign` makes it (atomos-vault's
    /// `administrator::Signature`), over `text` by `key`, joined as the list
    /// carries it.
    fn sshsig(key: &atomos_vault::administrator::PrivateKey, text: &str) -> Signature {
        let armoured =
            atomos_vault::administrator::Signature::made(key, NAMESPACE, text.as_bytes())
                .expect("signed")
                .to_string();
        let joined: String = armoured
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        joined.parse().expect("a signature the list carries")
    }

    /// Whether `signature`, as a list carries it, is `key`'s over `text`.
    fn verifies(signature: &Signature, text: &str) -> bool {
        let armoured =
            format!("-----BEGIN SSH SIGNATURE-----\n{signature}\n-----END SSH SIGNATURE-----\n");
        atomos_vault::administrator::Signature::read(&armoured)
            .and_then(|read| read.verify(NAMESPACE, text.as_bytes()))
            .is_ok()
    }

    /// Verifies: REQ-BACKUP-187. Technique: fault-injection, a forged
    /// signature in the list. Oracle: the roadmap's
    /// claim (M10.40, "a lower generation listed") -- a signature made over
    /// a snapshot's machine, name and GUID alone, or over a higher
    /// generation, verifies no listed generation; the holder's signature
    /// over the line's own text does.
    #[test]
    fn a_lower_generation_listed_under_another_signature_does_not_verify() {
        let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
        let machine: Machine = "holder".parse().expect("a machine");
        let listed = |generation: &str, signature: &Signature| {
            Listed::read(&format!(
                "forgejo@atomos-20261215T020000Z 9 {generation} {signature}"
            ))
            .expect("a line")
        };
        let honest = sshsig(
            &key,
            "atomos-replication holder forgejo@atomos-20261215T020000Z 9 0.7\n",
        );
        let line = listed("0.7", &honest);
        let text = line.signed(&machine).expect("a snapshot's text");
        assert!(verifies(&honest, &text));
        // Without the generation: the text the backup's snapshots sign.
        let without = sshsig(
            &key,
            "atomos-backup holder forgejo@atomos-20261215T020000Z 9\n",
        );
        assert!(!verifies(
            &without,
            &listed("0.7", &without).signed(&machine).expect("a text")
        ));
        // A lower generation listed under the higher one's signature.
        let lower = listed("0.6", &honest);
        assert!(!verifies(&honest, &lower.signed(&machine).expect("a text")));
        // Another machine's name in the text.
        let other: Machine = "copy".parse().expect("a machine");
        assert!(!verifies(&honest, &line.signed(&other).expect("a text")));
    }
}
