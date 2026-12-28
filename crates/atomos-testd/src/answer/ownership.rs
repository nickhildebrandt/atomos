// SPDX-License-Identifier: Apache-2.0

//! Who owns a file and who its access control list names: the claims
//! `file-owner`, `file-group` and `file-acl`, every account and group named
//! by systemd's user database (decision 0317) and never guessed at where it
//! does not answer.

use atomos_error::said;
use atomos_user_database::Database;

use super::{Answer, missing, unread};

/// Whether the user `accounts` names as `path`'s owner is `owner`.
pub(super) fn owned_by(path: &str, owner: &str, accounts: &Database) -> Answer {
    match owner_of(path) {
        Err(error) => unread(path, &error),
        Ok((uid, _)) => named(uid, owner, (path, "owned by"), |uid| {
            accounts
                .user_by_uid(uid)
                .map(|user| user.map(|user| user.name))
        }),
    }
}

/// Whether the group `accounts` names as `path`'s group is `group`.
pub(super) fn in_group(path: &str, group: &str, accounts: &Database) -> Answer {
    match owner_of(path) {
        Err(error) => unread(path, &error),
        Ok((_, gid)) => named(gid, group, (path, "in group"), |gid| {
            accounts
                .group_by_gid(gid)
                .map(|group| group.map(|group| group.name))
        }),
    }
}

/// Where the kernel keeps a path's access control list.
pub(crate) const ACL: &str = "system.posix_acl_access";

/// Whether a path's access control list holds this entry.
pub(super) fn acl_holds(path: &str, entry: &str, accounts: &Database) -> Answer {
    match acl_of(path, accounts) {
        Err(failed) => failed,
        Ok(entries) if entries.iter().any(|held| held == entry) => Answer::Ok(super::value(entry)),
        Ok(entries) if entries.is_empty() => {
            Answer::Failed(format!("{path} has no access control list"))
        }
        Ok(entries) => Answer::Failed(format!(
            "{path}'s access control list is {}",
            entries.join(",")
        )),
    }
}

/// A path's access control list, an entry each as `getfacl` writes it --
/// none where it has none --, or the failed answer of why it cannot be
/// read: refused where the system denied it ([`Answer::failed_by`]).
fn acl_of(path: &str, accounts: &Database) -> Result<Vec<String>, Answer> {
    match atomos_syscall::fs::getxattr(path, ACL) {
        Ok(value) => {
            entries(&value, accounts).map_err(|unread| Answer::Failed(why_unread(path, &unread)))
        }
        Err(atomos_syscall_process::Errno::NODATA) => Ok(Vec::new()),
        Err(atomos_syscall_process::Errno::NOENT) => Err(missing(path)),
        Err(error) => Err(Answer::failed_by(
            error.kind(),
            format!(
                "{path}'s access control list cannot be read: {}",
                said(&error)
            ),
        )),
    }
}

/// Why `path`'s access control list is not said: a list the kernel does
/// not write -- which only a value other than the kernel's reaches -- or one
/// whose accounts the user database did not name.
fn why_unread(path: &str, unread: &Unread) -> String {
    match unread {
        Unread::Unwritten => {
            format!("{path}'s access control list is not one the kernel writes")
        }
        Unread::Unnamed(error) => {
            format!("{path}'s access control list is not named: {}", said(error))
        }
    }
}

/// Why an access control list's entries are not written as `getfacl`
/// writes them.
#[derive(Debug)]
enum Unread {
    /// The list is not one the kernel writes.
    Unwritten,
    /// The user database did not answer for an account or group it names.
    Unnamed(atomos_user_database::Error),
}

/// The entries of an access control list as the kernel keeps it (a version
/// of 2, then eight bytes an entry: tag, permissions, id), as `getfacl`
/// writes them, each user and group named by `accounts` where it names
/// them, and by its number where it names nobody of it. A database that
/// does not answer names nothing: the entries are not guessed at.
fn entries(value: &[u8], accounts: &Database) -> Result<Vec<String>, Unread> {
    let (whole, rest) = value
        .strip_prefix(&2u32.to_le_bytes())
        .ok_or(Unread::Unwritten)?
        .as_chunks::<8>();
    if !rest.is_empty() {
        return Err(Unread::Unwritten);
    }
    whole
        .iter()
        .map(|entry| {
            let tag = u16::from_le_bytes([entry[0], entry[1]]);
            let bits = u16::from_le_bytes([entry[2], entry[3]]);
            let id = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
            let named = |name: Option<String>| name.unwrap_or_else(|| id.to_string());
            let who = match tag {
                0x01 => "user:".to_owned(),
                0x02 => {
                    let user = accounts.user_by_uid(id).map_err(Unread::Unnamed)?;
                    format!("user:{}", named(user.map(|user| user.name)))
                }
                0x04 => "group:".to_owned(),
                0x08 => {
                    let group = accounts.group_by_gid(id).map_err(Unread::Unnamed)?;
                    format!("group:{}", named(group.map(|group| group.name)))
                }
                0x10 => "mask:".to_owned(),
                0x20 => "other:".to_owned(),
                _ => return Err(Unread::Unwritten),
            };
            let may = |bit: u16, letter: char| if bits & bit == 0 { '-' } else { letter };
            Ok(format!(
                "{who}:{}{}{}",
                may(4, 'r'),
                may(2, 'w'),
                may(1, 'x')
            ))
        })
        .collect()
}

/// The numeric owner and group of a path, or why they cannot be read.
fn owner_of(path: &str) -> Result<(u32, u32), std::io::Error> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(path)?;
    Ok((metadata.uid(), metadata.gid()))
}

/// Whether a numeric id is the one the named account or group has, as
/// `name_of` -- systemd's user database (decision 0317) -- names the id.
///
/// A configuration may give an owner as a number, and then the number is
/// the answer: the build took it as it was, whether or not anything names
/// it. A database that does not answer is no answer either way.
fn named(
    id: u32,
    wanted: &str,
    (path, relation): (&str, &str),
    name_of: impl FnOnce(u32) -> Result<Option<String>, atomos_user_database::Error>,
) -> Answer {
    if let Ok(number) = wanted.parse::<u32>() {
        return if number == id {
            Answer::Ok(super::value(id.to_string()))
        } else {
            Answer::Failed(format!("{path} is {relation} {id}, not {number}"))
        };
    }
    match name_of(id) {
        Ok(Some(name)) if name == wanted => Answer::Ok(super::value(format!("{name} ({id})"))),
        Ok(Some(name)) => Answer::Failed(format!("{path} is {relation} {name:?}, not {wanted:?}")),
        Ok(None) => Answer::Failed(format!(
            "{path} is {relation} {id}, not {wanted:?}: the user database does not name {id}"
        )),
        Err(error) => Answer::Failed(format!(
            "{path} is {relation} {id}, and {}, so {wanted:?} is a guess",
            said(&error)
        )),
    }
}

#[cfg(test)]
mod tests {
    use atomos_user_database::multiplexer::{Multiplexer, Records, group, user};
    use atomos_user_database::{Database, WITHIN};

    use super::super::value;
    use super::{Answer, Unread};

    /// A directory of one test's own, gone when the test is.
    fn scratch(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-testd-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A file of `directory`'s, holding a line.
    fn file_in(directory: &tempfile::TempDir) -> String {
        let path = directory.path().join("file");
        std::fs::write(&path, "x").expect("a writable temporary directory");
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn a_list_beneath_a_file_says_why_it_cannot_be_read() {
        let temporary = scratch("unreadable");
        let file = temporary.path().join("file");
        std::fs::write(&file, "x").expect("written");
        let beneath = format!("{}/x", file.display());
        let unasked = Database::at(temporary.path().join("unasked"), WITHIN);
        let Err(Answer::Failed(why)) = super::acl_of(&beneath, &unasked) else {
            panic!("a list beneath a file was read");
        };
        assert!(
            why.starts_with(&format!("{beneath}'s access control list cannot be read: "))
                && why.ends_with("(os error 20)"),
            "{why}"
        );
    }

    #[test]
    fn a_list_the_kernel_does_not_write_is_said_as_one() {
        // The kernel writes every list it keeps in its own form, so no file
        // reaches this: the words are held to the variant here.
        assert_eq!(
            super::why_unread("/srv/x", &Unread::Unwritten),
            "/srv/x's access control list is not one the kernel writes"
        );
    }

    #[test]
    fn an_access_control_list_is_read_as_getfacl_writes_it() {
        let acl = |entries: &[(u16, u16, u32)]| {
            let mut value = 2u32.to_le_bytes().to_vec();
            for (tag, bits, id) in entries {
                value.extend(tag.to_le_bytes());
                value.extend(bits.to_le_bytes());
                value.extend(id.to_le_bytes());
            }
            value
        };
        let any = u32::MAX;
        // Named by a user database of the test's own: a user and a group it
        // has, and one of each it has not, by their numbers.
        let directory = tempfile::Builder::new()
            .prefix("atomos-testd-acl-")
            .tempdir()
            .expect("a directory of the test's own");
        let multiplexer = Multiplexer::serving(
            &directory.path().join("io.systemd.Multiplexer"),
            Records {
                users: vec![user("ada", 4243)],
                groups: vec![group("adm", 4242)],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let accounts = Database::at(multiplexer.socket().to_path_buf(), WITHIN);
        assert_eq!(
            super::entries(
                &acl(&[
                    (1, 7, any),
                    (2, 6, 4243),
                    (2, 4, 4244),
                    (4, 5, any),
                    (8, 5, 4242),
                    (8, 1, 4245),
                    (0x10, 5, any),
                    (0x20, 0, any)
                ]),
                &accounts
            )
            .ok(),
            Some(
                [
                    "user::rwx",
                    "user:ada:rw-",
                    "user:4244:r--",
                    "group::r-x",
                    "group:adm:r-x",
                    "group:4245:--x",
                    "mask::r-x",
                    "other::---"
                ]
                .map(str::to_owned)
                .to_vec()
            )
        );
        for (value, what) in [
            (b"\x01\0\0\0".to_vec(), "another version"),
            (vec![2, 0, 0, 0, 1], "not whole entries"),
            (acl(&[(0x40, 7, any)]), "no such tag"),
        ] {
            assert!(
                matches!(super::entries(&value, &accounts), Err(Unread::Unwritten)),
                "{what}"
            );
        }
    }

    #[test]
    fn an_entry_whose_account_the_database_cannot_look_up_is_not_guessed_at() {
        let entry = |tag: u16, id: u32| {
            let mut value = 2u32.to_le_bytes().to_vec();
            value.extend(tag.to_le_bytes());
            value.extend(5u16.to_le_bytes());
            value.extend(id.to_le_bytes());
            value
        };
        let directory = tempfile::Builder::new()
            .prefix("atomos-testd-unnamed-")
            .tempdir()
            .expect("a directory of the test's own");
        let socket = directory.path().join("io.systemd.Multiplexer");
        let accounts = Database::at(socket.clone(), WITHIN);
        // No database: a user's and a group's entry is no number but the
        // fault, which the claim fails with.
        for value in [entry(0x02, 4243), entry(0x08, 4242)] {
            let Err(Unread::Unnamed(error)) = super::entries(&value, &accounts) else {
                panic!("a database that does not answer names nothing");
            };
            assert!(
                matches!(&error, atomos_user_database::Error::Unreachable { socket: at, .. } if *at == socket),
                "{}",
                atomos_error::said(&error)
            );
        }
        // An entry that names nobody asks nothing.
        assert_eq!(
            super::entries(&entry(0x20, u32::MAX), &accounts).ok(),
            Some(vec!["other::r-x".to_owned()])
        );
    }

    #[test]
    fn an_access_control_list_without_the_entry_is_said_whole() {
        let directory = scratch("acl-without");
        let path = file_in(&directory);
        // The entry names the test's own group, which every user namespace
        // it can run in maps: the kernel refuses an entry naming a group the
        // namespace does not map with EINVAL (acl(5), user_namespaces(7)).
        // The database names another group, not this one.
        let own = atomos_syscall::process::getegid().as_raw();
        let other = own.wrapping_add(1);
        // owner rwx, group r-x, the test's group r-x, the mask r-x, others
        // r-x.
        let mut value = 2u32.to_le_bytes().to_vec();
        for (tag, bits, id) in [
            (1u16, 7u16, u32::MAX),
            (4, 5, u32::MAX),
            (8, 5, own),
            (0x10, 5, u32::MAX),
            (0x20, 5, u32::MAX),
        ] {
            value.extend(tag.to_le_bytes());
            value.extend(bits.to_le_bytes());
            value.extend(id.to_le_bytes());
        }
        atomos_syscall::fs::setxattr(path.as_str(), super::ACL, &value)
            .expect("an access control list: a filesystem that keeps one");
        let socket = directory.path().join("io.systemd.Multiplexer");
        let multiplexer = Multiplexer::serving(
            &socket,
            Records {
                groups: vec![group("adm", other)],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let accounts = Database::at(socket, WITHIN);
        let listed = format!(
            "{path}'s access control list is user::rwx,group::r-x,group:{own}:r-x,mask::r-x,other::r-x"
        );

        assert_eq!(
            super::acl_holds(&path, &format!("group:{own}:r-x"), &accounts),
            Answer::Ok(super::super::value(format!("group:{own}:r-x")))
        );
        assert_eq!(
            super::acl_holds(&path, "group:adm:r-x", &accounts),
            Answer::Failed(listed.clone())
        );
        drop(multiplexer);
        let Answer::Failed(why) = super::acl_holds(&path, &format!("group:{own}:r-x"), &accounts)
        else {
            panic!("a list nobody could name holds no entry");
        };
        assert!(
            why.starts_with(&format!(
                "{path}'s access control list is not named: the user database at "
            )),
            "{why}"
        );
    }

    #[test]
    fn an_owner_is_named_by_the_user_database() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-testd-owner-")
            .tempdir()
            .expect("a directory of the test's own");
        let socket = directory.path().join("io.systemd.Multiplexer");
        let multiplexer = Multiplexer::serving(
            &socket,
            Records {
                users: vec![user("ada", 1000)],
                groups: vec![group("adm", 4)],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let accounts = Database::at(socket.clone(), WITHIN);
        let owner = |uid, wanted| {
            super::named(uid, wanted, ("/srv/x", "owned by"), |uid| {
                accounts
                    .user_by_uid(uid)
                    .map(|user| user.map(|user| user.name))
            })
        };
        assert_eq!(owner(1000, "ada"), Answer::Ok(value("ada (1000)")));
        assert_eq!(
            owner(1000, "bob"),
            Answer::Failed("/srv/x is owned by \"ada\", not \"bob\"".to_owned())
        );
        assert_eq!(
            owner(61_400, "atomos-forecasts"),
            Answer::Failed(
                "/srv/x is owned by 61400, not \"atomos-forecasts\": the user database does not \
                 name 61400"
                    .to_owned()
            )
        );
        let group = super::named(4, "adm", ("/srv/x", "in group"), |gid| {
            accounts
                .group_by_gid(gid)
                .map(|group| group.map(|group| group.name))
        });
        assert_eq!(group, Answer::Ok(value("adm (4)")));
        drop(multiplexer);
        let Answer::Failed(why) = owner(1000, "ada") else {
            panic!("a database that does not answer is no answer");
        };
        assert!(
            why.starts_with(&format!(
                "/srv/x is owned by 1000, and the user database at {} cannot be reached",
                socket.display()
            )) && why.ends_with(", so \"ada\" is a guess"),
            "{why}"
        );
    }

    #[test]
    fn a_file_s_owner_and_group_are_named_by_the_user_database() {
        use std::os::unix::fs::MetadataExt as _;
        let directory = scratch("named");
        let path = file_in(&directory);
        let metadata = std::fs::metadata(&path).expect("there");
        let socket = directory.path().join("io.systemd.Multiplexer");
        let multiplexer = Multiplexer::serving(
            &socket,
            Records {
                users: vec![user("ada", metadata.uid())],
                groups: vec![group("adm", metadata.gid())],
                ..Records::default()
            },
        )
        .expect("the multiplexer serving");
        let accounts = Database::at(socket, WITHIN);

        assert_eq!(
            super::owned_by(&path, "ada", &accounts),
            Answer::Ok(value(format!("ada ({})", metadata.uid())))
        );
        assert_eq!(
            super::in_group(&path, "adm", &accounts),
            Answer::Ok(value(format!("adm ({})", metadata.gid())))
        );
        assert_eq!(
            super::owned_by(&path, "bob", &accounts),
            Answer::Failed(format!("{path} is owned by \"ada\", not \"bob\""))
        );
        assert_eq!(
            super::in_group(&path, "wheel", &accounts),
            Answer::Failed(format!("{path} is in group \"adm\", not \"wheel\""))
        );
        let gone = format!("{}/gone", directory.path().display());
        for answer in [
            super::owned_by(&gone, "ada", &accounts),
            super::in_group(&gone, "adm", &accounts),
        ] {
            assert_eq!(answer, Answer::Failed(format!("{gone} is not there")));
        }
        drop(multiplexer);
        let Answer::Failed(why) = super::in_group(&path, "adm", &accounts) else {
            panic!("a database that does not answer is no answer");
        };
        assert!(why.ends_with(", so \"adm\" is a guess"), "{why}");
    }
}
