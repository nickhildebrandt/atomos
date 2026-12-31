// SPDX-License-Identifier: Apache-2.0

//! The drive's pure model (D-20261229-2152-15; drivestudy-report.md §4.3,
//! §4.6, §4.14): what the drive's server and its devices decide, with no
//! input or output, no clock and no cryptography of its own, so that both
//! sides decide by one function and every case is proven over it.
//!
//! - [`entry`]: a space's log's entries -- create, change, move, rename,
//!   delete, restore, member, rotate, mount -- each a statement of the one
//!   form (decision 0349) naming its space, its generation, its author and
//!   the base version of each node it touches, read and written in one way;
//! - [`tree`]: the server's tree of a space folded from its log in order:
//!   one name per folder, no cycle, a move atomic with what lies below it,
//!   an append refused only where a node it names moved on beyond its base
//!   (first wins) or by one of the typed rules of the conflict table, and
//!   validity by log position;
//! - [`drive`]: every space's state and the persons' standing -- active,
//!   deactivated, deleted -- the exclusion a deletion owes, and the spaces
//!   nobody is left in, erasing until the server erases them;
//! - [`epoch`]: an epoch's opening statement and the log a device accepts;
//! - [`identifier`] and [`sealed`]: the numbers an entry names, and the
//!   values it carries unopened -- sealed names, digests, objects,
//!   signatures -- which the drive's keys and seals make (40-drivecrypt).
//!
//! The server is the one writer and merges nothing (D-20261225-0432); a
//! person's devices merge through it (D-20261225-0837): their side, the
//! planner of three trees, is 40-drivemodel2's. Each rule is a requirement
//! of the specification's drive page (`docs/specification/drive.md`).
//!
//! A folder made and a file in it, then two devices that both saw the file
//! at its first version moving it -- the first to the server stands, the
//! second is told the version it missed:
//!
//! ```
//! use std::collections::BTreeMap;
//!
//! use atomos_drive_model::entry::{Based, Body, Content, Entry, Form, Name, Role};
//! use atomos_drive_model::identifier::{Account, Device, Generation, Node, Seen, Space, Version};
//! use atomos_drive_model::sealed::{NameDigest, Object, SealedName};
//! use atomos_drive_model::tree::{Class, NoneDeleted, Refused, Tree};
//!
//! let (space, anna) = (Space(1), Account(1));
//! let mut tree = Tree::new(space, Class::Personal(anna), BTreeMap::new());
//! let name = |byte| Name {
//!     sealed: SealedName::new(vec![byte]).expect("one byte"),
//!     digest: NameDigest([byte; 32]),
//! };
//! // An entry of a device that saw the log's first `size` entries.
//! let by = |device, size, body| Entry {
//!     space,
//!     generation: Generation(0),
//!     account: anna,
//!     device: Device(device),
//!     after: Seen { size, ..Seen::empty() },
//!     body,
//! };
//! let root = Based { node: Node::ROOT, base: Version(0) };
//! let nobody_deleted = NoneDeleted;
//!
//! let folder = by(1, 0, Body::Create { node: Node(10), parent: root, name: name(1), form: Form::Folder });
//! assert_eq!(tree.append(&folder, &nobody_deleted), Ok(Version(1)));
//! let content = Content { object: Object([7; 32]), size: 4096 };
//! let file = by(1, 1, Body::Create { node: Node(20), parent: root, name: name(2), form: Form::File(content) });
//! assert_eq!(tree.append(&file, &nobody_deleted), Ok(Version(2)));
//!
//! let seen = Based { node: Node(20), base: Version(2) };
//! let laptop = by(1, 2, Body::Move { node: seen, parent: Based { node: Node(10), base: Version(1) } });
//! let desktop = by(2, 2, Body::Delete { node: seen });
//! assert_eq!(tree.append(&laptop, &nobody_deleted), Ok(Version(3)));
//! assert_eq!(
//!     tree.append(&desktop, &nobody_deleted),
//!     Err(Refused::Stale { node: Node(20), current: Version(3) })
//! );
//! assert_eq!(tree.members().get(&anna), Some(&Role::Manage));
//! ```

#![forbid(unsafe_code)]

pub mod drive;
pub mod entry;
pub mod epoch;
pub mod identifier;
pub mod sealed;
pub mod tree;
