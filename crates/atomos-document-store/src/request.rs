// SPDX-License-Identifier: Apache-2.0

//! A call to the store, read: which of its methods it asks, with which
//! arguments -- or the error the D-Bus specification names for a call it
//! does not serve. Reading decides nothing the store's state answers, so
//! every call any client sends is read here alone, and fuzzed alone
//! (`read_document_store_input`).
//!
//! **What is read.** The object first: only
//! `/org/freedesktop/portal/documents` is served. Then the interface, or
//! the one served that has the method where the call leaves it out, as the
//! D-Bus specification lets it. Then the arguments, by their decoded
//! values. A file's name or path is a byte string (`ay`), which GLib ends
//! with a NUL: one NUL at its end is taken off, and one inside refuses the
//! call. A call whose body does not read is refused as arguments that do
//! not fit, and never ends the store.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;

use atomos_dbus::message::Message;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{
    INTROSPECTABLE, INVALID_ARGS, PROPERTIES, UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT,
};
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

/// The store's one object.
pub const PATH: &str = "/org/freedesktop/portal/documents";

/// The Documents portal's interface: freedesktop.org's (decision 0319).
pub const DOCUMENTS: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Documents");

/// The store's own interface, through which an app's sandbox helper is
/// handed the app's view (decision 0334), within atomos's namespace
/// (decision 0319).
pub const STORE: ReverseDomainName = atomos_namespace::name!("DocumentStore");

/// The interfaces' names as texts, for a call's to be matched against.
mod named {
    /// Introspection's.
    pub(super) const INTROSPECTABLE: &str = atomos_dbus::specified::INTROSPECTABLE.word();
    /// The properties'.
    pub(super) const PROPERTIES: &str = atomos_dbus::specified::PROPERTIES.word();
    /// The Documents portal's.
    pub(super) const DOCUMENTS: &str = super::DOCUMENTS.word();
    /// The store's own.
    pub(super) const STORE: &str = super::STORE.word();
}

/// `AddFull`'s and `AddNamedFull`'s flag: the document already there for
/// the file is taken.
pub const REUSE_EXISTING: u32 = 1;
/// The flag that asks the document be kept across the store's restarts.
pub const PERSISTENT: u32 = 2;
/// The flag that asks a document only where the app cannot reach the file
/// itself.
pub const AS_NEEDED_BY_APP: u32 = 4;
/// Every flag of version 3 of the interface; `EXPORT_DIRECTORY` (8) is
/// version 4's.
pub const FLAGS: u32 = REUSE_EXISTING | PERSISTENT | AS_NEEDED_BY_APP;

/// The methods of each interface served.
const METHODS: [(ReverseDomainName, &[&str]); 4] = [
    (INTROSPECTABLE, &["Introspect"]),
    (PROPERTIES, &["Get", "GetAll", "Set"]),
    (
        DOCUMENTS,
        &[
            "GetMountPoint",
            "Add",
            "AddNamed",
            "AddFull",
            "AddNamedFull",
            "GrantPermissions",
            "RevokePermissions",
            "Delete",
            "Lookup",
            "Info",
            "List",
        ],
    ),
    (STORE, &["Mount"]),
];

/// A call, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `Introspectable.Introspect`.
    Introspect,
    /// `Properties.Get` of `property` of `interface`.
    Get {
        /// The interface.
        interface: String,
        /// The property.
        property: String,
    },
    /// `Properties.GetAll` of `interface`.
    GetAll {
        /// The interface.
        interface: String,
    },
    /// `Properties.Set`: the store's properties are read-only.
    Set,
    /// `GetMountPoint`.
    MountPoint,
    /// `Add`, `AddNamed`, `AddFull` and `AddNamedFull`: documents for the
    /// call's descriptors of `descriptors` -- each a file, or with `name`
    /// a directory and the name in it -- for `app` (empty for the caller)
    /// with `permissions`, by the `flags`.
    Add {
        /// The indexes of the call's descriptors.
        descriptors: Vec<u32>,
        /// The name in the directory, for `AddNamed` and `AddNamedFull`.
        name: Option<OsString>,
        /// `REUSE_EXISTING`, `PERSISTENT`, `AS_NEEDED_BY_APP`.
        flags: u32,
        /// The app granted the documents; empty for `Add` and `AddNamed`.
        app: String,
        /// What it is granted; none named for `Add` and `AddNamed`.
        permissions: Vec<String>,
        /// Whether the answer is the full methods' (`(as a{sv})`,
        /// `(s a{sv})`) rather than one id.
        full: bool,
    },
    /// `GrantPermissions` or, `revoke`, `RevokePermissions`.
    Permissions {
        /// The document.
        id: String,
        /// The app.
        app: String,
        /// The permissions' words.
        permissions: Vec<String>,
        /// Whether they are taken back.
        revoke: bool,
    },
    /// `Delete`.
    Delete {
        /// The document.
        id: String,
    },
    /// `Lookup` of a path.
    Lookup {
        /// The path.
        path: OsString,
    },
    /// `Info` of a document.
    Info {
        /// The document.
        id: String,
    },
    /// `List` of an app's documents.
    List {
        /// The app.
        app: String,
    },
    /// The store's `Mount`: the calling app's view.
    Mount,
    /// A call the store does not serve: the error's name, and its text.
    Refused(ReverseDomainName, String),
}

/// The request `call` makes.
#[must_use]
pub fn read(call: &Message) -> Request {
    if call.path().is_none_or(|path| **path != *PATH) {
        let path = call.path().map_or_else(String::new, ToString::to_string);
        return Request::Refused(UNKNOWN_OBJECT, format!("there is no object at {path}"));
    }
    let member = call.member().map_or_else(String::new, ToString::to_string);
    let interface = call.interface().map(ToString::to_string);
    let interface = interface.as_deref().unwrap_or_else(|| implied(&member));
    let Ok(body) = call.body() else {
        let text = format!("the arguments of {interface}.{member} do not read");
        return Request::Refused(INVALID_ARGS, text);
    };
    let invalid = || {
        let text = format!("{interface}.{member} takes no ({})", call.signature());
        Request::Refused(INVALID_ARGS, text)
    };
    let read = match (interface, member.as_str(), body) {
        (named::INTROSPECTABLE, "Introspect", []) => Some(Request::Introspect),
        (named::PROPERTIES, "Get", [Value::String(interface), Value::String(property)]) => {
            Some(Request::Get {
                interface: interface.clone(),
                property: property.clone(),
            })
        }
        (named::PROPERTIES, "GetAll", [Value::String(interface)]) => Some(Request::GetAll {
            interface: interface.clone(),
        }),
        (named::PROPERTIES, "Set", [Value::String(_), Value::String(_), Value::Variant(_)]) => {
            Some(Request::Set)
        }
        (named::DOCUMENTS, _, body) if known(named::DOCUMENTS, &member) => {
            documents(&member, body, call.unix_fds())
        }
        (named::STORE, "Mount", []) => Some(Request::Mount),
        (named::INTROSPECTABLE | named::PROPERTIES | named::DOCUMENTS | named::STORE, _, _) => {
            if known(interface, &member) {
                None
            } else {
                let text = format!("{interface} has no method {member}");
                Some(Request::Refused(UNKNOWN_METHOD, text))
            }
        }
        _ => Some(Request::Refused(
            UNKNOWN_INTERFACE,
            format!("the store serves no {interface}"),
        )),
    };
    read.unwrap_or_else(invalid)
}

/// The request a call of the Documents portal's method `member` makes
/// with `body`, a message that carries `carried` descriptors: none where
/// the arguments do not fit it.
fn documents(member: &str, body: &[Value], carried: u32) -> Option<Request> {
    match (member, body) {
        ("GetMountPoint", []) => Some(Request::MountPoint),
        (
            "Add",
            [
                Value::UnixFd(file),
                Value::Boolean(reuse),
                Value::Boolean(kept),
            ],
        ) => Some(added(vec![*file], None, flags(*reuse, *kept))),
        (
            "AddNamed",
            [
                Value::UnixFd(directory),
                Value::Array(name),
                Value::Boolean(reuse),
                Value::Boolean(kept),
            ],
        ) => bytes(name).map(|name| added(vec![*directory], Some(name), flags(*reuse, *kept))),
        (
            "AddFull",
            [
                Value::Array(files),
                Value::Uint32(flags),
                Value::String(app),
                Value::Array(permissions),
            ],
        ) => descriptors(files)
            .zip(strings(permissions))
            .map(
                |(descriptors, permissions)| match distinct(&descriptors, carried) {
                    Ok(()) => Request::Add {
                        descriptors,
                        name: None,
                        flags: *flags,
                        app: app.clone(),
                        permissions,
                        full: true,
                    },
                    Err(why) => Request::Refused(INVALID_ARGS, atomos_error::said(&why)),
                },
            ),
        (
            "AddNamedFull",
            [
                Value::UnixFd(directory),
                Value::Array(name),
                Value::Uint32(flags),
                Value::String(app),
                Value::Array(permissions),
            ],
        ) => bytes(name)
            .zip(strings(permissions))
            .map(|(name, permissions)| Request::Add {
                descriptors: vec![*directory],
                name: Some(name),
                flags: *flags,
                app: app.clone(),
                permissions,
                full: true,
            }),
        (
            "GrantPermissions" | "RevokePermissions",
            [
                Value::String(id),
                Value::String(app),
                Value::Array(permissions),
            ],
        ) => strings(permissions).map(|permissions| Request::Permissions {
            id: id.clone(),
            app: app.clone(),
            permissions,
            revoke: member == "RevokePermissions",
        }),
        ("Delete", [Value::String(id)]) => Some(Request::Delete { id: id.clone() }),
        ("Lookup", [Value::Array(path)]) => bytes(path).map(|path| Request::Lookup { path }),
        ("Info", [Value::String(id)]) => Some(Request::Info { id: id.clone() }),
        ("List", [Value::String(app)]) => Some(Request::List { app: app.clone() }),
        _ => None,
    }
}

/// `Add`'s and `AddNamed`'s two booleans as the full methods' flags.
const fn flags(reuse: bool, kept: bool) -> u32 {
    (if reuse { REUSE_EXISTING } else { 0 }) | (if kept { PERSISTENT } else { 0 })
}

/// `Add`'s or `AddNamed`'s request: no app named, nothing granted, one id
/// answered.
const fn added(descriptors: Vec<u32>, name: Option<OsString>, flags: u32) -> Request {
    Request::Add {
        descriptors,
        name,
        flags,
        app: String::new(),
        permissions: Vec::new(),
        full: false,
    }
}

/// A byte string, its one ending NUL taken off: none where it is no
/// array of bytes or holds a NUL inside.
fn bytes(array: &Array) -> Option<OsString> {
    if *array.element() != Type::Byte {
        return None;
    }
    let mut bytes: Vec<u8> = array.items().iter().filter_map(Value::byte).collect();
    if bytes.last() == Some(&0) {
        bytes.pop();
    }
    (!bytes.contains(&0)).then(|| OsString::from_vec(bytes))
}

/// An array of strings: none where it is any other.
fn strings(array: &Array) -> Option<Vec<String>> {
    (*array.element() == Type::String).then(|| {
        array
            .items()
            .iter()
            .filter_map(Value::string)
            .map(str::to_owned)
            .collect()
    })
}

/// An array of descriptors' indexes: none where it is any other.
fn descriptors(array: &Array) -> Option<Vec<u32>> {
    (*array.element() == Type::UnixFd)
        .then(|| array.items().iter().filter_map(Value::unix_fd).collect())
}

/// Whether `indices` name each of the `carried` descriptors a message
/// carries at most once: so that a call's files are never more than the
/// descriptors it sends, and a worker tells each once (`AddFull`'s
/// array is the caller's own, and nothing else bounds it).
///
/// # Errors
///
/// [`Uncounted`]: an index past the descriptors carried, or one named
/// twice.
fn distinct(indices: &[u32], carried: u32) -> Result<(), Uncounted> {
    let mut named = vec![false; usize::try_from(carried).unwrap_or(0)];
    for &index in indices {
        let slot = usize::try_from(index)
            .ok()
            .and_then(|index| named.get_mut(index))
            .ok_or(Uncounted::Uncarried { index, carried })?;
        if *slot {
            return Err(Uncounted::Twice(index));
        }
        *slot = true;
    }
    Ok(())
}

/// Why `AddFull`'s array of descriptors is refused.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
enum Uncounted {
    /// An index past the descriptors the call carries.
    #[error("AddFull names descriptor {index}, and the call carries {carried}")]
    Uncarried {
        /// The index.
        index: u32,
        /// How many the call carries.
        carried: u32,
    },
    /// An index named twice.
    #[error("AddFull names descriptor {0} twice")]
    Twice(u32),
}

/// The interface a call without one means: the one served that has its
/// method, as the D-Bus specification lets a call leave it out.
fn implied(member: &str) -> &'static str {
    METHODS
        .iter()
        .find(|(_, methods)| methods.contains(&member))
        .map_or("", |(interface, _)| interface.word())
}

/// Whether `interface` has the method `member`.
fn known(interface: &str, member: &str) -> bool {
    METHODS
        .iter()
        .any(|(name, methods)| name.word() == interface && methods.contains(&member))
}

#[cfg(test)]
mod tests {
    //! Technique: partition by method and by argument shape, boundary (a
    //! byte string's NUL). Oracle: the Documents portal's interface,
    //! version 3, and the D-Bus specification's errors.

    use std::ffi::OsString;
    use std::num::NonZeroU32;
    use std::os::fd::OwnedFd;

    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::specified::{
        INTROSPECTABLE, INVALID_ARGS, PROPERTIES, UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT,
    };
    use atomos_dbus::value::{Array, Value};
    use atomos_namespace::{ReverseDomainName, Standard};

    use super::{DOCUMENTS, PATH, PERSISTENT, REUSE_EXISTING, Request, STORE, read};

    /// A call of `member`, of `interface` where one is named, on `path`,
    /// holding `body`.
    fn call_at(
        path: &str,
        interface: Option<ReverseDomainName>,
        member: &str,
        body: Vec<Value>,
    ) -> Message {
        let call = Message::method_call(path, member).expect("a call");
        let call = match interface {
            Some(interface) => call.with_interface(interface).expect("an interface"),
            None => call,
        };
        call.with_body(body).expect("a body")
    }

    /// A call of the Documents portal's `member` holding `body`.
    fn call(member: &str, body: Vec<Value>) -> Request {
        read(&call_at(PATH, Some(DOCUMENTS), member, body))
    }

    /// A byte string of `bytes`.
    fn bytes(bytes: &[u8]) -> Value {
        Value::Array(Array::of_bytes(bytes))
    }

    /// An array of strings.
    fn strings(items: &[&str]) -> Value {
        Value::Array(
            Array::new(
                Type::String,
                items.iter().map(|item| (*item).into()).collect(),
            )
            .expect("strings"),
        )
    }

    /// A call of the Documents portal's `member` holding `body`, carrying
    /// `count` descriptors.
    fn carrying(member: &str, body: Vec<Value>, count: usize) -> Message {
        let fds = (0..count)
            .map(|_| OwnedFd::from(std::fs::File::open("/dev/null").expect("opened")))
            .collect();
        call_at(PATH, Some(DOCUMENTS), member, body).with_fds(fds)
    }

    /// An array of descriptors' `indices`.
    fn indices(indices: &[u32]) -> Value {
        Value::Array(
            Array::new(
                Type::UnixFd,
                indices.iter().map(|index| Value::UnixFd(*index)).collect(),
            )
            .expect("indices"),
        )
    }

    /// The error's name a request refuses with: none for a request that
    /// is no refusal.
    fn refusal(request: &Request) -> Option<ReverseDomainName> {
        let Request::Refused(name, _) = request else {
            return None;
        };
        Some(*name)
    }

    /// Verifies: REQ-DOC-1. Technique: syntax. Oracle: specification.
    #[test]
    fn the_methods_that_make_documents_read_with_their_arguments() {
        assert_eq!(call("GetMountPoint", Vec::new()), Request::MountPoint);
        assert_eq!(
            call("Add", vec![Value::UnixFd(0), true.into(), true.into()]),
            Request::Add {
                descriptors: vec![0],
                name: None,
                flags: REUSE_EXISTING | PERSISTENT,
                app: String::new(),
                permissions: Vec::new(),
                full: false,
            }
        );
        assert_eq!(
            call(
                "AddNamed",
                vec![
                    Value::UnixFd(1),
                    bytes(b"a.txt\0"),
                    false.into(),
                    false.into()
                ]
            ),
            Request::Add {
                descriptors: vec![1],
                name: Some(OsString::from("a.txt")),
                flags: 0,
                app: String::new(),
                permissions: Vec::new(),
                full: false,
            }
        );
        assert_eq!(
            read(&carrying(
                "AddFull",
                vec![
                    indices(&[0, 1]),
                    Value::Uint32(5),
                    "org.a.B".into(),
                    strings(&["read"])
                ],
                2
            )),
            Request::Add {
                descriptors: vec![0, 1],
                name: None,
                flags: 5,
                app: "org.a.B".to_owned(),
                permissions: vec!["read".to_owned()],
                full: true,
            }
        );
        assert_eq!(
            call(
                "AddNamedFull",
                vec![
                    Value::UnixFd(0),
                    bytes(b"b"),
                    Value::Uint32(1),
                    String::new().into(),
                    strings(&[])
                ]
            ),
            Request::Add {
                descriptors: vec![0],
                name: Some(OsString::from("b")),
                flags: 1,
                app: String::new(),
                permissions: Vec::new(),
                full: true,
            }
        );
    }

    /// Verifies: REQ-DOC-1. Technique: syntax. Oracle: specification.
    #[test]
    fn the_methods_on_a_document_and_the_store_s_own_read_with_their_arguments() {
        for (member, revoke) in [("GrantPermissions", false), ("RevokePermissions", true)] {
            assert_eq!(
                call(
                    member,
                    vec!["d".into(), "org.a.B".into(), strings(&["write"])]
                ),
                Request::Permissions {
                    id: "d".to_owned(),
                    app: "org.a.B".to_owned(),
                    permissions: vec!["write".to_owned()],
                    revoke,
                }
            );
        }
        assert_eq!(
            call("Delete", vec!["d".into()]),
            Request::Delete { id: "d".to_owned() }
        );
        assert_eq!(
            call("Lookup", vec![bytes(b"/a/b\0")]),
            Request::Lookup {
                path: OsString::from("/a/b")
            }
        );
        assert_eq!(
            call("Info", vec!["d".into()]),
            Request::Info { id: "d".to_owned() }
        );
        assert_eq!(
            call("List", vec!["org.a.B".into()]),
            Request::List {
                app: "org.a.B".to_owned()
            }
        );
        assert_eq!(
            read(&call_at(PATH, Some(STORE), "Mount", Vec::new())),
            Request::Mount
        );
        // A call that names no interface means the one with its method.
        assert_eq!(
            read(&call_at(PATH, None, "Mount", Vec::new())),
            Request::Mount
        );
        assert_eq!(
            read(&call_at(PATH, None, "Delete", vec!["d".into()])),
            Request::Delete { id: "d".to_owned() }
        );
    }

    /// Verifies: REQ-DOC-1. Technique: syntax. Oracle: specification.
    #[test]
    fn introspection_and_the_properties_read() {
        assert_eq!(
            read(&call_at(
                PATH,
                Some(INTROSPECTABLE),
                "Introspect",
                Vec::new()
            )),
            Request::Introspect
        );
        assert_eq!(
            read(&call_at(
                PATH,
                Some(PROPERTIES),
                "Get",
                vec![DOCUMENTS.word().into(), "version".into()]
            )),
            Request::Get {
                interface: DOCUMENTS.word().to_owned(),
                property: "version".to_owned()
            }
        );
        assert_eq!(
            read(&call_at(
                PATH,
                Some(PROPERTIES),
                "GetAll",
                vec![DOCUMENTS.word().into()]
            )),
            Request::GetAll {
                interface: DOCUMENTS.word().to_owned()
            }
        );
        assert_eq!(
            read(&call_at(
                PATH,
                Some(PROPERTIES),
                "Set",
                vec![
                    DOCUMENTS.word().into(),
                    "version".into(),
                    Value::Variant(Box::new(Value::Uint32(1)))
                ]
            )),
            Request::Set
        );
    }

    /// Verifies: REQ-DOC-1. Technique: boundary. Oracle: specification.
    #[test]
    fn a_byte_string_loses_its_one_ending_nul_and_one_inside_refuses_the_call() {
        assert_eq!(
            call("Lookup", vec![bytes(b"/a")]),
            Request::Lookup {
                path: OsString::from("/a")
            }
        );
        for refused in [
            call("Lookup", vec![bytes(b"/a\0b")]),
            call("Lookup", vec![bytes(b"/a\0\0")]),
            call("Lookup", vec![strings(&["/a"])]),
            call(
                "AddNamed",
                vec![Value::UnixFd(0), bytes(b"a\0b"), false.into(), false.into()],
            ),
            call(
                "AddNamedFull",
                vec![
                    Value::UnixFd(0),
                    bytes(b"a"),
                    Value::Uint32(0),
                    String::new().into(),
                    bytes(b"read"),
                ],
            ),
            call(
                "AddFull",
                vec![
                    strings(&["0"]),
                    Value::Uint32(0),
                    String::new().into(),
                    strings(&[]),
                ],
            ),
            call(
                "GrantPermissions",
                vec!["d".into(), "a.b".into(), bytes(b"read")],
            ),
            call("Delete", vec![Value::Uint32(1)]),
            call("GetMountPoint", vec!["x".into()]),
            read(&call_at(PATH, Some(STORE), "Mount", vec!["x".into()])),
            read(&call_at(
                PATH,
                Some(INTROSPECTABLE),
                "Introspect",
                vec!["x".into()],
            )),
        ] {
            assert_eq!(refusal(&refused), Some(INVALID_ARGS), "{refused:?}");
        }
    }

    /// Verifies: REQ-DOC-1. Technique: syntax. Oracle: specification.
    #[test]
    fn what_the_store_does_not_serve_is_refused_by_the_specification_s_names() {
        assert_eq!(
            refusal(&read(&call_at(
                "/elsewhere",
                Some(DOCUMENTS),
                "Delete",
                Vec::new()
            ))),
            Some(UNKNOWN_OBJECT)
        );
        assert_eq!(
            refusal(&call("GetHostPaths", Vec::new())),
            Some(UNKNOWN_METHOD)
        );
        assert_eq!(
            refusal(&read(&call_at(PATH, Some(STORE), "Unmount", Vec::new()))),
            Some(UNKNOWN_METHOD)
        );
        assert_eq!(
            refusal(&read(&call_at(
                PATH,
                Some(ReverseDomainName::standard(
                    Standard::FreeDesktop,
                    "org.freedesktop.portal.FileTransfer"
                )),
                "AddFiles",
                Vec::new()
            ))),
            Some(UNKNOWN_INTERFACE)
        );
        assert_eq!(
            refusal(&read(&call_at(PATH, None, "Nothing", Vec::new()))),
            Some(UNKNOWN_INTERFACE)
        );
        assert_eq!(refusal(&Request::Set), None);
    }

    /// Verifies: REQ-DOC-1, REQ-DOC-12. Technique: syntax, fault-injection. Oracle: specification.
    #[test]
    fn a_call_whose_arguments_do_not_read_is_refused_as_invalid() {
        // `Lookup`'s byte string, its length said past the message's end.
        let lookup = call_at(
            PATH,
            Some(DOCUMENTS),
            "Lookup",
            vec![Value::Array(Array::of_bytes(b"/a"))],
        );
        let mut bytes = lookup.encode(NonZeroU32::MIN).expect("encoded");
        assert_eq!(bytes[0], b'l', "little-endian");
        let fields = u32::from_le_bytes(bytes[12..16].try_into().expect("four bytes"));
        let body = (16 + usize::try_from(fields).expect("a length")).next_multiple_of(8);
        bytes[body..body + 4].copy_from_slice(&0x7fff_fff0_u32.to_le_bytes());
        let request = read(&Message::read(&bytes).expect("its header reads"));
        assert!(
            matches!(request, Request::Refused(INVALID_ARGS, ref text) if text.contains("do not read")),
            "{request:?}"
        );
    }

    /// Verifies: REQ-DOC-4. Technique: boundary value and error guessing
    /// (an index named twice, one past those carried, the array longer
    /// than the descriptors sent). Oracle: specification (one document of
    /// each descriptor sent, decision 0334's amendment of 2026-12-24).
    #[test]
    fn add_full_names_each_descriptor_it_carries_at_most_once() {
        let asked = |named: &[u32], count: usize| {
            read(&carrying(
                "AddFull",
                vec![
                    indices(named),
                    Value::Uint32(0),
                    String::new().into(),
                    strings(&[]),
                ],
                count,
            ))
        };
        for (named, count) in [(&[][..], 0), (&[2, 0, 1][..], 3), (&[1][..], 2)] {
            assert!(
                matches!(asked(named, count), Request::Add { ref descriptors, .. } if descriptors == named),
                "{named:?} of {count}"
            );
        }
        let refused = |named: &[u32], count: usize| match asked(named, count) {
            Request::Refused(INVALID_ARGS, text) => text,
            other => panic!("{named:?} of {count} read as {other:?}"),
        };
        assert_eq!(refused(&[0, 1, 0], 2), "AddFull names descriptor 0 twice");
        assert_eq!(
            refused(&[0, 0, 0, 0], 1),
            "AddFull names descriptor 0 twice",
            "more indices than descriptors"
        );
        assert_eq!(
            refused(&[1], 1),
            "AddFull names descriptor 1, and the call carries 1"
        );
        assert_eq!(
            refused(&[u32::MAX], 1),
            format!(
                "AddFull names descriptor {}, and the call carries 1",
                u32::MAX
            )
        );
    }
}
