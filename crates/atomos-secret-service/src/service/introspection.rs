// SPDX-License-Identifier: Apache-2.0

//! What each object says of itself (`org.freedesktop.DBus.Introspectable`):
//! the interfaces it serves, and the nodes below it -- every path between
//! the root and an object the provider serves, as GDBus and sd-bus answer
//! so that `busctl tree` and `gdbus introspect --recurse` find them.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use super::Service;
use crate::objects::{self, Object};
use crate::transfer::Peer;

/// What every document begins with.
const DOCTYPE: &str = "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\"\n \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n";

/// The interfaces every object serves.
const STANDARD: &str = concat!(
    "  <interface name=\"org.freedesktop.DBus.Peer\">\n",
    "    <method name=\"Ping\"/>\n",
    "    <method name=\"GetMachineId\"><arg name=\"machine_uuid\" type=\"s\" direction=\"out\"/></method>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Introspectable\">\n",
    "    <method name=\"Introspect\"><arg name=\"xml\" type=\"s\" direction=\"out\"/></method>\n",
    "  </interface>\n",
    "  <interface name=\"org.freedesktop.DBus.Properties\">\n",
    "    <method name=\"Get\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"out\"/></method>\n",
    "    <method name=\"GetAll\"><arg type=\"s\" direction=\"in\"/><arg type=\"a{sv}\" direction=\"out\"/></method>\n",
    "    <method name=\"Set\"><arg type=\"s\" direction=\"in\"/><arg type=\"s\" direction=\"in\"/><arg type=\"v\" direction=\"in\"/></method>\n",
    "    <signal name=\"PropertiesChanged\"><arg type=\"s\"/><arg type=\"a{sv}\"/><arg type=\"as\"/></signal>\n",
    "  </interface>\n",
);

/// The service's interface.
const SERVICE_XML: &str = concat!(
    "  <interface name=\"org.freedesktop.Secret.Service\">\n",
    "    <method name=\"OpenSession\"><arg name=\"algorithm\" type=\"s\" direction=\"in\"/><arg name=\"input\" type=\"v\" direction=\"in\"/><arg name=\"output\" type=\"v\" direction=\"out\"/><arg name=\"result\" type=\"o\" direction=\"out\"/></method>\n",
    "    <method name=\"CreateCollection\"><arg name=\"properties\" type=\"a{sv}\" direction=\"in\"/><arg name=\"alias\" type=\"s\" direction=\"in\"/><arg name=\"collection\" type=\"o\" direction=\"out\"/><arg name=\"prompt\" type=\"o\" direction=\"out\"/></method>\n",
    "    <method name=\"SearchItems\"><arg name=\"attributes\" type=\"a{ss}\" direction=\"in\"/><arg name=\"unlocked\" type=\"ao\" direction=\"out\"/><arg name=\"locked\" type=\"ao\" direction=\"out\"/></method>\n",
    "    <method name=\"Unlock\"><arg name=\"objects\" type=\"ao\" direction=\"in\"/><arg name=\"unlocked\" type=\"ao\" direction=\"out\"/><arg name=\"prompt\" type=\"o\" direction=\"out\"/></method>\n",
    "    <method name=\"Lock\"><arg name=\"objects\" type=\"ao\" direction=\"in\"/><arg name=\"locked\" type=\"ao\" direction=\"out\"/><arg name=\"Prompt\" type=\"o\" direction=\"out\"/></method>\n",
    "    <method name=\"GetSecrets\"><arg name=\"items\" type=\"ao\" direction=\"in\"/><arg name=\"session\" type=\"o\" direction=\"in\"/><arg name=\"secrets\" type=\"a{o(oayays)}\" direction=\"out\"/></method>\n",
    "    <method name=\"ReadAlias\"><arg name=\"name\" type=\"s\" direction=\"in\"/><arg name=\"collection\" type=\"o\" direction=\"out\"/></method>\n",
    "    <method name=\"SetAlias\"><arg name=\"name\" type=\"s\" direction=\"in\"/><arg name=\"collection\" type=\"o\" direction=\"in\"/></method>\n",
    "    <signal name=\"CollectionCreated\"><arg name=\"collection\" type=\"o\"/></signal>\n",
    "    <signal name=\"CollectionDeleted\"><arg name=\"collection\" type=\"o\"/></signal>\n",
    "    <signal name=\"CollectionChanged\"><arg name=\"collection\" type=\"o\"/></signal>\n",
    "    <property name=\"Collections\" type=\"ao\" access=\"read\"/>\n",
    "  </interface>\n",
);

/// A collection's interface.
const COLLECTION_XML: &str = concat!(
    "  <interface name=\"org.freedesktop.Secret.Collection\">\n",
    "    <method name=\"Delete\"><arg name=\"prompt\" type=\"o\" direction=\"out\"/></method>\n",
    "    <method name=\"SearchItems\"><arg name=\"attributes\" type=\"a{ss}\" direction=\"in\"/><arg name=\"results\" type=\"ao\" direction=\"out\"/></method>\n",
    "    <method name=\"CreateItem\"><arg name=\"properties\" type=\"a{sv}\" direction=\"in\"/><arg name=\"secret\" type=\"(oayays)\" direction=\"in\"/><arg name=\"replace\" type=\"b\" direction=\"in\"/><arg name=\"item\" type=\"o\" direction=\"out\"/><arg name=\"prompt\" type=\"o\" direction=\"out\"/></method>\n",
    "    <signal name=\"ItemCreated\"><arg name=\"item\" type=\"o\"/></signal>\n",
    "    <signal name=\"ItemDeleted\"><arg name=\"item\" type=\"o\"/></signal>\n",
    "    <signal name=\"ItemChanged\"><arg name=\"item\" type=\"o\"/></signal>\n",
    "    <property name=\"Items\" type=\"ao\" access=\"read\"/>\n",
    "    <property name=\"Label\" type=\"s\" access=\"readwrite\"/>\n",
    "    <property name=\"Locked\" type=\"b\" access=\"read\"/>\n",
    "    <property name=\"Created\" type=\"t\" access=\"read\"/>\n",
    "    <property name=\"Modified\" type=\"t\" access=\"read\"/>\n",
    "  </interface>\n",
);

/// An item's interface.
const ITEM_XML: &str = concat!(
    "  <interface name=\"org.freedesktop.Secret.Item\">\n",
    "    <method name=\"Delete\"><arg name=\"Prompt\" type=\"o\" direction=\"out\"/></method>\n",
    "    <method name=\"GetSecret\"><arg name=\"session\" type=\"o\" direction=\"in\"/><arg name=\"secret\" type=\"(oayays)\" direction=\"out\"/></method>\n",
    "    <method name=\"SetSecret\"><arg name=\"secret\" type=\"(oayays)\" direction=\"in\"/></method>\n",
    "    <property name=\"Locked\" type=\"b\" access=\"read\"/>\n",
    "    <property name=\"Attributes\" type=\"a{ss}\" access=\"readwrite\"/>\n",
    "    <property name=\"Label\" type=\"s\" access=\"readwrite\"/>\n",
    "    <property name=\"Created\" type=\"t\" access=\"read\"/>\n",
    "    <property name=\"Modified\" type=\"t\" access=\"read\"/>\n",
    "  </interface>\n",
);

/// A session's interface.
const SESSION_XML: &str = concat!(
    "  <interface name=\"org.freedesktop.Secret.Session\">\n",
    "    <method name=\"Close\"/>\n",
    "  </interface>\n",
);

/// The Secret portal's back end's interface.
const PORTAL_XML: &str = concat!(
    "  <interface name=\"org.freedesktop.impl.portal.Secret\">\n",
    "    <method name=\"RetrieveSecret\"><arg name=\"handle\" type=\"o\" direction=\"in\"/><arg name=\"app_id\" type=\"s\" direction=\"in\"/><arg name=\"fd\" type=\"h\" direction=\"in\"/><arg name=\"options\" type=\"a{sv}\" direction=\"in\"/><arg name=\"response\" type=\"u\" direction=\"out\"/><arg name=\"results\" type=\"a{sv}\" direction=\"out\"/></method>\n",
    "    <property name=\"version\" type=\"u\" access=\"read\"/>\n",
    "  </interface>\n",
);

/// What the object at `path` says of itself, as `peer` sees the objects:
/// none where no object is there and none is below it.
#[must_use]
pub fn of(service: &Service, path: &str, peer: &Peer) -> Option<String> {
    let interfaces = match service.resolve(path, peer) {
        Some(super::Resolved::Service) => Some(SERVICE_XML),
        Some(super::Resolved::Collection(_)) => Some(COLLECTION_XML),
        Some(super::Resolved::Item(..)) => Some(ITEM_XML),
        Some(super::Resolved::Session(_)) => Some(SESSION_XML),
        Some(super::Resolved::Portal) => Some(PORTAL_XML),
        None => None,
    };
    let below = children(service, path, peer);
    if interfaces.is_none() && below.is_empty() {
        return None;
    }
    let mut document = format!("{DOCTYPE}<node>\n");
    if let Some(interfaces) = interfaces {
        document.push_str(STANDARD);
        document.push_str(interfaces);
    }
    for child in below {
        // Writing to a string does not fail.
        let _ = writeln!(document, "  <node name=\"{child}\"/>");
    }
    document.push_str("</node>\n");
    Some(document)
}

/// The names of the nodes right below `path`.
fn children(service: &Service, path: &str, peer: &Peer) -> BTreeSet<String> {
    let prefix = if path == "/" {
        "/".to_owned()
    } else {
        format!("{path}/")
    };
    every_path(service, peer)
        .iter()
        .filter_map(|object| object.strip_prefix(&prefix))
        .filter_map(|rest| rest.split('/').next())
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
        .collect()
}

/// The path of every object `peer` sees.
fn every_path(service: &Service, peer: &Peer) -> Vec<String> {
    let store = service.store();
    let mut every = vec![objects::SERVICE.to_owned(), objects::PORTAL.to_owned()];
    for (id, collection) in &store.collections {
        every.push(Object::Collection(id.clone()).path());
        every.extend(collection.items.keys().map(|number| {
            Object::Item {
                collection: id.clone(),
                number: *number,
            }
            .path()
        }));
    }
    every.extend(
        store
            .aliases
            .keys()
            .map(|alias| Object::Alias(alias.clone()).path()),
    );
    every.extend(
        service
            .sessions
            .iter()
            .filter(|(_, session)| session.owner() == peer)
            .map(|(number, _)| Object::Session(*number).path()),
    );
    every
}
