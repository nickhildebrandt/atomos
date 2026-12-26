// SPDX-License-Identifier: Apache-2.0

//! The names the D-Bus Specification itself defines ("Message Bus
//! Specification", "Standard Interfaces", the bus's errors): the bus's own
//! object paths, its interfaces and the errors a bus and every service
//! answer with, each name a
//! [`ReverseDomainName`] of freedesktop.org's, made as the program is
//! compiled ([decision
//! 0319](../../../docs/decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md)).
//! Spelled here once, so that every program that speaks D-Bus through this
//! crate names one of them by its constant, never by a text of its own.

use atomos_namespace::{ReverseDomainName, Standard};

/// The bus's own object, the path of its methods and its signals.
pub const BUS_PATH: &str = "/org/freedesktop/DBus";

/// The object the specification keeps for a connection's own use, beside
/// [`LOCAL`], which no message on the wire names.
pub const LOCAL_PATH: &str = "/org/freedesktop/DBus/Local";

/// The bus's own name, the destination of its methods and the interface
/// they are of.
pub const BUS: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus");

/// The interface every object describes itself by.
pub const INTROSPECTABLE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Introspectable");

/// The interface the specification keeps for a connection's own use,
/// which no message on the wire names.
pub const LOCAL: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Local");

/// The bus's interface of a connection that becomes a monitor.
pub const MONITORING: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Monitoring");

/// The interface of an object that says which objects below it there are,
/// and signals the ones that come and go.
pub const OBJECT_MANAGER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.ObjectManager");

/// The interface every connection answers as a peer.
pub const PEER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Peer");

/// The interface of every object's properties.
pub const PROPERTIES: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Properties");

/// A request the callee does not take of the caller.
pub const ACCESS_DENIED: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.AccessDenied",
);

/// No audit data is known of a connection.
pub const ADT_AUDIT_DATA_UNKNOWN: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.AdtAuditDataUnknown",
);

/// A connection gone, as libdbus answers the calls it left unanswered.
pub const DISCONNECTED: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.Disconnected",
);

/// A request that could not be carried out.
pub const FAILED: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Error.Failed");

/// A call's arguments are not the method's.
pub const INVALID_ARGS: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.InvalidArgs",
);

/// A request beyond a limit the callee keeps.
pub const LIMITS_EXCEEDED: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.LimitsExceeded",
);

/// A match rule of no grammar's.
pub const MATCH_RULE_INVALID: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.MatchRuleInvalid",
);

/// A match rule removed that was never added.
pub const MATCH_RULE_NOT_FOUND: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.MatchRuleNotFound",
);

/// A name nobody holds, which `GetNameOwner` was asked of.
pub const NAME_HAS_NO_OWNER: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.NameHasNoOwner",
);

/// A call whose callee left, or let its time pass, without replying.
pub const NO_REPLY: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Error.NoReply");

/// A request the callee does not support.
pub const NOT_SUPPORTED: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.NotSupported",
);

/// A property set that is only read.
pub const PROPERTY_READ_ONLY: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.PropertyReadOnly",
);

/// No `SELinux` security context is known of a connection.
pub const SELINUX_SECURITY_CONTEXT_UNKNOWN: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.SELinuxSecurityContextUnknown",
);

/// A destination nobody holds and nothing starts.
pub const SERVICE_UNKNOWN: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.ServiceUnknown",
);

/// A start of a service that failed: what waited for its name is answered
/// so, as `dbus-daemon` answers it.
pub const SPAWN_FAILED: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.Spawn.Failed",
);

/// A wait past its bound: what waited for a name whose start took too
/// long, as `dbus-daemon` answers it.
pub const TIMED_OUT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Error.TimedOut");

/// A call's time spent, as libdbus answers it.
pub const TIMEOUT: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.DBus.Error.Timeout");

/// No process is known of a connection.
pub const UNIX_PROCESS_ID_UNKNOWN: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.UnixProcessIdUnknown",
);

/// An interface the object does not have.
pub const UNKNOWN_INTERFACE: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.UnknownInterface",
);

/// A method the interface does not have.
pub const UNKNOWN_METHOD: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.UnknownMethod",
);

/// A path no object is at.
pub const UNKNOWN_OBJECT: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.UnknownObject",
);

/// A property the interface does not have.
pub const UNKNOWN_PROPERTY: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.DBus.Error.UnknownProperty",
);

#[cfg(test)]
mod tests {
    use super::{
        ACCESS_DENIED, ADT_AUDIT_DATA_UNKNOWN, BUS, BUS_PATH, DISCONNECTED, FAILED, INTROSPECTABLE, INVALID_ARGS,
        LIMITS_EXCEEDED, LOCAL, LOCAL_PATH, MATCH_RULE_INVALID, MATCH_RULE_NOT_FOUND, MONITORING,
        NAME_HAS_NO_OWNER, NO_REPLY, NOT_SUPPORTED, OBJECT_MANAGER, PEER, PROPERTIES,
        PROPERTY_READ_ONLY, SELINUX_SECURITY_CONTEXT_UNKNOWN, SERVICE_UNKNOWN, SPAWN_FAILED,
        TIMED_OUT, TIMEOUT, UNIX_PROCESS_ID_UNKNOWN, UNKNOWN_INTERFACE, UNKNOWN_METHOD, UNKNOWN_OBJECT,
        UNKNOWN_PROPERTY,
    };

    /// Verifies: REQ-NAMESPACE-11. Technique: exhaustive, every name.
    /// Oracle: specification, the D-Bus Specification's names as it writes
    /// them.
    #[test]
    fn each_name_is_the_specification_s() {
        for (name, written) in [
            (BUS, "org.freedesktop.DBus"),
            (INTROSPECTABLE, "org.freedesktop.DBus.Introspectable"),
            (LOCAL, "org.freedesktop.DBus.Local"),
            (MONITORING, "org.freedesktop.DBus.Monitoring"),
            (OBJECT_MANAGER, "org.freedesktop.DBus.ObjectManager"),
            (PEER, "org.freedesktop.DBus.Peer"),
            (PROPERTIES, "org.freedesktop.DBus.Properties"),
            (ACCESS_DENIED, "org.freedesktop.DBus.Error.AccessDenied"),
            (
                ADT_AUDIT_DATA_UNKNOWN,
                "org.freedesktop.DBus.Error.AdtAuditDataUnknown",
            ),
            (DISCONNECTED, "org.freedesktop.DBus.Error.Disconnected"),
            (FAILED, "org.freedesktop.DBus.Error.Failed"),
            (INVALID_ARGS, "org.freedesktop.DBus.Error.InvalidArgs"),
            (LIMITS_EXCEEDED, "org.freedesktop.DBus.Error.LimitsExceeded"),
            (
                MATCH_RULE_INVALID,
                "org.freedesktop.DBus.Error.MatchRuleInvalid",
            ),
            (
                MATCH_RULE_NOT_FOUND,
                "org.freedesktop.DBus.Error.MatchRuleNotFound",
            ),
            (
                NAME_HAS_NO_OWNER,
                "org.freedesktop.DBus.Error.NameHasNoOwner",
            ),
            (NO_REPLY, "org.freedesktop.DBus.Error.NoReply"),
            (NOT_SUPPORTED, "org.freedesktop.DBus.Error.NotSupported"),
            (
                PROPERTY_READ_ONLY,
                "org.freedesktop.DBus.Error.PropertyReadOnly",
            ),
            (
                SELINUX_SECURITY_CONTEXT_UNKNOWN,
                "org.freedesktop.DBus.Error.SELinuxSecurityContextUnknown",
            ),
            (SERVICE_UNKNOWN, "org.freedesktop.DBus.Error.ServiceUnknown"),
            (SPAWN_FAILED, "org.freedesktop.DBus.Error.Spawn.Failed"),
            (TIMED_OUT, "org.freedesktop.DBus.Error.TimedOut"),
            (TIMEOUT, "org.freedesktop.DBus.Error.Timeout"),
            (
                UNIX_PROCESS_ID_UNKNOWN,
                "org.freedesktop.DBus.Error.UnixProcessIdUnknown",
            ),
            (
                UNKNOWN_INTERFACE,
                "org.freedesktop.DBus.Error.UnknownInterface",
            ),
            (UNKNOWN_METHOD, "org.freedesktop.DBus.Error.UnknownMethod"),
            (UNKNOWN_OBJECT, "org.freedesktop.DBus.Error.UnknownObject"),
            (
                UNKNOWN_PROPERTY,
                "org.freedesktop.DBus.Error.UnknownProperty",
            ),
        ] {
            assert_eq!(name.word(), written);
        }
        // The two paths beside them, the bus's object's and the one kept
        // for a connection's own use.
        assert_eq!(BUS_PATH, "/org/freedesktop/DBus");
        assert_eq!(LOCAL_PATH, "/org/freedesktop/DBus/Local");
        assert_eq!(LOCAL_PATH.strip_prefix(BUS_PATH), Some("/Local"));
    }
}
