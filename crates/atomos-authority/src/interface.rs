// SPDX-License-Identifier: Apache-2.0

//! What the authority is on the system bus: polkit's name, object and
//! interface, `org.freedesktop.PolicyKit1.Authority`, as its description
//! (`org.freedesktop.PolicyKit1.Authority.xml`, polkit(8)) gives them --
//! the methods, their signatures, the `Changed` signal, the three
//! properties and the error names -- where an image lays its table, and the
//! system bus's policy of its name.

use atomos_authority_model::action::Implicit;

/// The system bus's policy of the authority's name: the account `account`
/// alone may own it, and every account may call it -- who is answered
/// what is the authority's to judge, by the caller's pidfd.
#[must_use]
pub fn policy(account: &str) -> String {
    format!(
        "<!-- Written by atomos: who may own and call the authority's name on the system \
         bus (decision 0297). Changes here are replaced on the next build. -->\n\
         <busconfig>\n\
         \x20 <policy user=\"{account}\">\n\
         \x20   <allow own=\"{NAME}\"/>\n\
         \x20 </policy>\n\
         \x20 <policy context=\"default\">\n\
         \x20   <allow send_destination=\"{NAME}\"/>\n\
         \x20 </policy>\n\
         </busconfig>\n"
    )
}

/// The authority's name on the system bus.
pub const NAME: &str = "org.freedesktop.PolicyKit1";

/// Its one object.
pub const PATH: &str = "/org/freedesktop/PolicyKit1/Authority";

/// Its interface.
pub const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";

/// Where the image's build lays the authority's table, compiled from the
/// image's actions and rules (`atomos_authority_model::table`), on the
/// verified root: the program's one argument, as its unit names it.
pub const TABLE: &str = "/usr/lib/atomos-authority/table.json";

/// `BackendFeatures`: the temporary authorisations, the one feature
/// polkit's interface names.
pub const FEATURES: u32 = 1;

/// The key of a result's details that says why a check was not
/// authorised: the verdict's reason, whole.
pub const REASON: &str = "de.ts13.atomos.Authority.reason";

/// The errors polkit's interface says.
pub mod error {
    /// The call failed: a check of no pending, a temporary authorisation
    /// not the caller's.
    pub const FAILED: &str = "org.freedesktop.PolicyKit1.Error.Failed";
    /// What the authority does not do: an agent's registration or answer.
    pub const NOT_SUPPORTED: &str = "org.freedesktop.PolicyKit1.Error.NotSupported";
    /// The caller may not ask what it asked.
    pub const NOT_AUTHORISED: &str = "org.freedesktop.PolicyKit1.Error.NotAuthorized";
    /// Arguments of another type than the method's.
    pub const INVALID_ARGS: &str = "org.freedesktop.DBus.Error.InvalidArgs";
    /// No such method.
    pub const UNKNOWN_METHOD: &str = "org.freedesktop.DBus.Error.UnknownMethod";
    /// No such property.
    pub const UNKNOWN_PROPERTY: &str = "org.freedesktop.DBus.Error.UnknownProperty";
    /// A property written.
    pub const READ_ONLY: &str = "org.freedesktop.DBus.Error.PropertyReadOnly";
    /// More calls wait on the bus than the service holds.
    pub const LIMITS_EXCEEDED: &str = "org.freedesktop.DBus.Error.LimitsExceeded";
}

/// The number polkit's interface says an implicit authorisation by
/// (`PolkitImplicitAuthorization`).
#[must_use]
pub const fn implicit(implicit: Implicit) -> u32 {
    match implicit {
        Implicit::No => 0,
        Implicit::AuthSelf => 1,
        Implicit::AuthAdmin => 2,
        Implicit::AuthSelfKeep => 3,
        Implicit::AuthAdminKeep => 4,
        Implicit::Yes => 5,
    }
}

/// The interface, as `Introspect` says it.
pub const DESCRIBED: &str = r#"<node>
 <interface name="org.freedesktop.PolicyKit1.Authority">
  <method name="EnumerateActions">
   <arg name="locale" type="s" direction="in"/>
   <arg name="action_descriptions" type="a(ssssssuuua{ss})" direction="out"/>
  </method>
  <method name="CheckAuthorization">
   <arg name="subject" type="(sa{sv})" direction="in"/>
   <arg name="action_id" type="s" direction="in"/>
   <arg name="details" type="a{ss}" direction="in"/>
   <arg name="flags" type="u" direction="in"/>
   <arg name="cancellation_id" type="s" direction="in"/>
   <arg name="result" type="(bba{ss})" direction="out"/>
  </method>
  <method name="CancelCheckAuthorization">
   <arg name="cancellation_id" type="s" direction="in"/>
  </method>
  <method name="RegisterAuthenticationAgent">
   <arg name="subject" type="(sa{sv})" direction="in"/>
   <arg name="locale" type="s" direction="in"/>
   <arg name="object_path" type="s" direction="in"/>
  </method>
  <method name="RegisterAuthenticationAgentWithOptions">
   <arg name="subject" type="(sa{sv})" direction="in"/>
   <arg name="locale" type="s" direction="in"/>
   <arg name="object_path" type="s" direction="in"/>
   <arg name="options" type="a{sv}" direction="in"/>
  </method>
  <method name="UnregisterAuthenticationAgent">
   <arg name="subject" type="(sa{sv})" direction="in"/>
   <arg name="object_path" type="s" direction="in"/>
  </method>
  <method name="AuthenticationAgentResponse">
   <arg name="cookie" type="s" direction="in"/>
   <arg name="identity" type="(sa{sv})" direction="in"/>
  </method>
  <method name="AuthenticationAgentResponse2">
   <arg name="uid" type="u" direction="in"/>
   <arg name="cookie" type="s" direction="in"/>
   <arg name="identity" type="(sa{sv})" direction="in"/>
  </method>
  <method name="EnumerateTemporaryAuthorizations">
   <arg name="subject" type="(sa{sv})" direction="in"/>
   <arg name="temporary_authorizations" type="a(ss(sa{sv})tt)" direction="out"/>
  </method>
  <method name="RevokeTemporaryAuthorizations">
   <arg name="subject" type="(sa{sv})" direction="in"/>
  </method>
  <method name="RevokeTemporaryAuthorizationById">
   <arg name="id" type="s" direction="in"/>
  </method>
  <signal name="Changed"/>
  <property name="BackendName" type="s" access="read"/>
  <property name="BackendVersion" type="s" access="read"/>
  <property name="BackendFeatures" type="u" access="read"/>
 </interface>
 <interface name="org.freedesktop.DBus.Properties">
  <method name="Get">
   <arg name="interface" type="s" direction="in"/>
   <arg name="name" type="s" direction="in"/>
   <arg name="value" type="v" direction="out"/>
  </method>
  <method name="GetAll">
   <arg name="interface" type="s" direction="in"/>
   <arg name="properties" type="a{sv}" direction="out"/>
  </method>
 </interface>
 <interface name="org.freedesktop.DBus.Introspectable">
  <method name="Introspect">
   <arg name="xml" type="s" direction="out"/>
  </method>
 </interface>
 <interface name="org.freedesktop.DBus.Peer">
  <method name="Ping"/>
 </interface>
</node>
"#;
