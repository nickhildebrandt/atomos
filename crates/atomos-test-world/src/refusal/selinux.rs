// SPDX-License-Identifier: Apache-2.0

//! `SELinux`'s refusals in the kernel's `AUDIT_AVC` records (roadmap
//! M4.327), read as the module above says of them (its `SELinux`'s fields):
//! a denial the kernel enforced is a refusal under the refused process's
//! context; a denial of a permissive domain, an `auditallow`'s grant and a
//! record of an operation of `SELinux`'s own refuse nothing.

use super::{
    Enforcer, Fields, NO_PROGRAM, Record, Refusal, Seen, Stamp, Unreadable, refused_object,
};
use crate::answer::decimal;

/// How the kernel begins an `AUDIT_AVC` of `SELinux`'s, before its verdict
/// (`security/selinux/avc.c`, `avc_audit_pre_callback`).
pub(super) const OPENS: &str = "avc:";

/// `SELinux`'s verdict that refuses, where the kernel enforced it.
const REFUSING: &str = "denied";

/// `SELinux`'s verdict of what an `auditallow` records as allowed.
const GRANTED: &str = "granted";

/// How an `AUDIT_AVC` of `SELinux`'s that records an operation of its own,
/// no access judged, begins after `avc:` -- the policy's load,
/// `op=load_policy lsm=selinux seqno=1 res=1`, among them.
const OPERATION: &str = "op=";

impl Record {
    /// `SELinux`'s refusal the record is, an `AUDIT_AVC` whose text after
    /// `avc:` is `decision`: `denied` or `granted`, the permissions between
    /// braces, `for`, and its fields (`security/selinux/avc.c`,
    /// `avc_audit_pre_callback` and `avc_audit_post_callback`). A refusal
    /// is a denial the kernel enforced, `permissive=0`; one of a permissive
    /// domain, `permissive=1`, was let through and recorded, as
    /// `AppArmor`'s complain mode records `ALLOWED`; `granted` is an
    /// `auditallow`'s record of what was allowed; and a record of an
    /// operation of `SELinux`'s own, `op=` and its fields, judged no
    /// access. Each refuses nothing.
    pub(super) fn selinux_s(&self, decision: &str) -> Result<Option<Refusal>, Unreadable> {
        let unread = || Unreadable::Field(self.body.clone());
        let decision = decision.trim_start();
        if decision.starts_with(OPERATION) {
            Fields::read(decision)?;
            return Ok(None);
        }
        let (verdict, rest) = decision.split_once(' ').ok_or_else(unread)?;
        let (permissions, fields) = rest
            .trim_start()
            .strip_prefix('{')
            .and_then(|rest| rest.split_once("} for "))
            .ok_or_else(unread)?;
        let fields = Fields::read(fields)?;
        match verdict {
            GRANTED => return Ok(None),
            REFUSING => {}
            _ => return Err(unread()),
        }
        if fields.first_named("permissive").ok_or_else(unread)? != "0" {
            return Ok(None);
        }
        let permissions = permissions.split_whitespace().collect::<Vec<_>>().join(" ");
        Ok(Some(selinux_s(self.stamp, &permissions, &fields)))
    }
}

/// `SELinux`'s refusal in `fields`, a record's of `stamp` that refused
/// `permissions`: named by the refused process's context (`scontext`), the
/// permissions and the object's name, or else every field beyond those all
/// refusals share (a capability's number, the target's context and class);
/// its command and process.
fn selinux_s(stamp: Stamp, permissions: &str, fields: &Fields) -> Refusal {
    let object = refused_object(fields);
    let command = fields.first_named("comm");
    Refusal {
        seen: Seen::Audit(stamp),
        enforcer: Enforcer::Selinux,
        wall: fields.first_named("scontext").unwrap_or("-").to_owned(),
        object: format!("{permissions} {object}"),
        program: command.unwrap_or(NO_PROGRAM).to_owned(),
        pid: command.and(fields.first_named("pid")).and_then(decimal),
        unit: None,
        detail: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use crate::refusal::{Enforcer, Provoked, Record, Unreadable};

    /// The record the kernel printed as `line`, read.
    fn avc_printed(line: &str) -> Record {
        Record::printed(line)
            .expect("an audit record")
            .expect("readable")
    }

    /// Verifies: M4.327 (`SELinux`'s refusals fail a test as every other
    /// enforcer's do, from its first policy on a test image, and a breaker
    /// declares one as it declares theirs). Technique: partition over
    /// `SELinux`'s records -- a denial enforced, one of a permissive domain,
    /// an `auditallow`'s grant, the policy's load, a record cut short, one
    /// without `permissive=`. Oracle: `security/selinux/avc.c` of Linux
    /// 7.3.10 (`avc_audit_pre_callback`, `avc_audit_post_callback`).
    #[test]
    fn selinux_s_denial_enforced_is_a_refusal_and_a_permissive_one_a_grant_or_an_operation_is_not()
    {
        let head = "audit: type=1400 audit(1798123974.700:9): avc:  ";
        let fields = "pid=1 comm=\"systemd\" name=\"journal\" dev=\"tmpfs\" ino=2 \
                      scontext=system_u:system_r:init_t:s0 \
                      tcontext=system_u:object_r:tmpfs_t:s0 tclass=dir";
        let denied = avc_printed(&format!(
            "{head}denied  {{ add_name write }} for  {fields} permissive=0"
        ))
        .refusal()
        .expect("readable")
        .expect("a refusal");
        assert_eq!(denied.enforcer, Enforcer::Selinux);
        assert_eq!(denied.wall, "system_u:system_r:init_t:s0");
        assert_eq!(denied.object, "add_name write journal");
        assert_eq!(
            denied.said(None),
            "add_name write journal by systemd (1) at audit(1798123974.700:9)"
        );
        let declared = Provoked::of(
            "selinux",
            "system_u:system_r:init_t:s0",
            "add_name write journal",
        )
        .expect("declared");
        assert!(denied.is(&declared));
        // Without a name, what was refused is said by the target's fields.
        let unnamed = avc_printed(&format!(
            "{head}denied  {{ dac_override }} for  pid=1 comm=\"x\" capability=1 \
             scontext=a tcontext=a tclass=capability permissive=0"
        ))
        .refusal()
        .expect("readable")
        .expect("a refusal");
        assert_eq!(
            unnamed.object,
            "dac_override capability=1 tcontext=a tclass=capability"
        );
        // A permissive domain's denial was let through; an auditallow's
        // record says what was allowed; the load judged no access.
        for allowed in [
            format!("{head}denied  {{ add_name }} for  {fields} permissive=1"),
            format!("{head}granted  {{ add_name }} for  {fields} permissive=0"),
            format!("{head}op=load_policy lsm=selinux seqno=1 res=1"),
        ] {
            assert_eq!(avc_printed(&allowed).refusal(), Ok(None), "{allowed}");
        }
        // A record cut short, of no verdict SELinux says, or without its
        // word on enforcement.
        for unread in [
            format!("{head}denied"),
            format!("{head}allowed  {{ add_name }} for  {fields} permissive=0"),
            format!("{head}denied  {{ add_name }}for  {fields} permissive=0"),
            format!("{head}denied  {{ add_name }} for  {fields}"),
        ] {
            assert!(
                matches!(avc_printed(&unread).refusal(), Err(Unreadable::Field(_))),
                "{unread}"
            );
        }
        let unclosed = avc_printed(&format!("{head}denied  {{ read }} for  comm=\"x"));
        assert!(matches!(unclosed.refusal(), Err(Unreadable::Unclosed(_))));
        let operation = avc_printed(&format!("{head}op=load_policy lsm=\"selinux"));
        assert!(matches!(operation.refusal(), Err(Unreadable::Unclosed(_))));
    }
}
