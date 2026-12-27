// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-IMAGE-330. Technique: property. Oracle: invariant.
//!
//! The name service switch as `atomos_plugin_registries::nss::read` reads it,
//! as glibc 2.44 reads `/etc/nsswitch.conf` -- each service's module the
//! build draws a slot for (roadmap M15.63). Whatever the bytes hold, the
//! reading ends in the databases or in a refusal at a line of the text,
//! never in a panic: each database glibc knows once, each with a service,
//! each module but the C library's `libnss_<service>.so.2`.
//!
//! Checksums: none.

/// One run: the input read as the name service switch.
fn exercise(data: &[u8]) {
    use atomos_plugin_registries::nss;
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let lines = text.split_inclusive('\n').count().max(1);
    match nss::read(text) {
        Ok(switch) => {
            for (at, database) in switch.databases.iter().enumerate() {
                assert!(nss::DATABASES.contains(&database.name.as_str()));
                assert!(
                    switch.databases[..at]
                        .iter()
                        .all(|before| before.name != database.name)
                );
                assert!(!database.services.is_empty());
                for service in &database.services {
                    if let Some(module) = service.module() {
                        assert_eq!(module, format!("libnss_{}.so.2", service.name));
                    }
                    let _ = service.absence_borne();
                }
            }
        }
        Err(error) => {
            assert!(error.line >= 1 && error.line <= lines);
            let _ = error.to_string();
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
