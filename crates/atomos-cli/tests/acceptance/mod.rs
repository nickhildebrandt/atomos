// SPDX-License-Identifier: Apache-2.0

//! What the acceptance tests of `tests/qemu.rs` share: their helpers, their
//! constants and their types, a module for each topic. The tests stay in
//! that file's root, where the effect stage runs each by its name; the
//! pairwise variants' are `tests/variants_booted.rs`'s, a test each, made
//! as its program runs.

pub(crate) mod alarms;
pub(crate) mod app_start;
pub(crate) mod app_starts_killed;
pub(crate) mod atomos_test;
pub(crate) mod beside;
pub(crate) mod bluetooth;
pub(crate) mod boot_checks;
pub(crate) mod boot_phases;
pub(crate) mod booted;
pub(crate) mod browser_secrets;
pub(crate) mod building;
pub(crate) mod caches;
pub(crate) mod clicks;
pub(crate) mod command_line;
pub(crate) mod compositor;
pub(crate) mod concordance;
pub(crate) mod connection;
pub(crate) mod console;
pub(crate) mod crash_points;
pub(crate) mod desktop;
pub(crate) mod desktop_apps;
pub(crate) mod desktop_chromium;
pub(crate) mod desktop_force_quit;
pub(crate) mod desktop_hostile;
pub(crate) mod desktop_lock_record;
pub(crate) mod desktop_logout;
pub(crate) mod desktop_memory;
pub(crate) mod desktop_menus;
pub(crate) mod desktop_mode_set;
pub(crate) mod desktop_overview;
pub(crate) mod desktop_rest;
pub(crate) mod desktop_served;
pub(crate) mod desktop_shell;
pub(crate) mod desktop_trusted;
pub(crate) mod desktop_updated;
pub(crate) mod desktop_wakeups;
pub(crate) mod device_vault_lost;
pub(crate) mod device_vault_remade;
pub(crate) mod disclosure;
pub(crate) mod dock_progress;
pub(crate) mod documents;
pub(crate) mod entries;
pub(crate) mod esp;
pub(crate) mod esp_cuts;
pub(crate) mod extraction;
pub(crate) mod faces;
pub(crate) mod founding_lost;
pub(crate) mod frames;
pub(crate) mod full_home;
pub(crate) mod gestures;
pub(crate) mod graphics_device;
pub(crate) mod halted;
pub(crate) mod hangs;
pub(crate) mod headless_node;
pub(crate) mod help;
pub(crate) mod hosted_sound;
pub(crate) mod hub_held;
pub(crate) mod inhibitions;
pub(crate) mod issued_by_its_own;
pub(crate) mod journal;
pub(crate) mod kept;
pub(crate) mod keyring_order;
pub(crate) mod kiosk;
pub(crate) mod kiosk_browser;
pub(crate) mod kiosk_memory;
pub(crate) mod kiosk_session;
pub(crate) mod kiosk_world;
pub(crate) mod login;
pub(crate) mod machine_id_lost;
pub(crate) mod manual;
pub(crate) mod media;
pub(crate) mod media_policy;
pub(crate) mod memory_budgets;
pub(crate) mod mirrored;
pub(crate) mod natives;
pub(crate) mod pacing;
pub(crate) mod person_mask;
pub(crate) mod pod_image;
pub(crate) mod pointer;
pub(crate) mod pointer_lock;
pub(crate) mod pooled;
pub(crate) mod pooled_journal;
pub(crate) mod pooled_lost;
pub(crate) mod pooled_rest;
pub(crate) mod pooled_states;
pub(crate) mod portal;
pub(crate) mod power_cuts;
pub(crate) mod powered_off;
pub(crate) mod prober;
pub(crate) mod projects;
pub(crate) mod protections;
pub(crate) mod raidz;
pub(crate) mod realtime;
pub(crate) mod recipes;
pub(crate) mod record;
pub(crate) mod reproducible;
pub(crate) mod restored;
pub(crate) mod rights;
pub(crate) mod router;
pub(crate) mod said;
pub(crate) mod scaled;
pub(crate) mod scanners;
pub(crate) mod scripts;
pub(crate) mod sealed;
pub(crate) mod search;
pub(crate) mod secrets;
pub(crate) mod session_scope;
pub(crate) mod settings;
pub(crate) mod shares;
pub(crate) mod shell_memory;
pub(crate) mod shipped;
pub(crate) mod sleeping;
pub(crate) mod slots;
pub(crate) mod slotted;
pub(crate) mod sound_cards;
pub(crate) mod sound_clock;
pub(crate) mod sound_continuity;
pub(crate) mod starts;
pub(crate) mod stop_ends;
pub(crate) mod testd_held;
pub(crate) mod threats;
pub(crate) mod transfer;
pub(crate) mod typed;
pub(crate) mod vaulted;
pub(crate) mod versions;
pub(crate) mod vm;
pub(crate) mod workloads;
pub(crate) mod zone_change;

/// The variables that say where a session's runtime directory and bus
/// are, as a pattern of `grep -E`: systemd's for a unit's own directory,
/// and the two PAM sets -- what a session's compositor is read for, on a
/// desktop and on a kiosk alike.
pub(crate) const SESSION_VARIABLES: &str =
    "(RUNTIME_DIRECTORY|XDG_RUNTIME_DIR|DBUS_SESSION_BUS_ADDRESS)";

/// The sound session policy's unit of `ada`, the person of the machines
/// these tests boot, as the system's manager names it:
/// `atomos-media-policy@<uid>.service` by her account's id, which her
/// entry, written without one, leads to by her name (Q-125).
pub(crate) fn ada_s_policy() -> String {
    atomos_peer::unit::MEDIA_POLICY.instance(atomos_config::accounts::derived(
        "ada",
        atomos_config::accounts::PEOPLE,
    ))
}
