// SPDX-License-Identifier: Apache-2.0

//! Grafana's formats as atomos writes and reads them (roadmap M5.167;
//! grafana-dashboards §4.3): one crate, so that the dashboards a workload
//! gets, the plane's own pages (roadmap M7.23, M7.24) and the files people
//! write meet Grafana through one set of types.
//!
//! - [`uid`]: the uids atomos gives a folder, a dashboard and a data
//!   source, derived and never taken from a file.
//! - [`provisioning`]: Grafana's file provisioning -- the data sources,
//!   pruned, and the dashboard providers, read-only.
//! - [`settings`]: the settings people's dashboards rely on: HTML
//!   sanitised, and a content security policy without outside images,
//!   frames or connections.
//! - [`dashboard`]: a dashboard of schema v2, written as Grafana 13's
//!   resource file (`dashboard.grafana.app`), which file provisioning
//!   takes for v2.
//! - [`checked`]: a dashboard file a person wrote, of the classic model or
//!   of schema v2, read as hostile input, checked against what it may name
//!   and rewritten into the file Grafana is given.
//!
//! The crate does no input or output: the configuration hands it a
//! workload's declaration and a file's bytes, and writes what it answers.
//!
//! ```
//! use atomos_grafana::uid::{Kind, Uid};
//!
//! // A workload's dashboard gets the uid its name and path derive, the
//! // same on every build and apart from any other item's.
//! let dashboard = Uid::derived(Kind::Dashboard, &["shop", "dashboards/orders.json"]);
//! assert!(dashboard.text().starts_with("d-"));
//! assert_eq!(dashboard.text().len(), 34);
//! assert_eq!(
//!     dashboard,
//!     Uid::derived(Kind::Dashboard, &["shop", "dashboards/orders.json"])
//! );
//! assert_ne!(dashboard, Uid::derived(Kind::Folder, &["shop"]));
//! ```

#![forbid(unsafe_code)]

pub mod checked;
pub mod dashboard;
pub mod provisioning;
pub mod settings;
pub mod uid;
