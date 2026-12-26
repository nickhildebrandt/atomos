// SPDX-License-Identifier: Apache-2.0

//! The kubelet's device plugin that hands `/dev/kvm` to a cluster's pods
//! where KubeVirt does not ([decision
//! 0386](../../../docs/decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md),
//! roadmap M9.54): a build or test job's pod asks for the device as an
//! extended resource and is given the device node, never a `hostPath`, so
//! that the pod stays within Restricted pod security and holds nothing of
//! the host but `/dev/kvm`. It is to be a program of its own beside
//! `atomos-node`, which has no listener (Q-497), as the kubelet calls a
//! device plugin over a socket of the plugin's.
//!
//! This is its core, which no transport touches: what the kubelet is told
//! and what a container is given, as the device-plugin API `v1beta1` says
//! them. Its messages are read and written on `atomos-protobuf` and carried
//! by gRPC over `atomos-http`'s HTTP/2 (D-20261225-0902: one HTTP library),
//! where the program that serves them is built (decision 0386,
//! "What waits").
//!
//! - [`resource`]: the name a pod asks for the device by, chosen by one
//!   function: KubeVirt's where KubeVirt runs, atomos's own otherwise.
//! - [`kvm`]: the device as the kernel has it, and whether it is there.
//! - [`advertised`]: the devices the kubelet is told of, and their health
//!   (`ListAndWatch`).
//! - [`allocation`]: what a container that asked for the device is given
//!   (`Allocate`): the device node, and nothing that could be a mount.
//! - [`registration`]: the kubelet's directory of plugins reconciled, so
//!   that the plugin serves its socket anew and registers anew whenever
//!   the kubelet has restarted.
//!
//! A container's allocation, as the kubelet asks for one:
//!
//! ```
//! use atomos_device_plugin::{advertised, allocation, kvm};
//!
//! let present = kvm::Presence::Present;
//! let devices = advertised::devices(&present);
//! let asked = vec![devices[0].identifier.to_string()];
//! let given = allocation::allocate(&[asked], &present).expect("allocated");
//! assert_eq!(given[0].devices, [allocation::KVM]);
//! assert_eq!(given[0].devices[0].container_path, "/dev/kvm");
//! ```

#![forbid(unsafe_code)]

pub mod advertised;
pub mod allocation;
pub mod kvm;
pub mod registration;
pub mod resource;
