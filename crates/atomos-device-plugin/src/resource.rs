// SPDX-License-Identifier: Apache-2.0

//! The name a pod asks for `/dev/kvm` by (decision 0386): KubeVirt's
//! device plugin advertises `devices.kubevirt.io/kvm` on every node where
//! KubeVirt runs, and atomos's own plugin `atomos.ts13.de/kvm` on every
//! node of every other cluster. One function, [`Advertiser::on`], says
//! which, so that what renders a job's pod and what registers the plugin
//! ask the same question and get the same name: a pod never asks for a
//! resource its node does not advertise, and atomos's plugin never runs
//! beside KubeVirt's for the same device.
//!
//! The names are private to this module, so that nothing names a resource
//! but through that function.
//!
//! Whether KubeVirt runs on a cluster is derived from the project's
//! virtual machine workloads by roadmap M11.1, which is not built: until
//! it is, no cluster runs KubeVirt, and the KubeVirt variant waits for it
//! with its claim (decision 0386). It assumes what M11.1 is to hold:
//! KubeVirt's `virt-handler`, and with it its device plugin, runs on every
//! node of a cluster where KubeVirt runs.
//!
//! ```
//! use atomos_device_plugin::resource::{Advertiser, KubeVirt};
//!
//! assert_eq!(Advertiser::on(KubeVirt::Absent).resource(), "atomos.ts13.de/kvm");
//! assert_eq!(Advertiser::on(KubeVirt::Runs).resource(), "devices.kubevirt.io/kvm");
//! ```

/// The resource KubeVirt's device plugin advertises `/dev/kvm` as
/// (KubeVirt's `virt-handler`, its permanent device plugins).
const KUBEVIRT: &str = "devices.kubevirt.io/kvm";

/// The resource atomos's own device plugin advertises `/dev/kvm` as: a
/// name qualified by atomos's domain, as Kubernetes requires of an
/// extended resource outside its own (decision 0319).
const ATOMOS: &str = atomos_namespace::qualified_name!("kvm");

/// Whether KubeVirt runs on a cluster's nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KubeVirt {
    /// It runs, and its device plugin advertises `/dev/kvm` on every node.
    Runs,
    /// It does not run.
    Absent,
}

/// Who advertises `/dev/kvm` to the kubelets of a cluster.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Advertiser {
    /// KubeVirt's device plugin, where KubeVirt runs.
    KubeVirt,
    /// atomos's own device plugin, everywhere else.
    Atomos,
}

impl Advertiser {
    /// Who advertises `/dev/kvm` on a cluster where KubeVirt runs or not:
    /// the one place it is decided.
    #[must_use]
    pub const fn on(kubevirt: KubeVirt) -> Self {
        match kubevirt {
            KubeVirt::Runs => Self::KubeVirt,
            KubeVirt::Absent => Self::Atomos,
        }
    }

    /// The extended resource it advertises `/dev/kvm` as, which a pod
    /// requests and limits by.
    #[must_use]
    pub const fn resource(self) -> &'static str {
        match self {
            Self::KubeVirt => KUBEVIRT,
            Self::Atomos => ATOMOS,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ATOMOS, Advertiser, KUBEVIRT, KubeVirt};

    /// Verifies: REQ-DEVICEPLUGIN-1. Technique: exhaustive, both
    /// partitions of the cluster. Oracle: specification, KubeVirt's
    /// resource name and Kubernetes' rule that an extended resource
    /// outside `kubernetes.io` is qualified by its owner's domain.
    #[test]
    fn the_device_is_asked_for_by_kubevirt_s_name_only_where_kubevirt_runs() {
        assert_eq!(Advertiser::on(KubeVirt::Runs), Advertiser::KubeVirt);
        assert_eq!(Advertiser::on(KubeVirt::Absent), Advertiser::Atomos);
        assert_eq!(Advertiser::KubeVirt.resource(), "devices.kubevirt.io/kvm");
        assert_eq!(Advertiser::Atomos.resource(), "atomos.ts13.de/kvm");
        assert_eq!(
            (KUBEVIRT, ATOMOS),
            (
                Advertiser::KubeVirt.resource(),
                Advertiser::Atomos.resource()
            )
        );
        // Each name is its owner's domain, a slash and a name.
        for (name, owner) in [
            (KUBEVIRT, "devices.kubevirt.io"),
            (ATOMOS, atomos_namespace::DOMAIN),
        ] {
            assert_eq!(name.split_once('/'), Some((owner, "kvm")), "{name}");
        }
    }
}
