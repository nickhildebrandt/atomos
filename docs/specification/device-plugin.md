# Specification: the device plugin that hands `/dev/kvm` to pods

The requirements of the kubelet's device plugin that hands `/dev/kvm` to
a cluster's pods where KubeVirt does not (decision
[0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md),
roadmap M9.54): a build or test job's pod asks for the device as an
extended resource and is given the device node, never a `hostPath`, each
once, with a stable identifier that is never reused (decision 0259: the
test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-DEVICEPLUGIN-<n>`. A pod given more of the host than the
device leaves Restricted pod security, and a pod that asks for a resource
no node advertises never starts, so the area's integrity level is major.
The requirements of the messages, the transport and the program's unit
are written with them (decision 0386, "What waits").

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-DEVICEPLUGIN-1 | The resource a pod asks for `/dev/kvm` by shall be chosen by one function of whether KubeVirt runs on the cluster: KubeVirt's `devices.kubevirt.io/kvm` where it runs, and atomos's own `atomos.ts13.de/kvm` otherwise, so that what renders a job's pod and what registers the plugin name the same resource, and atomos's plugin advertises only where KubeVirt's does not. | roadmap M9.54; [0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md) | in force | compatibility.interoperability | major | test: partition |
| REQ-DEVICEPLUGIN-2 | The plugin shall advertise the device as many times as a kubelet runs pods at the most (110), each under an identifier of its own, every one `Healthy` where `/dev/kvm` is the character device 10:232 and every one `Unhealthy` otherwise -- nothing there, a file of another kind or number, or a path that cannot be looked at -- and shall say which. | roadmap M9.54; [0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md); the kernel's `devices.txt`; the device-plugin API `v1beta1` | in force | functional.correctness | major | test: partition, property |
| REQ-DEVICEPLUGIN-3 | A container's allocation shall be the device node `/dev/kvm` at the same path, to read and write, once for a container that asked for one device or more and nothing for one that asked for none, one answer per container in their order; it shall hold no mount, environment variable, annotation or CDI device, by construction; and a request that names a device the plugin does not advertise, or that comes while the device is not there, shall be refused whole. | roadmap M9.54; research test-backend-cluster §5.1, §6; [0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md) | in force | security.confidentiality | major | test: partition, boundary, property |
| REQ-DEVICEPLUGIN-4 | When its socket in the kubelet's directory is not the one it bound, the plugin shall serve its socket anew, and otherwise, when the kubelet's socket is there and is not the one it registered at since it last served, register there, so that every order of the kubelet's restarts and of its socket's removal ends, within two steps of each, with its socket served and registered at the kubelet that is there. | roadmap M9.54; [0386](../decisions/0386-dev-kvm-for-pods-by-a-device-plugin-of-atomos-s-own.md); the device-plugin API, "Handling kubelet restarts" | in force | reliability.recoverability | major | test: state-transition, property |
