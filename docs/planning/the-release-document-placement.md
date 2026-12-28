# The release document: every roadmap row's place in it

**Date:** 2026-12-23 · **Belongs to:** [the release document's design](the-release-document.md), [decision 0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md), roadmap M14.25

Every row of the [roadmap](roadmap.md) of 2026-12-23 that belongs in a project's release document, placed under each chapter it contributes to; the chapters are those of the design's table of contents. A section is rendered only once its row is built (M14.25: every feature brings its part). Each row stands once in a chapter; a row merged into or superseded by another is left out, its successor placed in its stead. Rows that belong to no project's document -- atomos's own development, its CI and tooling, the manual and the website -- are not listed. A row added to the roadmap later is placed here by the block that adds it. M14.53, the manual's diagrams, belongs to the manual and has no place here.

## F -- First page

- M3.28: Services the internet reaches, warned where out of place
- M7.14: Dashboard home: state, problems, action items
- M9.56: Project kind (managed/image) and plane indivisibility
- M17.29: Vulnerability verdict in three numbers
- M18.29: Administrators' keys expire

## DC -- Document control

- M3.12: Image date from the release suite (SOURCE_DATE_EPOCH)
- M3.108: Canonical form and digest of the dependency model
- M14.1: Release document core: model, signed archive, store, ledger acts, verify
- M14.3: Runtime data at a ledger checkpoint, observed verdicts
- M14.25: Every feature brings its part of the document
- M14.33: Audience variants
- M14.34: Document conformance: reproducibility, budgets, canaries
- M14.44: Management Plane decisions; no-Grafana variants
- M17.10: Reports from devices: audit, CRA, vulnerabilities
- M14.54: The release document's HTML renderer

## 1 -- Overall verdict and key figures

- M14.3: Runtime data at a ledger checkpoint, observed verdicts
- M16.6: Project status: published, held and why
- M17.6: Deviation from the planned state
- M17.17: The attested report
- M17.29: Vulnerability verdict in three numbers
- M21.24: Proof before the version: V1-V5 network properties
- M23.17: S3 durability model in `validate`

## 2 -- Changes since the previous release

- M3.23: `atomos doc`: target hardware and its changes over time
- M3.126: Up-only check: lossy transitions refused
- M9.16: Publishing for teams: plans, approvals over plan hash
- M9.42: History, diff and review views; plan bound to version
- M14.32: Semantic diff of two releases
- M16.1: Migration rules framework
- M16.2: Project migration composed; ledger per machine
- M16.5: Hardware changes held and reported
- M21.27: The switch: NetworkManager, pppd, keepalived removed

## 3 -- Approvals, change record, operational events

- M3.113: Operational findings shown and signed; recovery key confirmed
- M3.126: Up-only check: lossy transitions refused
- M4.20: Admissions, recoveries, rotations, ledger signed by composite
- M4.42: Signed incident record as ledger events
- M4.56: Velocity brake: rate limits, four eyes, signed ledger
- M4.78: Brake ledger bound by content in TPM NV
- M4.101: Brake ledger anchor recorded in TPM NV index
- M6.16: Every Identity operation audited through the ledger
- M6.17: Delegated administration per site, access reviews
- M8.14: Enrolment by personal key, EK pinned, SB required
- M9.3: atomos publish with four eyes
- M9.4: Release chain: build, test, scan, sign, publish; provenance
- M9.16: Publishing for teams: plans, approvals over plan hash
- M9.33: Log engine for transparency log and ledger
- M9.39: Project ledger: entry kinds, verification at a position, rights
- M9.42: History, diff and review views; plan bound to version
- M9.43: Statements, vault, device directory, incidents as ledger entries
- M9.58: Plane restored onto new hardware; its signed move
- M10.36: Authoritative release and brake class `restores`
- M17.32: Action catalogue of signed acts
- M18.6: `atomos-ledger`: checkpoints signed and countersigned
- M18.8: The approval list
- M19.23: Disk replace/add/remove/grow as signed acts
- M19.36: `atomos pool migrate` (layout change)

## 4 -- System context and operating model

- M3.38: External interfaces declared, off without declaration, audited
- M5.11: Tiers of central services by placement
- M5.62: Update relay per site in k3s
- M5.63: Customer's mandatory proxy via CONNECT
- M6.9: Identity on PostgreSQL in its own cluster
- M7.6: VictoriaMetrics, VictoriaLogs, Grafana; retention classes
- M7.25: Structure diagrams in Grafana, drawn by atomos-diagram
- M9.2: atomos Management Plane as one indivisible module
- M9.17: Management API with scopes and session certificates
- M9.23: Management Plane's parts and its host-to-cluster interface
- M9.56: Project kind (managed/image) and plane indivisibility
- M15.58: The project's Debian mirror
- M17.2: `atomos-node` on every device, outbound only
- M18.7: atomos CA host service
- M21.14: Connectivity check and captive portals
- M22.53: Exchange-rate fetch from the ECB
- M22.56, M22.61, M22.176: Forecast service (MET Norway) and per-person cache

## 5 -- Sites, rooms, physical security, interfaces a person can reach

- M4.98: Peripheral admission service (authorized_default=0)
- M4.99: DMA protection: Thunderbolt policy, IOMMU, pre-boot DMA
- M8.21: Physical access levels and TPM+PIN unlock
- M8.40: Hardware record hold-and-report for unknown devices
- M9.31: Build capacity reserves; physical security of plane machines
- M12.64: Project's location: lookup provider, site positions, rooms
- M12.68: Browser geolocation; rooms as failure domains
- M21.40: Peripheral P4: new network adapter is foreign
- M22.123, M22.164: Removable media: UDF and sticks
- M22.163: Peripheral P2: input provenance

## 6 -- Machines and hardware

- M0.77: x86-64-v2 processor baseline, installer refuses below it
- M2.11: Every program names its exact version and commit
- M3.9: Class images: nothing unique, identities made at boot
- M3.10: Display names per device, runtime data
- M3.14: Hardware requirements per image, minimum and recommended
- M3.21: `atomos doctor` holds a machine to its image's requirements
- M3.23: `atomos doc`: target hardware and its changes over time
- M3.51: Firmware and drivers derived from the configuration
- M3.76: One consent for everything proprietary
- M3.127: Hardware-requirements unit and local alarm on every image
- M5.1: k3s with embedded etcd, one or three+ servers
- M5.11: Tiers of central services by placement
- M5.14: Quorum: one or three+ servers, behaviour at quorum loss
- M5.15: UPS: NUT models, wiring, shutdown order
- M5.26: Performance and power tuned per image
- M5.27: Tuned to hardware at boot, read back
- M5.28: Bufferbloat: fq_codel or CAKE autorate per uplink
- M7.3: Hardware health: SMART/NVMe, EDAC, IPMI sensors
- M7.11: Journal reservation survives a full pool
- M7.15: SMART wear metric; same-batch SSDs in a mirror noted
- M7.33: Boot set: every boot disk current, ESP files generation-tagged
- M7.49: Crash evidence via efi_pstore into the journal
- M7.52: Crash store per hardware (ERST on servers)
- M8.2: Machine binding files on ESP, tagged under vault key
- M8.4: TPM-sealed vault; ZFS pools encrypted by default
- M8.6: Installer marks pool members, internal/external disks
- M8.8: Installer refuses below image's hardware minimum
- M8.12: Hardware floor: x86-64, UEFI, Secure Boot, TPM 2.0, 20 GB
- M8.15: Install beside another system, shared ESP, boot entry
- M8.17: Specialized vs generalized machine
- M8.21: Physical access levels and TPM+PIN unlock
- M8.24: atomos Setup as second UKI profile: install, reinstall, recover
- M8.26: Setup measures encryption throughput
- M8.27: 4Kn disk support
- M8.28: VM disk delivered by installer in hypervisor formats
- M8.33: Setup checks wireless card and firmware
- M8.35: Fallback menu entry for previous loader
- M8.40: Hardware record hold-and-report for unknown devices
- M9.9: Firmware updates via LVFS mirror, waves by model
- M9.31: Build capacity reserves; physical security of plane machines
- M9.35: Build and test placement on pools
- M9.66: Delivery-side hardware-fit check
- M10.42: Several clusters per site; replicas never counted as copies
- M11.2: atomos guests as machines of the project
- M11.3: VM target as full PC: vTPM, slots, verity
- M11.8: Guest settings derived: MACs and disk serials
- M11.9: Disk serials for KubeVirt and libvirt
- M12.49: Power service: kept profile at boot
- M12.50: Power service in every image
- M12.52: Declared UPS shuts the machine down via NUT
- M12.64: Project's location: lookup provider, site positions, rooms
- M15.71: Kernel modules and firmware readers
- M16.5: Hardware changes held and reported
- M17.3: Hardware inventory from the kernel
- M17.4: Fleet core: devices, groups, targets
- M17.13: Hardware degradation recognised across the fleet
- M17.21: BMC followed by the plane over Redfish
- M17.35: Energy: RAPL, BMC power, advice
- M17.39: Asset attributes and lifecycle
- M19.4: The `storage` module on ZFS
- M19.5: Pools created at first start; early key
- M19.16: Disk inventory per machine
- M19.17: Pool plan: layout tables, fault domains, boot set
- M19.18: Any pool layout created (RAIDZ, dRAID, special, spares)
- M19.21: ARC memory budget
- M19.30: Boot set: number of boot disks per machine
- M19.31: Disk layout by role
- M19.37: `atomos pool move`/`adopt` with vault rewrap
- M19.38: `atomos machine replace` with disks carried
- M19.39: `atomos disk retire`: sanitize and purge log
- M21.37: Machine mobility derived (stationary or mobile)
- M21.38: Cards with fixed VLAN offload
- M22.177, M22.182: Memory shares for desktop sessions
- M23.12: Placement engine and adaptive scheme table

## 7 -- Storage and data at rest

- M19.7: PostgreSQL/CloudNativePG datasets on ZFS
- M19.10: Risk analysis for pools
- M19.15: One state model: kept, rebuilt, in-memory state places
- M19.17: Pool plan: layout tables, fault domains, boot set
- M19.18: Any pool layout created (RAIDZ, dRAID, special, spares)
- M19.19: Storage schema: `survives`, `file_cache`, no dedup
- M19.20: Pool and dataset properties, headroom reservation
- M19.21: ARC memory budget
- M19.24: Pool feature upgrades by compatibility epoch
- M19.31: Disk layout by role
- M19.34: Encryption everywhere for pools
- M19.45: Early-state gaps closed (random seed, credential key)
- M23.6: S3 storage service on each server's pool
- M23.8: S3 per-blob compression and encryption

## 8 -- Network topology

- M4.22: WireGuard preshared key per peer pair
- M4.28: Wi-Fi SAE only, H2E, PMF required
- M4.29: PPPoE weak methods refused, PAP only acknowledged
- M4.55: Flood and spoofing defence: SYN proxy, bogons, reverse path
- M5.5: Router pair: VRRP virtual address, Kea HA failover
- M5.6: Bonding; multi-WAN priorities, failover, failback
- M5.8: Site links follow the uplinks and VIP
- M5.21: Network roles; management reach only over management network
- M5.28: Bufferbloat: fq_codel or CAKE autorate per uplink
- M5.31: Dead-uplink detection by differential probe
- M5.42: atomos as a switch: VLAN-aware bridges
- M5.43: RSTP by mstpd with BPDU/root/TC guards
- M5.44: Port census: MACs per port, flapping, LLDP neighbours
- M5.48: MAC limit per port, storm control
- M5.60: Policy routing: route via a chosen uplink
- M5.63: Customer's mandatory proxy via CONNECT
- M5.71: Isolation on atomos switches
- M5.104: Pod network encrypted between nodes
- M5.123: MACsec on every atomos-to-atomos link
- M5.131: IPv4 only inside and outside
- M17.24: Absence through topology
- M18.39: Foreign devices' WireGuard peers from the directory
- M21.1: Typed network plan per machine
- M21.9: PPPoE/PPP client, CHAP default
- M21.10: Ways out: multi-WAN, probes, policy routing, WireGuard
- M21.11: VRRPv3 router pair
- M21.12: Wi-Fi Personal client (SAE, PMF, MAC policy)
- M21.30: Laptop hotspot -- not in 1.0 (decision 0433)
- M21.33: Scheduled PPPoE session renewal
- M21.39: Minimal LLDP towards project machines

## 9 -- Networks, addressing, names, time

- M3.11: Domain required wherever networks are served
- M3.26: A network's internet: none, outbound or exposed
- M3.37: The domain rule: names, CA constraints, SPIFFE trust domain
- M3.55: Upstream DNS over TLS; plain DNS an acknowledged deviation
- M4.28: Wi-Fi SAE only, H2E, PMF required
- M5.3: Traefik ingress, cert-manager, ACME issuers, CAA check
- M5.4: Kea DHCP and Unbound DNS per network
- M5.5: Router pair: VRRP virtual address, Kea HA failover
- M5.7: Time: several sources, PTP-KVM in VMs (chrony, replaced)
- M5.21: Network roles; management reach only over management network
- M5.25: One time across sites: UTC inside, local display
- M5.32: DynDNS name follows the active uplink
- M5.45: DHCP snooping, ARP check, RA/DHCPv6 guard
- M5.46: IGMPv3 multicast querier per VLAN
- M5.61: DNS bypass closed: port 53 redirect, DoT refused, canaries
- M5.68: atomos-reflect: mDNS/SSDP reflected along firewall routes
- M5.72: Port roles by 802.1X identity, admission default certificate
- M5.73: RADIUS policy and attribute contract
- M5.92: Workload ingress: routes, TLS options, headers, limits
- M5.111: DKIM signing and SPF/DMARC alignment checks
- M5.125: Guest network bundle (for: guests)
- M5.130: Customer proxy announced by PAC and DHCP option 252
- M5.131: IPv4 only inside and outside
- M5.132: DNS over TLS from clients to router
- M5.133: ntpd-rs with NTS replaces chrony
- M5.158: Image date as clock floor
- M5.166: Network service hardening claims (Unbound, Kea, mstpd)
- M7.41: Clock resilience
- M7.42: 802.1X admission while RADIUS unreachable
- M11.8: Guest settings derived: MACs and disk serials
- M17.20: Network sightings as presence evidence
- M18.5: `atomos-acme` with device-attest-01
- M18.16: RADIUS with EAP-TLS
- M18.31: Device certificates for LAN, Wi-Fi and VPN
- M18.33: Foreign device's fixed address
- M18.36: The enrolment network
- M18.47: Network membership as runtime acts
- M21.1: Typed network plan per machine
- M21.8: DHCPv4 client and per-network privacy
- M21.13: Enterprise and wired 802.1X supplicant
- M21.14: Connectivity check and captive portals
- M21.21: Kea lease reader feeding clients map and lease zone
- M21.22: Stream adapters: dyndns, time, reflector
- M21.28: IPv6 client engines on foreign networks
- M21.37: Machine mobility derived (stationary or mobile)
- M23.18: S3 exposure modes through Traefik

## 10 -- Protection matrix

- M3.47: Cross-network opening narrowed to machine address and port
- M4.7: Derived penetration test per protection-matrix cell
- M5.13: NetworkPolicies from the firewall; Multus
- M5.67: Client isolation on the provider by default
- M5.69: Protection matrix per network and flow class
- M5.71: Isolation on atomos switches
- M5.74: Runtime findings: foreign switch, devices per port, leaks
- M5.96: uses: declared workload-to-workload dependencies
- M5.128: Internal decoy address per network, on by default
- M5.149: Every database connection through pooler, enforced
- M5.162: Service profiles: AirPlay, Cast, Sonos across networks
- M21.24: Proof before the version: V1-V5 network properties
- M21.29: Firewall covers IPv6 on roaming machines

## 11 -- Firewall: zones and conduits

- M3.22: Native services: package, command, ports, reach, devices, data
- M3.26: A network's internet: none, outbound or exposed
- M3.28: Services the internet reaches, warned where out of place
- M3.47: Cross-network opening narrowed to machine address and port
- M4.23: TLS by direction (1.3 provided, 1.2 by declared exception)
- M4.55: Flood and spoofing defence: SYN proxy, bogons, reverse path
- M5.13: NetworkPolicies from the firewall; Multus
- M5.21: Network roles; management reach only over management network
- M5.45: DHCP snooping, ARP check, RA/DHCPv6 guard
- M5.48: MAC limit per port, storm control
- M5.49: XDP ingress: early drops, DHCP rate per MAC, storm control
- M5.50: XDP SYN cookies where synproxy saturates
- M5.53: DNS threat protection via RPZ feeds
- M5.54: Category filtering DNS and IP (ads, adult, gambling)
- M5.55: IP reputation sets and country narrowing
- M5.56: ASN reputation option (IPinfo Lite)
- M5.58: Suricata IDS on forwarding machines, graduated response
- M5.61: DNS bypass closed: port 53 redirect, DoT refused, canaries
- M5.64: Network rate and connection ceilings
- M5.67: Client isolation on the provider by default
- M5.70: Suricata engines per network (multi-tenant)
- M5.77: ET Open rules via atomos-feeds
- M5.78: Suricata responder: graduated quarantine policy
- M5.79: Suricata datasets: threat names on SNI, DNS, host
- M5.92: Workload ingress: routes, TLS options, headers, limits
- M5.124: Egress default with denylist, drops logged
- M5.125: Guest network bundle (for: guests)
- M5.126: Time windows on routes
- M5.127: Containment engine: freeze and fence, never shut down
- M5.128: Internal decoy address per network, on by default
- M5.129: Port scans counted and shown, never banned
- M5.143: Pooler public listener outside the cluster
- M5.162: Service profiles: AirPlay, Cast, Sonos across networks
- M7.17: Threat feeds and country narrowing in dashboards
- M9.5: Machines fetch or receive pushes; receiver mTLS
- M9.22: With a Management Server, machines listen on nothing
- M12.80: Chromium's Google destinations measured and documented
- M17.2: `atomos-node` on every device, outbound only
- M17.16: Egress rules per cgroup
- M18.38: Revocation pushed at once
- M21.19: `atomos-firewall`, kernel owner of the ruleset
- M21.20: XDP attach and readiness units
- M21.24: Proof before the version: V1-V5 network properties
- M21.29: Firewall covers IPv6 on roaming machines
- M21.38: Cards with fixed VLAN offload
- M21.40: Peripheral P4: new network adapter is foreign
- M22.22, M22.95, M22.96, M22.130, M22.131, M22.141: Scan service (eSCL, IPP-USB)
- M23.7: S3 gateway as sidecar
- M23.18: S3 exposure modes through Traefik

## 12 -- Services, applications, dependencies

- M0.67: Database Access Standard: roles, certificate-only access, pooler
- M3.15: Bounded service areas
- M3.22: Native services: package, command, ports, reach, devices, data
- M3.60: Modules declare dependencies; closure pulled in
- M3.107: Dependency model engine: relations, cycles, minimal cut sets
- M3.125: Project dependency model with layers and "why present"
- M4.103: Every systemd unit through one builder; exposure scores
- M5.1: k3s with embedded etcd, one or three+ servers
- M5.3: Traefik ingress, cert-manager, ACME issuers, CAA check
- M5.9: CloudNativePG database clusters per service
- M5.12: Spread and disruption budgets derived
- M5.29: atomos-db: database and role per service, pooler
- M5.35: Foreign images pinned by digest, signatures checked
- M5.36: etcd encryption at rest via KMS v2 from vault
- M5.37: Vault secrets projected as Kubernetes secret files
- M5.65: No PostgreSQL server outside k3s, claimed
- M5.84: Workload database self-service: roles, schema, extensions
- M5.85: Reviewed PostgreSQL extension list
- M5.87: Workload core and stateful entries, derived wiring
- M5.88: Workload confinement: Pod Security restricted, default-deny
- M5.89: Bindings and secret files projected into containers
- M5.90: Ambassador for images without client certificates
- M5.91: Database entries: majors, connection limits, migrations
- M5.92: Workload ingress: routes, TLS options, headers, limits
- M5.94: OIDC login required for people-facing workloads
- M5.95: forward_auth login with header stripping
- M5.96: uses: declared workload-to-workload dependencies
- M5.101: Valkey key-value stores with Sentinel failover
- M5.105: Workload rollouts, rollback, jobs, resource sums
- M5.106: Outside-system database access and people's certificates
- M5.109: Mail relay core: submission, API, per-app senders
- M5.110: Relay delivery to smarthosts, TLS enforced
- M5.112: Bounces and suppression lists per application
- M5.117: Runtime-data rule: no persistent state unless acknowledged
- M5.139: Pooler program per node with management API
- M5.143: Pooler public listener outside the cluster
- M5.144: Reads from replicas declared per app
- M5.149: Every database connection through pooler, enforced
- M5.160: Host-or-k3s placement of every service
- M5.200: The image store at every site with k3s
- M5.203: Admission by digest at the API
- M5.204: Image verification at container creation, fail-closed
- M5.205: The Management Plane's images in the system slot
- M5.233: The ingress's certificates: checked before served, no OCSP
- M6.9: Identity on PostgreSQL in its own cluster
- M6.24: Identity container image built and hardened by atomos
- M9.14: atomos CLI on a machine as a YAML switch
- M9.23: Management Plane's parts and its host-to-cluster interface
- M9.61: Consumers stay lean; push receiver only on named networks
- M10.29: Ownership, dependency graph, consistency groups
- M11.1: KubeVirt in k3s
- M11.2: atomos guests as machines of the project
- M11.19: VM acknowledged volume as host zvol
- M12.2: atomos print service, IPPS only
- M12.50: Power service in every image
- M13.2: wasmtime host with hash-pinned modules
- M13.3: Module SDK: schema and doc generation
- M15.27: Container images on atomos's own base layer in the same build
- M15.132: atomos's own base layer, shared by every service image
- M16.18: Foreign image's update strategy
- M17.14: `atomos-node` as unprivileged agent
- M19.7: PostgreSQL/CloudNativePG datasets on ZFS
- M19.29: atomos CSI driver, storage classes local/replicated
- M23.3: S3 protocol hardening and SVID admission
- M23.4: S3 metadata in PostgreSQL
- M23.5: S3 semantics and refused features
- M23.6: S3 storage service on each server's pool
- M23.7: S3 gateway as sidecar

## 13 -- Identity, access and rights

- M0.67: Database Access Standard: roles, certificate-only access, pooler
- M3.34: Roles and what refers to them, checked at build
- M3.35: Service accounts; administrators with keys; SSH key files
- M3.36: run0 with polkit rules generated from roles
- M3.38: External interfaces declared, off without declaration, audited
- M3.113: Operational findings shown and signed; recovery key confirmed
- M4.19: Administrator seed file (signing, HPKE, SSH keys)
- M4.20: Admissions, recoveries, rotations, ledger signed by composite
- M4.24: SSH and backup client algorithm lists
- M4.54: sshd host key held by agent, TPM-sealed when no vault
- M4.56: Velocity brake: rate limits, four eyes, signed ledger
- M4.66: Administrator seed sealed to admin computer's TPM
- M5.3a: Client certificates per site through Traefik
- M5.72: Port roles by 802.1X identity, admission default certificate
- M5.73: RADIUS policy and attribute contract
- M5.93: Workload identity: SPIFFE SVIDs from per-node issuer
- M5.94: OIDC login required for people-facing workloads
- M5.95: forward_auth login with header stripping
- M5.100: Teams: workload-scoped telemetry access
- M5.106: Outside-system database access and people's certificates
- M5.140: Pooler identity: per-role certificates, pg_hba poolers only
- M6.10: Identity owns persons, groups, devices, assignments; role catalogue
- M6.11: Devices as directory objects with compliance status
- M6.12: OAuth2/OIDC: device flow, private_key_jwt, DPoP, PAR
- M6.13: Conditional access: compliant device required
- M6.14: Unix client: desktop SSO login, TPM keys, offline cache
- M6.15: Forward auth for Traefik; OIDC for Grafana and k3s API
- M6.17: Delegated administration per site, access reviews
- M6.18: SCIM 2.0 provisioning with mass-change brake
- M6.20: Directory-driven remote access enforcement, offline bound
- M6.25: Administrators linked to persons; externals with sponsor and end
- M6.26: Invitations by link/QR or relay mail
- M6.28: One password policy (NIST 800-63B-4), blocklist, throttle
- M6.30: Have I Been Pwned compromised-password list
- M8.14: Enrolment by personal key, EK pinned, SB required
- M8.38: Device owner person chosen at installation
- M9.17: Management API with scopes and session certificates
- M9.43: Statements, vault, device directory, incidents as ledger entries
- M9.69: Administrator revocation reaching older images (list epoch)
- M10.32: Restore account's limited ZFS rights
- M10.34: Identity's reconciler after a rollback
- M10.36: Authoritative release and brake class `restores`
- M12.5: First runtime-data kinds outside Identity
- M14.3: Runtime data at a ledger checkpoint, observed verdicts
- M17.15: Management Server commands as fixed systemd triggers
- M17.32: Action catalogue of signed acts
- M17.33: Shell relay into non-listening devices
- M17.34: Lost mode
- M17.37: Fleet API complete with scopes
- M18.8: The approval list
- M18.11: The SSH CA
- M18.14: External clients
- M18.21: Emergency access without emergency accounts
- M18.22: Administrators' accounts on devices
- M18.23: Joining and leaving
- M18.24: Administrators' personal keys
- M18.26: Two planes with no connection
- M18.28: The one recovery key
- M18.39: Foreign devices' WireGuard peers from the directory
- M18.43: Administrators' rights
- M18.47: Network membership as runtime acts
- M21.31, M22.77: Desktop's network interface and user network profiles
- M22.13: Polkit agent, screenshot/recording UI, on-screen keyboard
- M22.16: Login daemon, PAM, password policy

## 14 -- User endpoints and workplaces

- M3.77: Patent-pool codecs only under the consent
- M4.90: UDF mounted read-only only
- M4.98: Peripheral admission service (authorized_default=0)
- M4.99: DMA protection: Thunderbolt policy, IOMMU, pre-boot DMA
- M6.11: Devices as directory objects with compliance status
- M6.13: Conditional access: compliant device required
- M6.14: Unix client: desktop SSO login, TPM keys, offline cache
- M6.27: Person's data encrypted, opened at login, escrowed
- M6.28: One password policy (NIST 800-63B-4), blocklist, throttle
- M6.29: Password policy wired into console, polkit, greeter
- M8.38: Device owner person chosen at installation
- M9.65: Updates on PIN machines staged until a person restarts
- M12.1: The atomos Desktop module
- M12.2: atomos print service, IPPS only
- M12.3: Chromium module, JIT measured
- M12.4: atomos Secret Service provider
- M12.6: Kiosk command checked at build
- M12.7: Desktop foundation and licence boundary
- M12.8: Clocks app
- M12.9: Desktop compositor foundation
- M12.10: Archive Manager app
- M12.11: Compositor input: logind, VT switching, Ctrl+Alt+Delete
- M12.12: Sound Recorder app
- M12.13: Text Editor app
- M12.24: Desktop sandbox-helper mechanism
- M12.26: Sandboxed archive reader
- M12.35: RTC wake broker with CAP_WAKE_ALARM
- M12.38: Write an image to a drive, in Files
- M12.42: Burn CD/DVD/Blu-ray, in Files
- M12.43: Bootable stick from a Windows ISO
- M12.51: Power profiles in the desktop
- M12.63: Location service `atomos-location`
- M12.65: Location service in desktop images
- M12.67: Portal Location: consent precise/approximate/deny
- M17.40: Self-service on the device: notices, postponement
- M19.9: Laptops: suspend-then-power-off, no hibernation
- M21.12: Wi-Fi Personal client (SAE, PMF, MAC policy)
- M21.28: IPv6 client engines on foreign networks
- M21.30: Laptop hotspot -- not in 1.0 (decision 0433)
- M21.31, M22.77: Desktop's network interface and user network profiles
- M21.40: Peripheral P4: new network adapter is foreign
- M22.3, M22.157: App confinement and app network by declaration
- M22.10, M22.81, M22.82, M22.83: Screen capture, screen cast, privileged compositor interfaces
- M22.11, M22.109: Lock screen and its guarantees
- M22.13: Polkit agent, screenshot/recording UI, on-screen keyboard
- M22.14, M22.88, M22.89, M22.90, M22.151: Input methods and compose key
- M22.15: Kiosk mode
- M22.16: Login daemon, PAM, password policy
- M22.17: Greeter (login screen)
- M22.19, M22.71, M22.72: Settings daemon: idle, lock, location, power saver
- M22.20, M22.169: Bluetooth on laptops and its pairing policy
- M22.21, M22.84, M22.85, M22.86, M22.100, M22.146, M22.147: Media stack, codec consent, plugin allow-lists
- M22.22, M22.95, M22.96, M22.130, M22.131, M22.141: Scan service (eSCL, IPP-USB)
- M22.97: Plain eSCL / TLS 1.2 scanner exception
- M22.123, M22.164: Removable media: UDF and sticks
- M22.92, M22.93: Camera access and in-use indicator
- M22.46-M22.52, M22.54, M22.55: Central search: names and content index
- M22.53: Exchange-rate fetch from the ECB
- M22.73: Power-off at critical battery
- M22.161: Clipboard history
- M22.163: Peripheral P2: input provenance
- M22.35-M22.39, M22.41: atomos D-Bus broker replaces dbus-daemon
- M22.42-M22.45, M22.98, M22.99, M22.107: atomos portal front end and portals
- M22.5-M22.9, M22.12, M22.94, M22.133, M22.155: atomos Desktop compositor and shell components
- M22.18, M22.23-M22.30, M22.57-M22.60, M22.75, M22.76, M22.78, M22.91, M22.112-M22.122, M22.124, M22.126-M22.129, M22.134-M22.140, M22.142-M22.145, M22.148, M22.154, M22.159, M22.160, M22.162, M22.167, M22.179: apps of the atomos Desktop (Settings, Files, Console, viewers, scanner, camera, weather, monitor, editor)

## 15 -- Cryptography: policy, keys and certificates

- M2.9: Signed atomos release artefacts with SBOM and SLSA provenance
- M2.12: Release keys as composite ML-DSA-87 with ECDSA P-384
- M2.13: Release root generated offline in a ceremony
- M3.5: Keys the build derives; `vault rotate` makes them anew
- M3.37: The domain rule: names, CA constraints, SPIFFE trust domain
- M4.12: Post-quantum hybrid key exchange on every TLS connection
- M4.14: One cryptography policy module (allowlist table)
- M4.15: Declared cryptographic exceptions with review dates
- M4.16: Composite signature ML-DSA-87 + ECDSA P-384 (RFC 10073)
- M4.19: Administrator seed file (signing, HPKE, SSH keys)
- M4.22: WireGuard preshared key per peer pair
- M4.23: TLS by direction (1.3 provided, 1.2 by declared exception)
- M4.24: SSH and backup client algorithm lists
- M4.25: System-wide OpenSSL and GnuTLS configuration rendered
- M4.26: Secure Boot RSA-4096/3072 key sets, enrolment record
- M4.27: PCR policy key rotated per update, per signer
- M4.31: Internal CA, P-384, root ending 2035-12-31
- M4.36: No snakeoil certificate in any image
- M4.41: Signed update manifest: rising version, expiry, revocation
- M4.57: Classical-crypto history closed by vault rotation
- M4.59: One CA per project: offline root, TPM-born issuers
- M4.62: Key register: one row per key kind
- M4.63: Rotation paths for roots (machine key, CA root, k3s)
- M4.66: Administrator seed sealed to admin computer's TPM
- M5.3: Traefik ingress, cert-manager, ACME issuers, CAA check
- M5.3a: Client certificates per site through Traefik
- M5.93: Workload identity: SPIFFE SVIDs from per-node issuer
- M5.104: Pod network encrypted between nodes
- M5.110: Relay delivery to smarthosts, TLS enforced
- M5.111: DKIM signing and SPF/DMARC alignment checks
- M5.123: MACsec on every atomos-to-atomos link
- M5.132: DNS over TLS from clients to router
- M5.133: ntpd-rs with NTS replaces chrony
- M5.140: Pooler identity: per-role certificates, pg_hba poolers only
- M5.233: The ingress's certificates: checked before served, no OCSP
- M8.5: Secure Boot keys, systemd-boot, own key enrolment
- M8.10: db certificate on every ESP with enrolment instructions
- M9.6: Transparency log; inclusion proofs; key rollover
- M9.11: Automatic rotation of certificates, keys, passwords
- M9.25: Management Server key custody, TPM-born, certified by Secure Boot CA
- M9.33: Log engine for transparency log and ledger
- M9.67: Plane's own signer: Secure Boot CA per key set
- M11.18: VM instance identity at start, no durable state
- M18.2: Root vault, CA ceremonies, recovery key
- M18.3: `atomos-pki`: profiles, name constraints, SPIFFE
- M18.5: `atomos-acme` with device-attest-01
- M18.6: `atomos-ledger`: checkpoints signed and countersigned
- M18.7: atomos CA host service
- M18.10: Certificate renewal on the device
- M18.11: The SSH CA
- M18.12: Host service certificates
- M18.13: cert-manager through atomos's external issuer, approval by derivation
- M18.14: External clients
- M18.15: Revocation and CA rollover
- M18.24: Administrators' personal keys
- M18.27: Devices verify an image's signature
- M18.28: The one recovery key
- M18.29: Administrators' keys expire
- M18.30: The scoped machine key
- M18.31: Device certificates for LAN, Wi-Fi and VPN
- M18.32: Device key born in the TPM
- M18.38: Revocation pushed at once
- M18.44: SSH host certificates signed by the project
- M18.48: Per-device SSH host certificates for class images
- M19.2: ZFS module recipe, signed module
- M20.5: Every project has Secure Boot keys
- M21.13: Enterprise and wired 802.1X supplicant
- M22.22, M22.95, M22.96, M22.130, M22.131, M22.141: Scan service (eSCL, IPP-USB)
- M23.3: S3 protocol hardening and SVID admission

## 16 -- Vault (never a secret)

- M3.5: Keys the build derives; `vault rotate` makes them anew
- M4.18: Vault recipients on HPKE MLKEM1024-P384
- M4.46: Journals sealed with Forward Secure Sealing
- M4.48: Rebuild after break-in: secret inventory and order
- M4.57: Classical-crypto history closed by vault rotation
- M4.58: No second vault: keys moved into vault compartments
- M4.64: TPM owner and lockout authorizations set and escrowed
- M5.30: Primary site promotion by majority; restore-key parts
- M5.36: etcd encryption at rest via KMS v2 from vault
- M5.37: Vault secrets projected as Kubernetes secret files
- M5.89: Bindings and secret files projected into containers
- M6.27: Person's data encrypted, opened at login, escrowed
- M7.34: Vault not opening: verified image runs without secrets
- M8.4: TPM-sealed vault; ZFS pools encrypted by default
- M8.18: Installer core library; early key double-wrapped under vault
- M8.21: Physical access levels and TPM+PIN unlock
- M8.30: Setup seals the vault at installation
- M8.39: Machine keys sealed without passphrase KDF
- M9.11: Automatic rotation of certificates, keys, passwords
- M9.43: Statements, vault, device directory, incidents as ledger entries
- M10.15: Encryption layer for database archives before the hub
- M10.16: Backup and vault keys escrowed at enrolment
- M10.26: Vault hub with its own administrator set
- M11.11: Host prepares guests: variable store, swtpm, sealed vault
- M12.4: atomos Secret Service provider
- M17.21: BMC followed by the plane over Redfish
- M18.2: Root vault, CA ceremonies, recovery key
- M18.25: Vault encrypted per administrator
- M19.4: The `storage` module on ZFS
- M19.5: Pools created at first start; early key
- M19.29: atomos CSI driver, storage classes local/replicated
- M19.34: Encryption everywhere for pools
- M19.37: `atomos pool move`/`adopt` with vault rewrap
- M19.38: `atomos machine replace` with disks carried
- M19.40: `atomos pool reencrypt` for a compromised key
- M20.4: Vault opened by the TPM alone
- M21.25: Keyring answers per-network secrets
- M23.8: S3 per-blob compression and encryption

## 17 -- Platform integrity

- M2.7: Build from a record: lock list and archive state
- M2.8: Reproducibility in full: second build compared byte for byte
- M2.10: Reproducibility across two independent builders
- M2.14: Release signed only where an independent rebuild agrees
- M3.12: Image date from the release suite (SOURCE_DATE_EPOCH)
- M3.21: `atomos doctor` holds a machine to its image's requirements
- M4.9: AppArmor and IPE confinement graded by service class
- M4.10: Signed provenance per image (SLSA, in-toto)
- M4.26: Secure Boot RSA-4096/3072 key sets, enrolment record
- M4.27: PCR policy key rotated per update, per signer
- M4.32: dbx revocation appends delivered by updates
- M4.49: Rebuild preconditions: signed versions, bit-for-bit double build
- M4.54: sshd host key held by agent, TPM-sealed when no vault
- M4.60: Early key unsealed, pool identity verified before import
- M4.64: TPM owner and lockout authorizations set and escrowed
- M4.99: DMA protection: Thunderbolt policy, IOMMU, pre-boot DMA
- M5.158: Image date as clock floor
- M8.2: Machine binding files on ESP, tagged under vault key
- M8.4: TPM-sealed vault; ZFS pools encrypted by default
- M8.5: Secure Boot keys, systemd-boot, own key enrolment
- M8.12: Hardware floor: x86-64, UEFI, Secure Boot, TPM 2.0, 20 GB
- M8.13: Signed PCR policy per UKI, vault sealed to PCR 7/11/12
- M8.14: Enrolment by personal key, EK pinned, SB required
- M8.20: Reseal to predicted PCR 7 before db/dbx update
- M8.21: Physical access levels and TPM+PIN unlock
- M8.23: Image's own kernel command line enforced
- M8.24: atomos Setup as second UKI profile: install, reinstall, recover
- M8.30: Setup seals the vault at installation
- M8.40: Hardware record hold-and-report for unknown devices
- M9.1: A/B slots with dm-verity, automatic rollback
- M9.4: Release chain: build, test, scan, sign, publish; provenance
- M9.19: Boot assessment and TPM-anchored minimum version
- M9.36: Remote builders with keys certified at enrolment
- M9.45: Devices: checkpoint, inclusion proofs, rollback refusal
- M9.67: Plane's own signer: Secure Boot CA per key set
- M9.69: Administrator revocation reaching older images (list epoch)
- M11.3: VM target as full PC: vTPM, slots, verity
- M11.10: PCR 7 predicted per pinned firmware
- M11.11: Host prepares guests: variable store, swtpm, sealed vault
- M11.18: VM instance identity at start, no durable state
- M15.4: Provenance check against known residuals
- M15.6: Integrity after every sandbox run
- M15.16: Integrity checks while building
- M15.29: The package-free image
- M15.42: Every build in a disposable VM
- M15.68: Dynamic verification of code loads
- M17.6: Deviation from the planned state
- M17.17: The attested report
- M17.31: Running changes census
- M18.4: `atomos-tpm`: EK, Certify, Quote
- M18.9: Attestation at every renewal
- M18.27: Devices verify an image's signature
- M19.2: ZFS module recipe, signed module
- M19.15: One state model: kept, rebuilt, in-memory state places
- M19.45: Early-state gaps closed (random seed, credential key)
- M20.4: Vault opened by the TPM alone
- M20.5: Every project has Secure Boot keys

## 18 -- Hardening and attack surface

- M4.9: AppArmor and IPE confinement graded by service class
- M4.33: Randomness and memory: no dumps, no private keys in image
- M4.76: CIS Debian hardening as defaults, ComplianceAsCode-keyed claims
- M4.97: AppArmor denials fail tests; per-pod profile claimed
- M4.103: Every systemd unit through one builder; exposure scores
- M5.88: Workload confinement: Pod Security restricted, default-deny
- M5.148: Pooler confinement (unit, AppArmor, seccomp)
- M5.166: Network service hardening claims (Unbound, Kea, mstpd)
- M19.44: OpenZFS built with hardening flags
- M22.3, M22.157: App confinement and app network by declaration
- M22.35-M22.39, M22.41: atomos D-Bus broker replaces dbus-daemon

## 19 -- Build provenance and supply chain

- M9.36: Remote builders with keys certified at enrolment
- M15.4: Provenance check against known residuals
- M15.6: Integrity after every sandbox run
- M15.15: Package audit from the verified .debs
- M15.16: Integrity checks while building
- M15.24: Build sandbox as central facility, recipes from verified sources
- M15.42: Every build in a disposable VM
- M15.43: Build VM on the administrator's computer
- M15.44: Engine image built reproducibly and signed
- M15.46: Build VM claims with breakers

## 20 -- Backup and restore

- M3.9: Class images: nothing unique, identities made at boot
- M4.50: Last clean backup chosen and verified after compromise
- M5.9: CloudNativePG database clusters per service
- M5.23: Continuity model: RTO, RPO, tolerable downtime per workload
- M5.38: Continuity measured: replication lag, newest backup, site RTT
- M5.116: Replication settings and continuity table per workload
- M5.117: Runtime-data rule: no persistent state unless acknowledged
- M6.23: Identity backup via point-in-time recovery
- M7.44: Cluster procedures: etcd snapshots, cluster restore
- M9.27: Plane log following and promotion across clusters
- M9.44: Erasure, garbage collection and the backup's interplay
- M9.58: Plane restored onto new hardware; its signed move
- M10.1: Pool snapshots for backup
- M10.5: CloudNativePG continuous backup through Barman Cloud plugin
- M10.8: `backupd`, the hub's service
- M10.9: Backup plan derived from facts and levers
- M10.10: Within a site: acknowledged by two of three members
- M10.11: Copies across sites pulled from the origin device
- M10.12: Copy maintenance: thinning, legal erasure markers, legal hold
- M10.14: External S3 copy with Object Lock (compliance mode)
- M10.15: Encryption layer for database archives before the hub
- M10.17: Backup integrity: scrub, comparison, keyed check
- M10.18: Backup risk analysis and per-class/per-copy view
- M10.23: Restore test before publish
- M10.24: ZFS raw-send sender per pool
- M10.25: Direct S3 Object Lock backup without a hub
- M10.26: Vault hub with its own administrator set
- M10.27: Away devices pulled over WireGuard; not-reached warning
- M10.28: Seven state kinds tagged on every dataset
- M10.29: Ownership, dependency graph, consistency groups
- M10.31: Per-service restore executor from any copy
- M10.32: Restore account's limited ZFS rights
- M10.33: Security ratchet after a rollback
- M10.34: Identity's reconciler after a rollback
- M10.35: PostgreSQL restored per service by point-in-time recovery
- M10.40: Replication of class-C volumes in the backup's programs
- M10.41: Backup concept, contingency plan, rebuild kit (decided blocks)
- M10.42: Several clusters per site; replicas never counted as copies
- M11.19: VM acknowledged volume as host zvol
- M19.4: The `storage` module on ZFS
- M19.7: PostgreSQL/CloudNativePG datasets on ZFS
- M19.29: atomos CSI driver, storage classes local/replicated
- M23.15: Backup and restore of S3 data
- M23.16: S3 asynchronous standby site

## 21 -- Updates, migrations, rollback

- M3.109: Rollout scheduling under budgets and per-site caps
- M4.2: Quarantine of upstream versions, security fast lane
- M4.41: Signed update manifest: rising version, expiry, revocation
- M5.19: Upgrade paths per bundled upstream
- M5.20: Data readable across versions, declared migrations
- M5.62: Update relay per site in k3s
- M5.91: Database entries: majors, connection limits, migrations
- M5.105: Workload rollouts, rollback, jobs, resource sums
- M5.119: Planned operations without user-visible errors
- M5.141: Pooler planned switchover
- M5.200: The image store at every site with k3s
- M5.201: Images pre-staged at every site before a wave
- M5.202: The image store's retention; the artifact store's copies backed up
- M5.205: The Management Plane's images in the system slot
- M5.206: Makers' side of a person's images: quarantine, signer, vanished source
- M7.29: Boot assessment tells hardware fault from image fault
- M7.33: Boot set: every boot disk current, ESP files generation-tagged
- M8.20: Reseal to predicted PCR 7 before db/dbx update
- M8.32: Setup gives back its boot-counting try
- M8.35: Fallback menu entry for previous loader
- M9.1: A/B slots with dm-verity, automatic rollback
- M9.5: Machines fetch or receive pushes; receiver mTLS
- M9.6: Transparency log; inclusion proofs; key rollover
- M9.9: Firmware updates via LVFS mirror, waves by model
- M9.15: CVE watch: daily SBOM check, rebuild, rollout
- M9.19: Boot assessment and TPM-anchored minimum version
- M9.20: Orchestrated update waves with representative canary and automatic halt
- M9.22: With a Management Server, machines listen on nothing
- M9.28: Artifact store for updates
- M9.45: Devices: checkpoint, inclusion proofs, rollback refusal
- M9.47: Updates across versions: signed `requires`, stepping stones, barrier builds
- M9.60: Plane survives its own update
- M9.62: Chunked updates (FastCDC, chunk index in manifest)
- M9.63: Update deadlines and maintenance windows
- M9.64: Canaries from attested inventory, halts, observation window
- M9.65: Updates on PIN machines staged until a person restarts
- M9.66: Delivery-side hardware-fit check
- M9.68: Update judged against the device's bindings
- M9.70: Update by stick alone
- M15.22: Lock list: versions, SHA-256, archive state
- M16.1: Migration rules framework
- M16.2: Project migration composed; ledger per machine
- M16.3: Every update rehearsed in simulation
- M16.6: Project status: published, held and why
- M16.8: `atomos-rollout` cluster controller
- M16.10: Version gates and finalisation
- M16.11: Background migrations
- M16.16: Device-side state classes and checkpoints
- M16.17: Mixed-version compatibility contracts
- M16.18: Foreign image's update strategy
- M17.26: Maintenance as signed acts
- M17.40: Self-service on the device: notices, postponement
- M18.30: The scoped machine key
- M19.3: ZFS release gate; last good kernel held
- M19.14: OpenZFS version pinned per atomos release
- M19.15: One state model: kept, rebuilt, in-memory state places
- M19.24: Pool feature upgrades by compatibility epoch
- M23.14: S3 growth as atomos migrations

## 22 -- Resilience, degradation, single points of failure

- M3.107: Dependency model engine: relations, cycles, minimal cut sets
- M4.95: Single power feed and switch as risk warnings
- M5.5: Router pair: VRRP virtual address, Kea HA failover
- M5.6: Bonding; multi-WAN priorities, failover, failback
- M5.8: Site links follow the uplinks and VIP
- M5.12: Spread and disruption budgets derived
- M5.14: Quorum: one or three+ servers, behaviour at quorum loss
- M5.15: UPS: NUT models, wiring, shutdown order
- M5.17: HA scenarios in atomos test: predicted vs measured
- M5.23: Continuity model: RTO, RPO, tolerable downtime per workload
- M5.24: Risk analysis per site, continuity findings with cost
- M5.30: Primary site promotion by majority; restore-key parts
- M5.31: Dead-uplink detection by differential probe
- M5.38: Continuity measured: replication lag, newest backup, site RTT
- M5.101: Valkey key-value stores with Sentinel failover
- M5.114: atomos-holder: lease fencing for class-C workloads
- M5.116: Replication settings and continuity table per workload
- M5.119: Planned operations without user-visible errors
- M5.120: Routers independent of cluster and plane
- M5.141: Pooler planned switchover
- M5.142: Pooler unplanned failover with verified replay
- M6.20: Directory-driven remote access enforcement, offline bound
- M7.12: Timer records across boots; pool room; kernel panic
- M7.20: Baselines, peer groups, exhaustion forecasts
- M7.21: Service-level objectives with burn-rate alerts
- M7.29: Boot assessment tells hardware fault from image fault
- M7.31: Crash storm never leaves a core service dead
- M7.33: Boot set: every boot disk current, ESP files generation-tagged
- M7.34: Vault not opening: verified image runs without secrets
- M7.35: Missing pool does not take DHCP down
- M7.36: Data plane protected under memory/CPU/I/O/heat pressure
- M7.39: Hangs and loops outside systemd caught
- M7.40: Static stability: credentials, names, leases outlive outages
- M7.41: Clock resilience
- M7.42: 802.1X admission while RADIUS unreachable
- M7.43: Router pair and WAN resilience
- M7.44: Cluster procedures: etcd snapshots, cluster restore
- M7.45: Degraded modes catalogue with disturbances
- M7.50: Router pair failover alarm in monitoring
- M9.26: Plane leadership by a Kubernetes Lease
- M9.27: Plane log following and promotion across clusters
- M9.30: Telemetry replicas (VictoriaMetrics, VictoriaLogs, VictoriaTraces)
- M9.60: Plane survives its own update
- M10.10: Within a site: acknowledged by two of three members
- M10.22: Standby site and its failover plan
- M10.40: Replication of class-C volumes in the backup's programs
- M11.4: VM sets, live migration, replacement on failure
- M12.52: Declared UPS shuts the machine down via NUT
- M12.68: Browser geolocation; rooms as failure domains
- M16.9: Isolation primitives and derived disruption budgets
- M17.8: Lifecycle and cluster node management
- M17.23: Ring 3: plane watched from the second site
- M19.9: Laptops: suspend-then-power-off, no hibernation
- M19.33: Boot drill through every boot disk
- M21.11: VRRPv3 router pair
- M21.33: Scheduled PPPoE session renewal
- M22.73: Power-off at critical battery
- M22.177, M22.182: Memory shares for desktop sessions
- M23.10: Erasure-coded write path
- M23.12: Placement engine and adaptive scheme table
- M23.13: S3 repair and garbage collection
- M23.16: S3 asynchronous standby site
- M23.17: S3 durability model in `validate`

## 23 -- Monitoring, logging, alerting

- M0.112: Stable MESSAGE_IDs on journal events operators rely on
- M3.127: Hardware-requirements unit and local alarm on every image
- M4.46: Journals sealed with Forward Secure Sealing
- M5.25: One time across sites: UTC inside, local display
- M5.38: Continuity measured: replication lag, newest backup, site RTT
- M5.44: Port census: MACs per port, flapping, LLDP neighbours
- M5.58: Suricata IDS on forwarding machines, graduated response
- M5.80: Suricata metrics, dashboard rows, alert rules
- M5.97: Workload telemetry OTLP receiver attributed by SVID
- M5.99: Dashboards and alerts per workload, SLOs
- M5.100: Teams: workload-scoped telemetry access
- M5.107: Traces with VictoriaTraces, tenant per workload
- M5.113: Relay audit records and metrics
- M5.129: Port scans counted and shown, never banned
- M6.16: Every Identity operation audited through the ledger
- M7.1: Telemetry agent on every host (atomos-node)
- M7.2: atomos's own metrics from its programs
- M7.3: Hardware health: SMART/NVMe, EDAC, IPMI sensors
- M7.4: Failed, crashed, restarted services; coredumps
- M7.5: Logs shipped over mTLS with per-machine certificate
- M7.6: VictoriaMetrics, VictoriaLogs, Grafana; retention classes
- M7.7: Alerts with derived thresholds, folded causes
- M7.8: External monitoring targets
- M7.11: Journal reservation survives a full pool
- M7.12: Timer records across boots; pool room; kernel panic
- M7.13: Owner's monitoring baseline panels
- M7.14: Dashboard home: state, problems, action items
- M7.15: SMART wear metric; same-batch SSDs in a mirror noted
- M7.17: Threat feeds and country narrowing in dashboards
- M7.18: Runtime catalogue of metrics and checks
- M7.20: Baselines, peer groups, exhaustion forecasts
- M7.21: Service-level objectives with burn-rate alerts
- M7.22: Log analysis: known patterns, recording rules
- M7.24: Drill-down monitoring pages incl. security page
- M7.25: Structure diagrams in Grafana, drawn by atomos-diagram
- M7.26: Cluster metrics: vmagent, CNPG, Traefik, KubeVirt panels
- M7.27: Exports of metrics, logs, findings with signed manifest
- M7.48: Live journal shipping for ephemeral VM instances
- M7.49: Crash evidence via efi_pstore into the journal
- M7.50: Router pair failover alarm in monitoring
- M7.51: Three retention classes (personal, security, aggregates)
- M7.52: Crash store per hardware (ERST on servers)
- M7.53: Flow records from connection tracking
- M9.29: Alert bundler: deduplication, grouping, escalation, daily digest
- M9.30: Telemetry replicas (VictoriaMetrics, VictoriaLogs, VictoriaTraces)
- M10.27: Away devices pulled over WireGuard; not-reached warning
- M17.13: Hardware degradation recognised across the fleet
- M17.18: Presence tracker
- M17.19: Departure and arrival classification
- M17.20: Network sightings as presence evidence
- M17.22: Rings 1 and 2 of watching the plane
- M17.23: Ring 3: plane watched from the second site
- M17.24: Absence through topology
- M17.25: Plane's alert channels: mail relay, Web Push
- M17.26: Maintenance as signed acts
- M17.27: Presence fleet pages
- M17.31: Running changes census
- M17.36: Fleet pages beyond presence
- M19.22: Pool maintenance: scrub, trim, windows
- M19.25: Runtime advice for pools
- M21.19: `atomos-firewall`, kernel owner of the ruleset
- M21.23: Explain and pseudonymised support snapshot
- M21.32: Monitoring of the network subsystem

## 24 -- Observed state at the checkpoint

- M17.6: Deviation from the planned state
- M17.17: The attested report
- M17.18: Presence tracker
- M17.31: Running changes census

## 25 -- Risk analysis, choices, acknowledged weaknesses

- M2.21: Release notes name skipped stage-3 checks
- M3.6: Three finding tiers, acknowledgements with reasons
- M3.52: One taxonomy of findings
- M3.54: Every choice written; recommendations replace fallbacks
- M3.113: Operational findings shown and signed; recovery key confirmed
- M3.120: Mount holding a person's home counted as data
- M4.6: Risk in context, OpenVEX acknowledgements, CycloneDX VEX export
- M4.15: Declared cryptographic exceptions with review dates
- M4.29: PPPoE weak methods refused, PAP only acknowledged
- M4.82: One software-advisory step over finished image
- M4.83: Proportionate risk analysis: one finding per root cause
- M4.95: Single power feed and switch as risk warnings
- M5.16: Risk score per machine with reasons
- M5.24: Risk analysis per site, continuity findings with cost
- M5.69: Protection matrix per network and flow class
- M5.74: Runtime findings: foreign switch, devices per port, leaks
- M9.31: Build capacity reserves; physical security of plane machines
- M9.56: Project kind (managed/image) and plane indivisibility
- M10.18: Backup risk analysis and per-class/per-copy view
- M10.33: Security ratchet after a rollback
- M15.67: Static checks of every artefact before packing
- M19.3: ZFS release gate; last good kernel held
- M19.10: Risk analysis for pools
- M19.19: Storage schema: `survives`, `file_cache`, no dedup
- M19.25: Runtime advice for pools
- M19.30: Boot set: number of boot disks per machine
- M19.32: Setup's storage dialogue at installation
- M19.34: Encryption everywhere for pools
- M21.9: PPPoE/PPP client, CHAP default
- M21.11: VRRPv3 router pair
- M22.20, M22.169: Bluetooth on laptops and its pairing policy
- M22.21, M22.84, M22.85, M22.86, M22.100, M22.146, M22.147: Media stack, codec consent, plugin allow-lists
- M22.97: Plain eSCL / TLS 1.2 scanner exception
- M23.17: S3 durability model in `validate`
- M23.18: S3 exposure modes through Traefik

## 26 -- Compliance mappings

- M4.8: Continuous compliance mapping (ISO 27001, IEC 62443, NIS2, Grundschutz++)
- M4.43: Incidents block: regimes, NIS2 entity, contacts, readiness
- M4.51: Incident reports from events (NIS2, CRA, GDPR, STIX)
- M4.76: CIS Debian hardening as defaults, ComplianceAsCode-keyed claims
- M14.26: Audit evidence package, OSCAL system security plan
- M14.30: Compliance mappings as tested data
- M17.10: Reports from devices: audit, CRA, vulnerabilities
- M17.30: Compliance as claims for the fleet

## 27 -- Data protection

- M3.120: Mount holding a person's home counted as data
- M5.54: Category filtering DNS and IP (ads, adult, gambling)
- M5.112: Bounces and suppression lists per application
- M5.113: Relay audit records and metrics
- M6.21: Ledger personal data: pseudonyms, crypto-shredding, retention
- M6.27: Person's data encrypted, opened at login, escrowed
- M7.5: Logs shipped over mTLS with per-machine certificate
- M7.51: Three retention classes (personal, security, aggregates)
- M7.53: Flow records from connection tracking
- M8.25: Wipe: console or signed remote act, erasure certificate
- M9.44: Erasure, garbage collection and the backup's interplay
- M10.12: Copy maintenance: thinning, legal erasure markers, legal hold
- M12.63: Location service `atomos-location`
- M12.64: Project's location: lookup provider, site positions, rooms
- M12.65: Location service in desktop images
- M12.66: Wireless sightings for a precise grant
- M12.67: Portal Location: consent precise/approximate/deny
- M12.80: Chromium's Google destinations measured and documented
- M19.39: `atomos disk retire`: sanitize and purge log
- M21.8: DHCPv4 client and per-network privacy
- M21.14: Connectivity check and captive portals
- M21.23: Explain and pseudonymised support snapshot
- M22.10, M22.81, M22.82, M22.83: Screen capture, screen cast, privileged compositor interfaces
- M22.19, M22.71, M22.72: Settings daemon: idle, lock, location, power saver
- M22.92, M22.93: Camera access and in-use indicator
- M22.46-M22.52, M22.54, M22.55: Central search: names and content index
- M22.56, M22.61, M22.176: Forecast service (MET Norway) and per-person cache
- M22.161: Clipboard history
- M22.42-M22.45, M22.98, M22.99, M22.107: atomos portal front end and portals

## 28 -- Software inventory, SBOM, vulnerabilities

- M0.34: Vulnerability scan after every build, findings in its summary
- M2.6: CycloneDX 1.7 bill of materials for image and package
- M2.7: Build from a record: lock list and archive state
- M2.9: Signed atomos release artefacts with SBOM and SLSA provenance
- M2.11: Every program names its exact version and commit
- M4.1: Supply-chain policy: pins, signatures, trust roots
- M4.3: `atomos scan`: CVEs with KEV and EPSS
- M4.6: Risk in context, OpenVEX acknowledgements, CycloneDX VEX export
- M4.10: Signed provenance per image (SLSA, in-toto)
- M4.35: OpenPGP RSA floor, pins by SHA-256, revocation honoured
- M4.74: Live OSV feed judged by content age
- M4.75: SBOM to BSI TR-03183-2 v2.1.0
- M4.82: One software-advisory step over finished image
- M4.102: SBOM describes finished image incl. atomos programs and crates
- M4.117: OSV crates.io advisories in the scan
- M4.199: The inventory of a container image for the advisory step
- M5.35: Foreign images pinned by digest, signatures checked
- M5.77: ET Open rules via atomos-feeds
- M5.85: Reviewed PostgreSQL extension list
- M5.200: The image store at every site with k3s
- M5.206: Makers' side of a person's images: quarantine, signer, vanished source
- M6.24: Identity container image built and hardened by atomos
- M9.15: CVE watch: daily SBOM check, rebuild, rollout
- M12.8: Clocks app
- M12.10: Archive Manager app
- M12.12: Sound Recorder app
- M12.13: Text Editor app
- M12.27: RAR reader adopted as atomos's own
- M12.28: lz4 linked to Debian's liblz4
- M13.2: wasmtime host with hash-pinned modules
- M15.15: Package audit from the verified .debs
- M15.22: Lock list: versions, SHA-256, archive state
- M15.24: Build sandbox as central facility, recipes from verified sources
- M15.25: .deb writer; bill of materials with pedigree and formulation
- M15.27: Container images on atomos's own base layer in the same build
- M15.29: The package-free image
- M15.44: Engine image built reproducibly and signed
- M15.58: The project's Debian mirror
- M15.60: Composition record and vocabulary
- M15.61: Resolver on the graph: why and why-not
- M15.64: Own programs and recipes as packages
- M15.69: Bill of materials from the graph, CycloneDX
- M17.10: Reports from devices: audit, CRA, vulnerabilities
- M17.28: The image's dossier and the join
- M17.29: Vulnerability verdict in three numbers
- M19.14: OpenZFS version pinned per atomos release
- M19.44: OpenZFS built with hardening flags
- M21.27: The switch: NetworkManager, pppd, keepalived removed
- M22.35-M22.39, M22.41: atomos D-Bus broker replaces dbus-daemon

## 29 -- Licences and notices

- M3.51: Firmware and drivers derived from the configuration
- M3.76: One consent for everything proprietary
- M3.77: Patent-pool codecs only under the consent
- M5.55: IP reputation sets and country narrowing
- M5.56: ASN reputation option (IPinfo Lite)
- M6.30: Have I Been Pwned compromised-password list
- M12.7: Desktop foundation and licence boundary
- M12.27: RAR reader adopted as atomos's own
- M12.81: GPLv3 section 6 stated on desktop module
- M22.21, M22.84, M22.85, M22.86, M22.100, M22.146, M22.147: Media stack, codec consent, plugin allow-lists
- M22.56, M22.61, M22.176: Forecast service (MET Norway) and per-person cache

## 30 -- Test evidence

- M0.30: Coverage of each image's configuration by claims and breakers
- M0.128: Test strategy: requirements, techniques, oracles, integrity levels
- M0.129: Requirement specification with stable `REQ-` ids per area
- M2.21: Release notes name skipped stage-3 checks
- M3.16: Project test kinds: trunks, scanner, own assertions, permutations
- M3.122: Test report names CAs the test layer trusted
- M3.151: Files a project test places before it asks
- M3.175: Delay and loss as disturbances of the test world
- M3.187: Delay and loss on a WLAN's air
- M3.302: A person's test suite as a workload of the test world
- M4.7: Derived penetration test per protection-matrix cell
- M4.33: Randomness and memory: no dumps, no private keys in image
- M4.36: No snakeoil certificate in any image
- M4.39: Remaining cryptography standard claims with breakers
- M4.97: AppArmor denials fail tests; per-pod profile claimed
- M5.17: HA scenarios in atomos test: predicted vs measured
- M5.65: No PostgreSQL server outside k3s, claimed
- M5.207: The image store's stage-3 claims on two sites
- M6.29: Password policy wired into console, polkit, greeter
- M7.45: Degraded modes catalogue with disturbances
- M9.61: Consumers stay lean; push receiver only on named networks
- M10.23: Restore test before publish
- M10.38: The restore claims suite (fault injection in simulation)
- M12.68: Browser geolocation; rooms as failure domains
- M15.46: Build VM claims with breakers
- M15.67: Static checks of every artefact before packing
- M15.68: Dynamic verification of code loads
- M16.3: Every update rehearsed in simulation
- M19.33: Boot drill through every boot disk
- M21.20: XDP attach and readiness units
- M21.24: Proof before the version: V1-V5 network properties
- M23.21: S3 stage-3 claims offered through `atomos test`

## 31 -- Operating procedures

- M0.112: Stable MESSAGE_IDs on journal events operators rely on
- M4.45: atomos-evidence forensic capture with chain of custody
- M4.63: Rotation paths for roots (machine key, CA root, k3s)
- M5.118: Machine out-of-service / in-service signed acts
- M6.26: Invitations by link/QR or relay mail
- M7.44: Cluster procedures: etcd snapshots, cluster restore
- M8.10: db certificate on every ESP with enrolment instructions
- M8.24: atomos Setup as second UKI profile: install, reinstall, recover
- M8.25: Wipe: console or signed remote act, erasure certificate
- M8.29: Setup's non-interactive install program
- M8.31: Setup reinstalls over its own boot disk
- M9.59: Guided path from image project to managed project
- M9.70: Update by stick alone
- M10.30: Plan-first per-service restore to a time or version
- M10.31: Per-service restore executor from any copy
- M10.37: Restore beside the live service, read-only
- M14.31: Runbooks, offline emergency handbook, survival clock
- M16.15: `project/move`, the way to shrink
- M17.8: Lifecycle and cluster node management
- M18.23: Joining and leaving
- M19.22: Pool maintenance: scrub, trim, windows
- M19.23: Disk replace/add/remove/grow as signed acts
- M19.32: Setup's storage dialogue at installation
- M19.36: `atomos pool migrate` (layout change)
- M19.37: `atomos pool move`/`adopt` with vault rewrap
- M19.38: `atomos machine replace` with disks carried
- M21.23: Explain and pseudonymised support snapshot
- M23.13: S3 repair and garbage collection
- M23.14: S3 growth as atomos migrations

## 32 -- Incident readiness and incident record

- M4.42: Signed incident record as ledger events
- M4.43: Incidents block: regimes, NIS2 entity, contacts, readiness
- M4.44: Reporting clocks NIS2/BSIG, CRA, GDPR
- M4.51: Incident reports from events (NIS2, CRA, GDPR, STIX)
- M4.53: Incident exercise mode against simulation

## 33 -- Emergency

- M4.43: Incidents block: regimes, NIS2 entity, contacts, readiness
- M4.44: Reporting clocks NIS2/BSIG, CRA, GDPR
- M4.45: atomos-evidence forensic capture with chain of custody
- M4.47: Incident-bound commands, quarantine, OT conduits never cut
- M4.48: Rebuild after break-in: secret inventory and order
- M4.49: Rebuild preconditions: signed versions, bit-for-bit double build
- M4.50: Last clean backup chosen and verified after compromise
- M4.53: Incident exercise mode against simulation
- M5.30: Primary site promotion by majority; restore-key parts
- M5.78: Suricata responder: graduated quarantine policy
- M5.118: Machine out-of-service / in-service signed acts
- M5.127: Containment engine: freeze and fence, never shut down
- M7.34: Vault not opening: verified image runs without secrets
- M9.58: Plane restored onto new hardware; its signed move
- M10.22: Standby site and its failover plan
- M10.41: Backup concept, contingency plan, rebuild kit (decided blocks)
- M14.31: Runbooks, offline emergency handbook, survival clock
- M17.34: Lost mode
- M18.2: Root vault, CA ceremonies, recovery key
- M18.21: Emergency access without emergency accounts
- M19.40: `atomos pool reencrypt` for a compromised key
- M21.19: `atomos-firewall`, kernel owner of the ruleset

## 4-11 -- Part II as a whole (its figures)

- M14.27: Diagram generators from the model
- M14.52: atomos-diagram, the one diagram engine

## Appendix A -- Glossary

- M3.59: Schema registry generating the JSON Schema
- M7.18: Runtime catalogue of metrics and checks

## Appendix B -- Legend

- M14.27: Diagram generators from the model
- M14.52: atomos-diagram, the one diagram engine

## Appendix C -- Full tables

- M3.54: Every choice written; recommendations replace fallbacks
- M3.123: Effective configuration printed with every derived value's source

## Appendix D -- Evidence index

- M0.128: Test strategy: requirements, techniques, oracles, integrity levels
- M0.129: Requirement specification with stable `REQ-` ids per area
- M7.27: Exports of metrics, logs, findings with signed manifest
- M9.39: Project ledger: entry kinds, verification at a position, rights
- M14.26: Audit evidence package, OSCAL system security plan

## Appendix E -- The model and its schema

- M3.59: Schema registry generating the JSON Schema
- M3.108: Canonical form and digest of the dependency model
- M3.123: Effective configuration printed with every derived value's source
- M3.125: Project dependency model with layers and "why present"
- M10.28: Seven state kinds tagged on every dataset
- M12.5: First runtime-data kinds outside Identity
- M13.3: Module SDK: schema and doc generation
- M14.1: Release document core: model, signed archive, store, ledger acts, verify
- M21.1: Typed network plan per machine

## Appendix F -- Verification

- M4.16: Composite signature ML-DSA-87 + ECDSA P-384 (RFC 10073)
- M10.41: Backup concept, contingency plan, rebuild kit (decided blocks)
- M14.1: Release document core: model, signed archive, store, ledger acts, verify
- M14.34: Document conformance: reproducibility, budgets, canaries

## Appendix G -- Document history

- M9.59: Guided path from image project to managed project

## Appendix H -- Names annex

- M3.10: Display names per device, runtime data

## Every chapter

- M14.25: Every feature brings its part of the document
- M14.29: Chapters for the features built
- M14.54: The release document's HTML renderer

## The views

- M14.33: Audience variants
- M14.54: The release document's HTML renderer

