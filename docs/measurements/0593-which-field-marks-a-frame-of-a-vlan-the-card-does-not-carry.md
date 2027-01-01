# 0593 -- which field marks, at a link's LLDP socket, a frame of a VLAN the card does not carry

**Date:** 2027-01-01
**Question:** The atomos Network Manager's reconciler hands each link's
engine a packet socket bound to LLDP's protocol on the link's card
(`hosting::lldp_filter`, roadmap M21.6). A neighbour's announcement tagged
for a VLAN the machine does not carry reaches that socket, and the engine
would count its sender among the link's neighbours (measurement 0487
showed an LLDP reader on the port hear such a frame). The XDP ingress
program drops it on every port it runs on; the coordinator ruled that the
program stays on an untagged network where an LLDP receiver listens only
until the receiver's socket refuses such a frame itself
(D-20261230-2010-6). Which of the kernel's ancillary fields -- the ones a
socket's classic BPF filter can load -- tells such a frame apart at that
socket: the VLAN tag's presence (`SKF_AD_VLAN_TAG_PRESENT`, which roadmap
M21.6 named), or the packet's type (`SKF_AD_PKTTYPE`)?
**Answer:** **The packet's type.** At a socket bound to one protocol on the
card, the kernel has taken every tag off before it hands the frame over:
`SKF_AD_VLAN_TAG_PRESENT` reads 0 for every frame. A frame tagged for a
VLAN no interface of the card carries -- 802.1Q's 99, 802.1ad's 30, and 99
inside a carried 20 -- reads `PACKET_OTHERHOST` (3); an untagged frame, a
priority-tagged one (VLAN 0, with priority 0 and with 5) and one of the
carried VLAN 20 read `PACKET_MULTICAST` (2), the type of LLDP's group
address. So the refusal is `SKF_AD_PKTTYPE == PACKET_OTHERHOST`, which
loses nothing: LLDP is sent to a group address, never to another host's.
A frame of the carried VLAN 20 reaches the card's socket too, its tag off,
as untagged: no field tells it apart there, and it is the same wire's
neighbour. A socket bound to every protocol sees the tags still on, as the
kernel hands taps a frame before it reads its VLAN.

---

## Input and hardware

- **Where.** atomos-build16 (Azure, 64 processors), Linux
  6.12.123+deb13-amd64, in a user and network namespace of the probe's own
  (`unshare --map-root-user --net`), nothing of the VM's network touched.
  Load per core at the end 0.55.
- **The wire.** A `veth` pair, `a0` (the port) and `a1` (the neighbour),
  both up; a VLAN device `a0.20` (802.1Q, 20) on the port -- a VLAN the
  card carries. The `veth` offers `rx-vlan-offload`; the kernel's receive
  path takes a tag the card did not take off itself (`skb_vlan_untag`)
  before the same point, as on a card whose offload atomos turns off
  ([ingress](../modules/ingress.md), the VLAN offload's drop-ins).
- **The frames.** Each an LLDP frame to the nearest bridge
  (01:80:c2:00:00:0e), 1,400 bytes, from a source of its own, sent on a
  packet socket bound to `a1`, in this order: untagged; 802.1Q with VID 0
  and priority 0; VID 0 and priority 5; VID 20 (carried); VID 99 (not
  carried); 802.1ad 30; 802.1ad 30 around 802.1Q 20; 802.1Q 20 around
  802.1Q 99.
- **The sockets.** On `a0` and on `a0.20`, each bound once to LLDP's
  protocol (as the reconciler binds a link's) and once to every protocol
  (`ETH_P_ALL`), with four filters each: one keeping every frame and
  reading `PACKET_AUXDATA` and `sll_pkttype`; and three answering a field
  plus one as the bytes kept -- `SKF_AD_PKTTYPE`, `SKF_AD_VLAN_TAG_PRESENT`,
  and `SKF_AD_VLAN_TAG` masked to its VID -- so that the length read is the
  field plus one.

## Command

```
vm-run.sh <worktree> -- timeout 120 unshare --map-root-user --net python3 -I -c <the probe>
```

The probe (a measurement, never committed) and its whole output are kept in
the lane's evidence, `xdpwhere-vlanprobe.py` and `xdpwhere-vlanprobe.out`.
Its lasting form is the test
`a_link_s_lldp_socket_reads_no_frame_tagged_for_a_vlan_its_card_does_not_carry`
of atomos-network-manager's `tests/engine.rs`, which makes the socket as
the machine makes it.

## Results

At the sockets bound to LLDP's protocol (the reconciler's binding):

| Frame | On `a0` | On `a0.20` |
| --- | --- | --- |
| untagged | type 2, tag present 0, VID 0 | not heard |
| VID 0, priority 0 | type 2, tag present 0 | not heard |
| VID 0, priority 5 | type 2, tag present 0 | not heard |
| VID 20 (carried) | type 2, tag present 0 | type 2, tag present 0 |
| VID 99 (not carried) | **type 3**, tag present 0 | not heard |
| 802.1ad 30 | **type 3**, tag present 0 | not heard |
| 802.1ad 30 around 802.1Q 20 | not heard (its inner type is a tag's, not LLDP's) | not heard |
| 802.1Q 20 around 802.1Q 99 | **type 3**, tag present 0 | **type 3**, tag present 0 |

`PACKET_AUXDATA` agrees frame by frame: no tag valid, `sll_pkttype` as
the table says. At the sockets bound to every protocol on `a0`, a tagged
frame reads its tag present with its VID and TPID (VID 0, 20, 30 of
0x88a8), as a tap is handed it before the kernel reads its VLAN.

## Conclusion

A link's LLDP socket refuses a frame of a VLAN the card does not carry by
loading the packet's type and refusing `PACKET_OTHERHOST`, before it reads
the destination. `atomos-syscall`'s socket filter gets that one ancillary
load as a constructor of its own (`Instruction::load_packet_type`, with
`PacketType`), never an offset at the caller; `lldp_filter` refuses by it;
the ingress program is then no longer attached for an untagged network
because an LLDP receiver listens there (decision 0086 as amended
2027-01-01). Roadmap M21.6's `SKF_AD_VLAN_TAG_PRESENT` would read 0 here
and refuse nothing.
