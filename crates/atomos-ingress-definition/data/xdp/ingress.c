/* SPDX-License-Identifier: Apache-2.0 */

/*
 * atomos's ingress program (decision 0086): the first thing a frame meets on
 * an interface it is attached to, before the kernel makes a socket buffer of
 * it, before every packet tap -- Kea's DHCP socket among them -- and before
 * nftables. It only ever drops: what passes goes on to the ruleset, which
 * still decides everything it decided before, so the program is stricter
 * than the ruleset and never a way around it (Q-341).
 *
 * What it does where a frame arrives is what the network it belongs to
 * asks, as `attach` wrote it into `interfaces`: by the interface the frame
 * arrives on -- a port -- and the VLAN the frame's tag names there, nought
 * for a frame without one, each such entry the network's protections, each a
 * bit of PROTECT_*, and its number, which every record of a source and every
 * budget of a network is kept under. A network's number is the build's,
 * the same on every boot and in no way an interface's index: an interface
 * made again -- a VLAN, a bond, a card plugged in again -- keeps its
 * network's records, and a VLAN made again on the same port needs no
 * entry anew at all.
 *
 * - PROTECT_EARLY: what the ruleset's early chain drops on every interface
 *   anyway -- sources no packet has, and TCP flags no stack sends -- dropped
 *   here, by exactly the same tests, so that a flood of them costs no socket
 *   buffer, no tap and no lookup. A client's DHCP message from the
 *   unspecified address is not dropped for its source: RFC 2131 (4.4.4)
 *   has a client without an address send one by unicast too, and Kea's
 *   packet socket, which the ruleset never stood in front of, answers it.
 * - PROTECT_DHCP: messages to a DHCP server held to budgets -- every UDP
 *   datagram to port 67 in a first fragment, from whatever port and to
 *   whatever address. Kea's packet filter takes fewer: those to the
 *   limited broadcast or to the interface's own address. Read at least as
 *   widely as the server reads them, nothing it answers goes past every
 *   budget; a narrower reading would let it.
 *   A hardware address that holds a lease on the network --
 *   `atomos-ingress clients` writes them into `clients` from Kea's lease
 *   file, and the program never adds one -- is held to its own budget and to
 *   the known clients' share of its network and of the machine. Every other
 *   is a newcomer, held to the newcomers' far smaller share, which a flood
 *   of made-up addresses spends without touching what clients with a lease
 *   share (Q-408, measurement 0095).
 * - PROTECT_STORM: broadcast and multicast held to budgets per source, per
 *   network and in total -- storm control.

 * A source's record -- a newcomer's, a broadcaster's, a multicaster's, each
 * class in a table of its own -- is made only once a frame of it is let
 * through, and a broadcaster's and a multicaster's only within a budget of
 * new records per port: a flood of made-up addresses can neither fill a
 * table faster than that budget nor evict a client that holds a lease.
 *
 * A budget is the generic cell rate algorithm (GCRA, ITU-T I.371): one
 * theoretical arrival time per budget, advanced by the emission interval
 * for each frame let through, and a frame refused when that time runs ahead
 * of now by more than the burst tolerance. Updated by compare-and-swap, so
 * that two processors never let one frame through twice; a frame that
 * loses the exchange four times is dropped and counted apart, as
 * contention. Its parameters are the loader's, in `limits`.
 *
 * A frame with 802.1Q or 802.1ad tags is read behind them, as the kernel
 * strips them, up to TAGS of them. A tag of VLAN 0 -- a priority tag, which
 * the kernel strips and reads what follows as the port's (IEEE 802.1Q,
 * 9.6) -- is read through. The first other tag names the network the frame
 * belongs to, where the port carries a VLAN of that number for the machine:
 * every packet tap of the port, Kea's packet socket among them, sees the
 * frame before the kernel hands it to the VLAN's interface, so it is judged
 * here as that VLAN's -- by its protections, its budgets and its clients.
 * A tag for a VLAN the port carries for no network of the machine's leaves
 * the frame the port's own network's, judged by what lies behind every tag
 * it carries -- a PPPoE session's VLAN, which has no entry, among them. So
 * does a first tag of 802.1ad's (a service tag, 0x88a8), whatever its
 * number: the kernel looks a VLAN device up by the tag's protocol and its
 * number, and atomos makes 802.1Q's alone. But a DHCP message -- to a
 * server or to a client, UDP to port 67 or 68 -- or a neighbour's LLDP
 * announcement tagged for such a VLAN is dropped, whether or not the port
 * carries a network untagged: no VLAN device takes it, so the kernel hands
 * it, its tag kept in the socket buffer's metadata, to the port's packet
 * taps and through the port's receive handler to a link above the port --
 * the port network's own interface, where that is a `passthru` macvlan --
 * and every packet socket there reads it as the port network's own: the
 * network's DHCP server would answer it, its DHCP client take the address,
 * the gateway and the resolvers it offers, and the reader of its
 * neighbours count the sender among them (measurement 0487). A tag
 * within the one that named the network is read through. A frame of more
 * tags than TAGS is dropped: no VLAN of a machine's lies that deep, and
 * judging it by less than all of them would let a tag within a tag go
 * unjudged. The program runs on ports alone: no frame reaches a VLAN's
 * interface that did not pass its port's program first.
 *
 * A client's DHCP message is a known client's only where the hardware
 * address it names in `chaddr` -- the one Kea keys its lease by -- is an
 * Ethernet address (htype 1, hlen 6) and the frame's own source: a sender
 * that borrows a known client's source to ask for other addresses is a
 * newcomer, held to the newcomers' budgets under that source.
 *
 * An IPv4 header the stack refuses -- a version other than 4, a header
 * shorter than 20 bytes -- is dropped on every protected interface: the
 * stack never takes it, and a packet tap would read it all the same.
 */

#include "atomos.h"

/* What a network asks of the program (`struct network`'s `protect`). */
#define PROTECT_EARLY 1
#define PROTECT_DHCP 2
#define PROTECT_STORM 4

/* The classes of frame a budget counts. NEWCOMER is a DHCP message from a
 * hardware address that holds no lease on its port. */
#define CLASS_DHCP 0
#define CLASS_NEWCOMER 1
#define CLASS_BROADCAST 2
#define CLASS_MULTICAST 3
#define CLASSES 4

/* Where a budget is counted: per source, per network -- on its port --, in
 * total, and the records of new sources made per network. */
#define SCOPE_SOURCE 0
#define SCOPE_PORT 1
#define SCOPE_TOTAL 2
#define SCOPE_RECORD 3
#define SCOPES 4

#define BUDGETS (CLASSES * SCOPES)
#define BUDGET(class, scope) ((class) * SCOPES + (scope))

/* Why a frame was dropped, counted in `dropped`: the early drops, a budget
 * whose exchange was lost, tags beyond TAGS or a DHCP message or an LLDP
 * announcement tagged for a VLAN the port carries for no network of the
 * machine's, an IPv4 header the stack refuses, then one reason for each
 * budget. */
#define DROPPED_MARTIAN 0
#define DROPPED_UNSPECIFIED 1
#define DROPPED_TCP_FLAGS 2
#define DROPPED_CONTENDED 3
#define DROPPED_TAGGED 4
#define DROPPED_MALFORMED 5
#define DROPPED_BUDGETS 6
#define REASONS (DROPPED_BUDGETS + BUDGETS)

/* How many tags a frame is read behind: an 802.1Q tag within an 802.1ad
 * one, or within a priority tag. */
#define TAGS 2

/* The BOOTP fixed part a client's DHCP message is read to its `chaddr` by:
 * op, htype, hlen, hops, xid, secs, flags, four addresses, then the
 * hardware address, of which an Ethernet one is six bytes (RFC 2131,
 * 2). */
#define BOOTP_HTYPE 1
#define BOOTP_HLEN 2
#define BOOTP_CHADDR 28
#define BOOTP_READ (BOOTP_CHADDR + 6)
#define HTYPE_ETHERNET 1
#define HLEN_ETHERNET 6

/* How often a budget is tried against another processor's update. */
#define EXCHANGES 4

/* What a budget says of one more frame. */
#define FITS 0
#define EXCEEDED 1
#define CONTENDED 2

/* A budget's parameters, in nanoseconds: the emission interval -- one
 * second over the rate -- and the burst tolerance, the interval times one
 * less than the burst. An interval of nought is no budget. */
struct limit {
	__u64 interval;
	__u64 tolerance;
};

/* Where a frame arrives: the port's index, and the VLAN its first tag
 * other than a priority tag names, nought for none. */
struct arrival {
	__u32 ifindex;
	__u32 vid;
};

/* A network of the machine's: what it asks of the program, and its
 * number. */
struct network {
	__u32 protect;
	__u32 number;
};

/* A source: the network it belongs to, and its hardware address. */
struct source {
	__u32 network;
	__u8 address[6];
	__u16 unused;
};

/* A network's record of one budget. */
struct port {
	__u32 network;
	__u32 budget;
};

/* Each network by where its frames arrive: `attach`'s alone to write. */
struct bpf_map_def SEC("maps") interfaces = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct arrival),
	.value_size = sizeof(struct network),
	.max_entries = 256,
};

struct bpf_map_def SEC("maps") limits = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(struct limit),
	.max_entries = BUDGETS,
};

/* The clients that hold a lease, each with its own budget's arrival time:
 * `atomos-ingress clients`' alone to fill and to empty. */
struct bpf_map_def SEC("maps") clients = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct source),
	.value_size = sizeof(__u64),
	.max_entries = 65536,
};

struct bpf_map_def SEC("maps") newcomers = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct source),
	.value_size = sizeof(__u64),
	.max_entries = 16384,
};

struct bpf_map_def SEC("maps") broadcasters = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct source),
	.value_size = sizeof(__u64),
	.max_entries = 65536,
};

struct bpf_map_def SEC("maps") multicasters = {
	.type = BPF_MAP_TYPE_LRU_HASH,
	.key_size = sizeof(struct source),
	.value_size = sizeof(__u64),
	.max_entries = 65536,
};

/* A network's budgets: at most 256 networks, each with a record of every
 * budget, made as a frame first spends one -- never one evicted, which would
 * reset its budget. */
struct bpf_map_def SEC("maps") ports = {
	.type = BPF_MAP_TYPE_HASH,
	.key_size = sizeof(struct port),
	.value_size = sizeof(__u64),
	.max_entries = 256 * BUDGETS,
};

struct bpf_map_def SEC("maps") totals = {
	.type = BPF_MAP_TYPE_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = BUDGETS,
};

struct bpf_map_def SEC("maps") dropped = {
	.type = BPF_MAP_TYPE_PERCPU_ARRAY,
	.key_size = sizeof(__u32),
	.value_size = sizeof(__u64),
	.max_entries = REASONS,
};

INLINE int drop(__u32 reason)
{
	__u64 *count = bpf_map_lookup_elem(&dropped, &reason);
	if (count)
		*count += 1;
	return XDP_DROP;
}

/* What `budget` says of one more frame, its arrival time at `arrival`. */
INLINE int conforms(__u64 *arrival, const struct limit *limit, __u64 now)
{
#pragma unroll
	for (int exchange = 0; exchange < EXCHANGES; exchange++) {
		__u64 seen = *(volatile __u64 *)arrival;
		__u64 start = seen > now ? seen : now;
		if (start - now > limit->tolerance)
			return EXCEEDED;
		if (__sync_val_compare_and_swap(arrival, seen, start + limit->interval) == seen)
			return FITS;
	}
	return CONTENDED;
}

/* The verdict of `budget` on one more frame, its arrival time at
 * `arrival`: a pass, or a drop counted by why. */
INLINE int budgeted(__u64 *arrival, __u32 budget, __u64 now)
{
	struct limit *limit = bpf_map_lookup_elem(&limits, &budget);
	if (!limit || limit->interval == 0)
		return XDP_PASS;
	if (!arrival)
		return drop(DROPPED_BUDGETS + budget);
	int said = conforms(arrival, limit, now);
	if (said == CONTENDED)
		return drop(DROPPED_CONTENDED);
	if (said == EXCEEDED)
		return drop(DROPPED_BUDGETS + budget);
	return XDP_PASS;
}

/* The verdict of a network's `budget`, its record made where it has none. */
INLINE int on_port(__u32 network, __u32 budget, __u64 now)
{
	struct limit *limit = bpf_map_lookup_elem(&limits, &budget);
	if (!limit || limit->interval == 0)
		return XDP_PASS;
	struct port key = { .network = network, .budget = budget };
	__u64 *arrival = bpf_map_lookup_elem(&ports, &key);
	if (!arrival) {
		__u64 none = 0;
		bpf_map_update_elem(&ports, &key, &none, BPF_NOEXIST);
		arrival = bpf_map_lookup_elem(&ports, &key);
	}
	return budgeted(arrival, budget, now);
}

/* The verdict of a frame of `class` on its network's budget and the total. */
INLINE int shared(__u32 network, __u32 class, __u64 now)
{
	int verdict = on_port(network, BUDGET(class, SCOPE_PORT), now);
	if (verdict != XDP_PASS)
		return verdict;
	__u32 budget = BUDGET(class, SCOPE_TOTAL);
	return budgeted(bpf_map_lookup_elem(&totals, &budget), budget, now);
}

/* The arrival time of a source's budget once its first frame is let
 * through: one interval from now. */
INLINE __u64 first(__u32 budget, __u64 now)
{
	struct limit *limit = bpf_map_lookup_elem(&limits, &budget);
	return limit ? now + limit->interval : now;
}

/*
 * A frame of `class` from `key`, whose records are in `records`. A source
 * with a record is held to its own budget, then its network's and the
 * total. One without is held to the budget of new records on its network,
 * then to its network's and the total, and its record is made only once the frame is
 * let through: a frame dropped leaves nothing behind.
 */
INLINE int admitted(void *records, struct source *key, __u32 class, __u64 now)
{
	__u64 *arrival = bpf_map_lookup_elem(records, key);
	if (arrival) {
		int verdict = budgeted(arrival, BUDGET(class, SCOPE_SOURCE), now);
		if (verdict != XDP_PASS)
			return verdict;
		return shared(key->network, class, now);
	}
	int verdict = on_port(key->network, BUDGET(class, SCOPE_RECORD), now);
	if (verdict != XDP_PASS)
		return verdict;
	verdict = shared(key->network, class, now);
	if (verdict != XDP_PASS)
		return verdict;
	__u64 made = first(BUDGET(class, SCOPE_SOURCE), now);
	bpf_map_update_elem(records, key, &made, BPF_NOEXIST);
	return XDP_PASS;
}

/*
 * A client's DHCP message from `key`, `own` where it names the frame's
 * source as its hardware. A client that holds a lease on the network and asks
 * for itself is held to its own budget and to what known clients share;
 * any other is a newcomer, held to the newcomers' budgets -- and a
 * newcomer stays one until Kea's lease file says it holds a lease, however
 * often it is seen.
 */
INLINE int dhcp(struct source *key, int own, __u64 now)
{
	__u64 *arrival = 0;
	if (own)
		arrival = bpf_map_lookup_elem(&clients, key);
	if (!arrival)
		return admitted(&newcomers, key, CLASS_NEWCOMER, now);
	int verdict = budgeted(arrival, BUDGET(CLASS_DHCP, SCOPE_SOURCE), now);
	if (verdict != XDP_PASS)
		return verdict;
	return shared(key->network, CLASS_DHCP, now);
}

/* Whether the client's DHCP message at `message`, of `length` bytes, names
 * `source` as its hardware: an Ethernet address in `chaddr`, the address
 * Kea keys a lease by. */
INLINE int asks_for_itself(struct xdp_md *context, __u32 message, __u32 length,
			   const __u8 *source)
{
	__u8 bootp[BOOTP_READ];
	if (length < BOOTP_READ || bpf_xdp_load_bytes(context, message, bootp, BOOTP_READ) != 0)
		return 0;
	if (bootp[BOOTP_HTYPE] != HTYPE_ETHERNET || bootp[BOOTP_HLEN] != HLEN_ETHERNET)
		return 0;
#pragma unroll
	for (int at = 0; at < 6; at++)
		if (bootp[BOOTP_CHADDR + at] != source[at])
			return 0;
	return 1;
}

/* Whether `ethertype` is an 802.1Q or 802.1ad tag's. */
INLINE int tag(__u16 ethertype)
{
	return ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ;
}

/*
 * The port a UDP datagram in the IPv4 packet at `packet`, the first 20
 * bytes of its header `ip`, is sent to, where the packet is a first
 * fragment of one: 0 for any other packet. Read from whatever port, to
 * whatever address and of whatever length the header claims.
 */
INLINE __u32 udp_to(struct xdp_md *context, const __u8 *ip, __u32 packet)
{
	__u32 header = (__u32)(ip[0] & 0x0f) * 4;
	__u32 fragment = ((__u32)ip[6] << 8 | ip[7]) & 0x1fff;
	__u8 ports[4];
	if (fragment != 0 || header > 60 || ip[9] != PROTOCOL_UDP)
		return 0;
	if (bpf_xdp_load_bytes(context, packet + header, ports, 4) != 0)
		return 0;
	return (__u32)ports[2] << 8 | ports[3];
}

/*
 * Whether the IPv4 packet at `packet` is a message to a DHCP server: UDP to
 * port 67 (`udp_to`) -- a client's from 68, a relay's from 67, and any
 * other Kea answers all the same. Kea's packet filter takes those to the
 * limited broadcast or the interface's own address alone: what is read
 * here holds all it takes.
 */
INLINE int to_a_server(struct xdp_md *context, const __u8 *ip, __u32 packet)
{
	return udp_to(context, ip, packet) == 67;
}

/* Whether the ruleset's early chain drops an IPv4 packet by its source:
 * 127.0.0.0/8 and 224.0.0.0/3 always, 0.0.0.0/8 but to 224.0.0.0/24 and
 * the limited broadcast (atomos_config::filtering::MARTIANS and
 * UNSPECIFIED_SOURCE_TO). The addresses are as the packet carries them. */
INLINE int martian(const __u8 *source)
{
	return source[0] == 127 || source[0] >= 224;
}

INLINE int unspecified(const __u8 *source, const __u8 *destination)
{
	if (source[0] != 0)
		return 0;
	if (destination[0] == 224 && destination[1] == 0 && destination[2] == 0)
		return 0;
	if (destination[0] == 255 && destination[1] == 255 && destination[2] == 255 &&
	    destination[3] == 255)
		return 0;
	return 1;
}

/* Whether the ruleset's early chain drops a TCP segment by its flags: the
 * mask and value pairs of atomos-modules' NO_STACK_SENDS, FIN 0x01, SYN
 * 0x02, RST 0x04, PSH 0x08, ACK 0x10, URG 0x20. */
INLINE int flags_no_stack_sends(__u8 flags)
{
	return (flags & 0x3f) == 0 || (flags & 0x03) == 0x03 || (flags & 0x06) == 0x06 ||
	       (flags & 0x05) == 0x05 || (flags & 0x11) == 0x01 || (flags & 0x18) == 0x08 ||
	       (flags & 0x30) == 0x20;
}

SEC("xdp")
int atomos_ingress(struct xdp_md *context)
{
	const __u8 *data = (const __u8 *)(long)context->data;
	const __u8 *end = (const __u8 *)(long)context->data_end;
	if (data + ETHERNET_HEADER + VLAN_TAG > end)
		return XDP_PASS;
	struct arrival at = { .ifindex = context->ingress_ifindex, .vid = 0 };
	/* The port's own network, if the port carries one untagged. */
	struct network *on = bpf_map_lookup_elem(&interfaces, &at);
	__u16 ethertype = (__u16)(data[12] << 8 | data[13]);
	__u32 packet = ETHERNET_HEADER;
	/* The VLAN the first tag other than a priority tag names: 0 for none. */
	__u32 named = 0;
	/* Whether that tag is 802.1ad's, which names no VLAN of the machine's. */
	int serviced = 0;
#pragma unroll
	for (int read = 0; read < TAGS; read++) {
		if (!tag(ethertype))
			break;
		/* A tag the frame is too short to hold: the kernel's to drop
		 * as it strips it, and dropped here the same. */
		if (data + packet + VLAN_TAG > end)
			return drop(DROPPED_TAGGED);
		__u32 vid = (__u32)(data[packet] & 0x0f) << 8 | data[packet + 1];
		int service = ethertype == ETHERTYPE_QINQ;
		ethertype = (__u16)(data[packet + 2] << 8 | data[packet + 3]);
		packet += VLAN_TAG;
		if (!vid || named)
			continue;
		named = vid;
		serviced = service;
		if (service)
			continue;
		struct arrival tagged = { .ifindex = at.ifindex, .vid = vid };
		struct network *vlan = bpf_map_lookup_elem(&interfaces, &tagged);
		if (vlan)
			on = vlan;
	}
	/* The IPv4 header, and the transport's after it, lie at an offset
	 * the frame says: copied out rather than pointed to. */
	__u8 ip[20];
	/* A DHCP message, to a server or to a client, or an LLDP announcement
	 * tagged for a VLAN the port carries for no network of the machine's,
	 * or behind a service tag: every packet socket of the port network's
	 * would read it as the network's own. The VLAN is looked up again
	 * here, apart from the network the frame is judged as, which keeps
	 * that a pointer the verifier follows. */
	if (named) {
		int heard = ethertype == ETHERTYPE_LLDP;
		if (!heard && ethertype == ETHERTYPE_IPV4 &&
		    bpf_xdp_load_bytes(context, packet, ip, 20) == 0) {
			__u32 port = udp_to(context, ip, packet);
			heard = port == 67 || port == 68;
		}
		if (heard) {
			struct arrival tagged = { .ifindex = at.ifindex, .vid = named };
			if (serviced || !bpf_map_lookup_elem(&interfaces, &tagged))
				return drop(DROPPED_TAGGED);
		}
	}
	/* A frame of no network of the machine's on this port. */
	if (!on)
		return XDP_PASS;
	if (tag(ethertype))
		return drop(DROPPED_TAGGED);
	__u32 asked = on->protect;
	struct source key = { .network = on->number };
	__builtin_memcpy(key.address, data + 6, 6);
	__u8 destination[6];
	__builtin_memcpy(destination, data, 6);
	__u64 now = bpf_ktime_get_ns();
	int dhcp_client = 0;
	int own = 0;

	if (ethertype == ETHERTYPE_IPV4 && bpf_xdp_load_bytes(context, packet, ip, 20) == 0) {
		/* A header the stack refuses (ip_rcv_core): no packet the
		 * stack would take, and one a packet tap still reads -- Kea's
		 * filter reads no version. Dropped where the interface is
		 * protected at all. */
		if ((ip[0] >> 4) != 4 || (ip[0] & 0x0f) < 5)
			return asked ? drop(DROPPED_MALFORMED) : XDP_PASS;
		__u32 header = (__u32)(ip[0] & 0x0f) * 4;
		__u32 length = (__u32)ip[2] << 8 | ip[3];
		__u32 fragment = ((__u32)ip[6] << 8 | ip[7]) & 0x1fff;
		__u8 protocol = ip[9];
		__u32 transport = packet + header;
		__u8 read[14] = { 0 };
		/* What the stack reads of a segment is what the IPv4 header says
		 * it holds, not the padding an Ethernet frame adds. */
		int whole = fragment == 0 && header <= 60;
		dhcp_client = to_a_server(context, ip, packet);
		if (dhcp_client && (asked & PROTECT_DHCP) && header + 8 <= length)
			own = asks_for_itself(context, transport + 8, length - header - 8,
					      key.address);
		if (asked & PROTECT_EARLY) {
			if (martian(ip + 12))
				return drop(DROPPED_MARTIAN);
			if (!dhcp_client && unspecified(ip + 12, ip + 16))
				return drop(DROPPED_UNSPECIFIED);
			if (whole && protocol == PROTOCOL_TCP && header + 14 <= length &&
			    bpf_xdp_load_bytes(context, transport, read, 14) == 0 &&
			    flags_no_stack_sends(read[13]))
				return drop(DROPPED_TCP_FLAGS);
		}
	}

	if (dhcp_client && (asked & PROTECT_DHCP))
		return dhcp(&key, own, now);
	if (!(asked & PROTECT_STORM) || !(destination[0] & 1))
		return XDP_PASS;
	int broadcast = destination[0] == 0xff && destination[1] == 0xff &&
			destination[2] == 0xff && destination[3] == 0xff &&
			destination[4] == 0xff && destination[5] == 0xff;
	if (broadcast)
		return admitted(&broadcasters, &key, CLASS_BROADCAST, now);
	return admitted(&multicasters, &key, CLASS_MULTICAST, now);
}

char program_license[] SEC("license") = "Apache-2.0";
