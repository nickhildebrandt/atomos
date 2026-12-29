/* SPDX-License-Identifier: Apache-2.0 */

/*
 * What the ingress program needs of the kernel's BPF interface, written out
 * here rather than included: the program is compiled with -nostdinc, so that
 * the object depends on its sources and the compiler alone, never on the
 * headers of whichever machine compiles it. Every value is the kernel's
 * UAPI's (include/uapi/linux/bpf.h, if_ether.h, in.h, Linux 6.12), and the
 * loader's ABI with this program is atomos-ingress's `xdp::layout`, which a
 * test holds to the object the compiler makes.
 */

#ifndef ATOMOS_XDP_H
#define ATOMOS_XDP_H

typedef unsigned char __u8;
typedef unsigned short __u16;
typedef unsigned int __u32;
typedef unsigned long long __u64;

/* What an XDP program is handed (struct xdp_md). */
struct xdp_md {
	__u32 data;
	__u32 data_end;
	__u32 data_meta;
	__u32 ingress_ifindex;
	__u32 rx_queue_index;
	__u32 egress_ifindex;
};

/* Its verdicts (enum xdp_action). */
#define XDP_DROP 1
#define XDP_PASS 2

/* The map types the program keeps its state in (enum bpf_map_type). */
#define BPF_MAP_TYPE_HASH 1
#define BPF_MAP_TYPE_ARRAY 2
#define BPF_MAP_TYPE_PERCPU_ARRAY 6
#define BPF_MAP_TYPE_LRU_HASH 9

/* bpf_map_update_elem's flags. */
#define BPF_NOEXIST 1

/*
 * A map as the loader reads it from the `maps` section: the definition
 * libbpf called `struct bpf_map_def`, which aya reads without BTF.
 */
struct bpf_map_def {
	__u32 type;
	__u32 key_size;
	__u32 value_size;
	__u32 max_entries;
	__u32 map_flags;
};

/* The helpers, by the numbers the kernel calls them by (enum bpf_func_id). */
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)1;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value,
				   __u64 flags) = (void *)2;
static __u64 (*bpf_ktime_get_ns)(void) = (void *)5;
/* Bytes of the frame at an offset known only as the frame is read -- the
 * transport header's, behind an IPv4 header of options -- copied out: a
 * loader with CAP_BPF and no CAP_PERFMON may not add a variable to a
 * pointer into the frame (Linux 5.18). */
static long (*bpf_xdp_load_bytes)(struct xdp_md *context, __u32 offset, void *into,
				  __u32 length) = (void *)189;

#define SEC(name) __attribute__((section(name), used))
#define INLINE static inline __attribute__((always_inline))

/* Network byte order, for a constant: the target is little-endian. */
#define BIG16(value) ((__u16)__builtin_bswap16(value))
#define BIG32(value) ((__u32)__builtin_bswap32(value))

/* Ethernet (if_ether.h). */
#define ETHERNET_HEADER 14
/* An 802.1Q or 802.1ad tag: its ethertype's two bytes, then its own. */
#define VLAN_TAG 4
#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_VLAN 0x8100
#define ETHERTYPE_QINQ 0x88a8
/* IEEE 802.1AB's, a neighbour's announcement. */
#define ETHERTYPE_LLDP 0x88cc

/* IPv4's protocols (in.h). */
#define PROTOCOL_TCP 6
#define PROTOCOL_UDP 17

#endif
