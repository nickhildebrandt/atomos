/* synproxywindow lab (from synproxytrace's): the small XDP programs.
 *   -DLAB_LOSS=<threshold of 2^32>  loss: drop a frame with that probability
 *                                   (the router-to-client half of the path's
 *                                   loss; on the client's veth, for every arm,
 *                                   so that a SYN-ACK sent by XDP_TX loses as
 *                                   much as one sent by the stack)
 *   -DLAB_DROP                      drop everything (the flood's sink, and the
 *                                   cost baseline of the XDP arms)
 * Counts what it saw and what it dropped in `counts` (0 seen, 1 dropped).
 */
#include <linux/bpf.h>
/* synproxywindow lab: the helpers' declarations written out (as libbpf's
 * bpf_helpers.h and bpf_helper_defs.h write them), no header needed */
#define SEC(name) __attribute__((section(name), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name
#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif
static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *) 1;
static __u32 (*bpf_get_prandom_u32)(void) = (void *) 7;

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, __u64);
	__uint(max_entries, 2);
} counts SEC(".maps");

static __always_inline void count(__u32 k)
{
	__u64 *v = bpf_map_lookup_elem(&counts, &k);
	if (v)
		*v += 1;
}

SEC("xdp")
int lab(struct xdp_md *ctx)
{
	count(0);
#if defined(LAB_DROP)
	count(1);
	return XDP_DROP;
#elif defined(LAB_LOSS)
	if (bpf_get_prandom_u32() < (__u32)LAB_LOSS) {
		count(1);
		return XDP_DROP;
	}
	return XDP_PASS;
#else
	return XDP_PASS;
#endif
}

char _license[] SEC("license") = "GPL";
