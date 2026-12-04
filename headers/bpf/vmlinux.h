#ifndef __VMLINUX_H__
#define __VMLINUX_H__

#ifdef BPF_NO_PRESERVE_ACCESS_INDEX
#define __VMLINUX_ATTR
#else
#define __VMLINUX_ATTR __attribute__((preserve_access_index))
#endif

struct net_device {
	int ifindex;
} __VMLINUX_ATTR;

struct xdp_cpumap_stats {
	unsigned int redirect;
	unsigned int pass;
	unsigned int drop;
} __VMLINUX_ATTR;

struct bpf_prog {
} __VMLINUX_ATTR;

struct bpf_map {
} __VMLINUX_ATTR;

#undef __VMLINUX_ATTR

#endif /* __VMLINUX_H__ */
