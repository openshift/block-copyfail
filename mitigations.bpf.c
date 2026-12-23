/* BPF LSM programs to block kernel page-cache corruption exploits.
 *
 * CVE-2026-31431 — CopyFail:
 *   socket_bind — blocks AF_ALG AEAD binds (algif_aead exploit path).
 *
 * CVE-2026-43284 — Dirty Frag (IPsec ESP):
 *   socket_sendmsg — blocks MSG_SPLICE_PAGES on UDP sockets globally.
 *   socket_setsockopt — blocks UDP_ENCAP from non-init net namespaces.
 *
 * CVE-2026-43500 — Dirty Frag (rxrpc):
 *   socket_create — blocks AF_RXRPC socket creation (rxrpc/rxkad path).
 *   Does not affect Red Hat products; disabled by default.
 *
 * CVE-2026-46300 — Fragnesia (ESP-in-TCP):
 *   tracepoint + socket_setsockopt — blocks TCP_ULP "espintcp" globally.
 *
 * CVE-2026-145930 — Dirty Wrap (kTLS):
 *   socket_setsockopt + socket_sendmsg + fentry/fexit brackets — denies the
 *   copy-send that lands in a TLS record a zero-copy transfer is building
 *   or holding open, for unprivileged callers; legitimate kTLS (including
 *   sendfile over kTLS, NVMe/TCP TLS, NFS over TLS) keeps working.
 */

#include <linux/types.h>
#include <stdbool.h>
#include <linux/bpf.h>
#include <linux/errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "mitigations.h"

/* --- CVE-2026-31431: sockaddr_alg layout for AF_ALG AEAD detection --- */

#define SOCKADDR_ALG_TYPE_OFFSET 2
#define SOCKADDR_ALG_CHECK_LEN 7

static const char aead_type[5] = "aead";

/* --- CO-RE struct stubs --- */

struct ns_common {
	unsigned int inum;
} __attribute__((preserve_access_index));

struct net {
	struct ns_common ns;
} __attribute__((preserve_access_index));

struct nsproxy {
	struct net *net_ns;
} __attribute__((preserve_access_index));

struct task_struct {
	struct nsproxy *nsproxy;
	const struct cred *cred;
} __attribute__((preserve_access_index));

struct sock_common {
	unsigned short skc_family;
} __attribute__((preserve_access_index));

struct sock {
	struct sock_common __sk_common;
} __attribute__((preserve_access_index));

struct socket {
	short type;
	struct sock *sk;
} __attribute__((preserve_access_index));

struct msghdr {
	unsigned int msg_flags;
} __attribute__((preserve_access_index));

struct sockaddr;

/* --- CVE-2026-145930: additional CO-RE stubs --- */

typedef struct {
	unsigned int cap[2];
} kernel_cap_t;

struct cred {
	kernel_cap_t cap_effective;
} __attribute__((preserve_access_index));

struct file {
	void *private_data; /* struct socket * for socket files */
} __attribute__((preserve_access_index));

struct pipe_buffer {
	struct page *page;
} __attribute__((preserve_access_index));

struct pipe_inode_info {
	unsigned int head;
	unsigned int tail;
	unsigned int ring_size;
	struct pipe_buffer *bufs;
} __attribute__((preserve_access_index));

struct page {
	unsigned long flags;
	void *mapping; /* address_space * for page-cache pages, nested anon */
} __attribute__((preserve_access_index));

#define AF_INET            2
#define AF_INET6          10
#define SOCK_DGRAM         2
#define IPPROTO_TCP        6
#define IPPROTO_UDP       17
#define TCP_ULP           31
#define UDP_ENCAP        100
#define SOL_TLS          282
#define TLS_TX             1
#define MSG_MORE        0x8000
#define CAP_SYS_ADMIN     21
#define MSG_SPLICE_PAGES   0x08000000

/* --- Shared ring buffer --- */

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4096);
} events SEC(".maps");

/*
 * Per-task flag set by the tracepoint when TCP_ULP "espintcp" is
 * detected.  The LSM hook reads and clears it in the same syscall.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, __u8);
} espintcp_flag SEC(".maps");

/* Init net namespace inode number, populated by the userspace loader. */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} init_net_ns SEC(".maps");

static __always_inline void emit_event(__u32 reason)
{
	struct block_event *evt;
	evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
	if (evt) {
		evt->pid = bpf_get_current_pid_tgid() >> 32;
		bpf_get_current_comm(evt->comm, sizeof(evt->comm));
		evt->reason = reason;
		evt->ts = bpf_ktime_get_ns();
		bpf_ringbuf_submit(evt, 0);
	}
}

/* === CVE-2026-31431: block AF_ALG AEAD binds === */

SEC("lsm/socket_bind")
int BPF_PROG(block_copyfail, struct socket *sock,
	     struct sockaddr *address, int addrlen, int ret)
{
	if (ret)
		return ret;

	if (addrlen < SOCKADDR_ALG_CHECK_LEN)
		return 0;

	__u8 buf[SOCKADDR_ALG_CHECK_LEN];

	if (bpf_probe_read_kernel(buf, sizeof(buf), address) < 0)
		return 0;

	__u16 family = *(__u16 *)&buf[0];
	if (family != AF_ALG)
		return 0;

	if (__builtin_memcmp(&buf[SOCKADDR_ALG_TYPE_OFFSET], aead_type, 5) != 0)
		return 0;

	emit_event(BLOCK_REASON_COPYFAIL);
	return -EPERM;
}

/* === CVE-2026-43500: block AF_RXRPC socket creation === */

SEC("lsm/socket_create")
int BPF_PROG(block_rxrpc, int family, int type, int protocol,
	     int kern, int ret)
{
	if (ret)
		return ret;

	if (kern)
		return 0;

	if (family != AF_RXRPC)
		return 0;

	emit_event(BLOCK_REASON_RXRPC);
	return -EPERM;
}

/* === CVE-2026-43284: block MSG_SPLICE_PAGES on UDP sockets (6.4+) === */

SEC("lsm/socket_sendmsg")
int BPF_PROG(block_udp_splice, struct socket *sock,
	     struct msghdr *msg, int size, int ret)
{
	if (ret)
		return ret;

	if (!(msg->msg_flags & MSG_SPLICE_PAGES))
		return 0;

	if (sock->type != SOCK_DGRAM)
		return 0;

	struct sock *sk = sock->sk;
	if (!sk)
		return 0;

	__u16 family = sk->__sk_common.skc_family;
	if (family != AF_INET && family != AF_INET6)
		return 0;

	emit_event(BLOCK_REASON_UDP_SPLICE);
	return -EPERM;
}

/* === CVE-2026-46300: block TCP_ULP "espintcp" globally === */

/*
 * Tracepoint half: fires before the LSM hook in the same setsockopt
 * syscall.  Reads the optval string from userspace so kTLS ("tls") is
 * preserved while "espintcp" is flagged for blocking.
 */
struct setsockopt_args {
	__u64 __pad;
	__s32 __syscall_nr;
	__u32 __pad2;
	__u64 fd;
	__u64 level;
	__u64 optname;
	__u64 optval;
	__u64 optlen;
};

SEC("tracepoint/syscalls/sys_enter_setsockopt")
int tp_setsockopt(struct setsockopt_args *ctx)
{
	if (ctx->level != IPPROTO_TCP || ctx->optname != TCP_ULP)
		return 0;

	char buf[16] = {};
	if (bpf_probe_read_user_str(buf, sizeof(buf),
				    (void *)ctx->optval) < 0)
		return 0;

	if (buf[0] != 'e' || buf[1] != 's' || buf[2] != 'p' ||
	    buf[3] != 'i' || buf[4] != 'n' || buf[5] != 't' ||
	    buf[6] != 'c' || buf[7] != 'p' || buf[8] != '\0')
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u8 flag = 1;
	bpf_map_update_elem(&espintcp_flag, &pid_tgid, &flag, BPF_ANY);
	return 0;
}

SEC("lsm/socket_setsockopt")
int BPF_PROG(block_espintcp, struct socket *sock, int level,
	     int optname, int ret)
{
	if (ret)
		return ret;

	if (level != IPPROTO_TCP || optname != TCP_ULP)
		return 0;

	__u64 pid_tgid = bpf_get_current_pid_tgid();
	__u8 *flag = bpf_map_lookup_elem(&espintcp_flag, &pid_tgid);
	int is_espintcp = flag && *flag;
	bpf_map_delete_elem(&espintcp_flag, &pid_tgid);
	if (is_espintcp) {
		emit_event(BLOCK_REASON_ESPINTCP);
		return -EPERM;
	}

	return 0;
}

/* === CVE-2026-43284: block UDP_ENCAP from non-init net namespace === */

SEC("lsm/socket_setsockopt")
int BPF_PROG(block_udp_encap, struct socket *sock, int level,
	     int optname, int ret)
{
	if (ret)
		return ret;

	if (level != IPPROTO_UDP || optname != UDP_ENCAP)
		return 0;

	__u32 key = 0;
	__u32 *init_inum = bpf_map_lookup_elem(&init_net_ns, &key);
	if (!init_inum)
		return 0;

	struct task_struct *task = bpf_get_current_task_btf();
	__u32 cur_inum = task->nsproxy->net_ns->ns.inum;
	if (cur_inum == *init_inum)
		return 0;

	emit_event(BLOCK_REASON_UDP_ENCAP);
	return -EPERM;
}

/* === CVE-2026-145930: Dirty Wrap / kTLS === */

/*
 * tls_sw_sendmsg_locked() starts its plaintext copy at the sk_msg cursor
 * left behind by whatever last touched the open TLS record.  After splice()
 * adds the caller's pages — which can be the page cache of a read-only file
 * — a carefully arranged copy-send() can land in those pages
 * (CVE-2026-145930).
 *
 * Blocking the kTLS socket API outright would break its legitimate users:
 * the OpenShift router (HAProxy 3.x enables kTLS by default) splices
 * backend-socket pages into kTLS client sockets with SPLICE_F_MORE and
 * follows with copy sends, and sendfile() over kTLS is the standard
 * zero-copy pattern.  What the exploit needs — and those users never
 * produce — is *file-backed (page-cache) pages inside an open record*.
 * That is both its target and its primitive: the wrap lands in the
 * record's first spliced entry, and the alignment gadget requires
 * socket-derived skb pages that sendfile() cannot stage.
 *
 * So the mitigation tracks kTLS sockets (SOL_TLS/TLS_TX) and:
 *
 *   - marks a socket when a splice() feeding it carries file-backed pipe
 *     pages (pipe buffers whose page->mapping is an aligned address_space
 *     pointer; anon/slab/frag pages have none), checked at fentry/do_splice
 *     and fentry/generic_splice_sendpage while the destination is tracked;
 *   - clears the mark when the record provably closes: a splice without
 *     SPLICE_F_MORE at syscall exit, or a splice sendmsg without MSG_MORE;
 *   - denies a copy-send while the mark is set, for unprivileged callers;
 *   - denies a copy-send racing an in-flight splice (MSG_SPLICE_PAGES
 *     sendmsg or a splice()/sendfile() syscall bracket), the race route.
 *
 * On kernels >= 6.5, splice()/sendfile() into a socket pass through
 * sock_sendmsg() with MSG_SPLICE_PAGES, so the LSM hook sees them
 * directly.  On older kernels (e.g. RHEL9 5.14) the transfer goes through
 * ->sendpage, invisible to lsm/socket_sendmsg, and only the syscall
 * brackets see it.  The brackets attach to do_splice() (every splice()
 * syscall) and generic_splice_sendpage() (the socket ->splice_write on
 * pre-6.5 kernels, which also funnels sendfile()); the loader disables
 * programs whose symbol is missing on the running kernel.
 *
 * uid 0 / CAP_SYS_ADMIN callers are exempt, keeping root services and the
 * kernel TLS handshake upcall (tlshd, used by NVMe/TCP TLS and NFS over
 * TLS) on full kTLS behaviour.  The exploit is precisely an unprivileged
 * caller.
 *
 * Residual limitation: an unprivileged application that deliberately
 * splices file-backed pages with SPLICE_F_MORE and then copy-sends into
 * the same open record — the exploit's exact choreography — is denied
 * until the record closes.  sendfile()-based flows are unaffected.
 */

#define SPLICE_F_MORE 4

struct ktls_sock_state {
	__u8  file_pages_open;   /* open record may hold file-backed pages */
	__u32 in_flight;         /* splice sendmsg currently executing */
	__u32 splice_syscalls;   /* splice()/sendfile() writing this socket now */
	__u64 denied;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, __u64);            /* struct socket * */
	__type(value, struct ktls_sock_state);
} ktls_socks SEC(".maps");

static __always_inline void emit_event_cookie(__u32 reason, __u64 cookie)
{
	struct block_event *evt;
	evt = bpf_ringbuf_reserve(&events, sizeof(*evt), 0);
	if (evt) {
		evt->pid = bpf_get_current_pid_tgid() >> 32;
		bpf_get_current_comm(evt->comm, sizeof(evt->comm));
		evt->reason = reason;
		evt->ts = bpf_ktime_get_ns();
		evt->cookie = cookie;
		bpf_ringbuf_submit(evt, 0);
	}
}

static __always_inline bool ktls_is_privileged(void)
{
	__u64 ug = bpf_get_current_uid_gid();

	if ((__u32)ug == 0)
		return true;

	struct task_struct *task = bpf_get_current_task_btf();
	if (!task)
		return false;

	const struct cred *cred = task->cred;
	if (!cred)
		return false;

	return !!(cred->cap_effective.cap[0] & (1U << CAP_SYS_ADMIN));
}

/*
 * True if any of the first pipe buffers holds a file-backed page.  Pipe
 * internals are read with bpf_core_read(): the pipe arrives via
 * file->private_data, which the verifier cannot treat as a trusted
 * pointer.  Page-cache pages have an aligned address_space pointer in
 * page->mapping; anonymous (vmsplice'd user memory) pages carry
 * PAGE_MAPPING_ANON in bit 0 and slab/net-frag pages have no mapping.
 */
static __always_inline bool ktls_pipe_has_file_pages(struct pipe_inode_info *pipe)
{
	unsigned int head, tail, ring_size, occupancy;
	struct pipe_buffer *bufs;
	unsigned int i;

	if (!pipe)
		return false;
	if (bpf_core_read(&head, sizeof(head), &pipe->head) < 0)
		return false;
	if (bpf_core_read(&tail, sizeof(tail), &pipe->tail) < 0)
		return false;
	if (bpf_core_read(&ring_size, sizeof(ring_size), &pipe->ring_size) < 0)
		return false;
	if (bpf_core_read(&bufs, sizeof(bufs), &pipe->bufs) < 0)
		return false;
	if (!bufs || ring_size == 0 || ring_size > 1024)
		return false;

	occupancy = head - tail;
	if (occupancy > 16)
		occupancy = 16;

	for (i = 0; i < 16; i++) {
		unsigned int idx = tail + i;
		struct pipe_buffer *pb;
		struct page *pg;
		void *mapping;

		if (i >= occupancy)
			break;
		if (idx >= ring_size)
			idx -= ring_size;
		if (idx >= ring_size)
			continue;

		pb = bufs + idx;
		if (bpf_core_read(&pg, sizeof(pg), &pb->page) < 0 || !pg)
			continue;
		if (bpf_core_read(&mapping, sizeof(mapping), &pg->mapping) < 0)
			continue;
		if (mapping && !((unsigned long)mapping & 0x3))
			return true;
	}
	return false;
}

/* track sockets that enable kTLS TX */
SEC("lsm/socket_setsockopt")
int BPF_PROG(ktls_track, struct socket *sock, int level,
	     int optname, int ret)
{
	if (ret)
		return ret;

	if (level != SOL_TLS || optname != TLS_TX)
		return 0;

	__u64 key = (__u64)sock;
	struct ktls_sock_state st = {};

	bpf_map_update_elem(&ktls_socks, &key, &st, BPF_ANY);
	return 0;
}

/* enforcement point */
SEC("lsm/socket_sendmsg")
int BPF_PROG(ktls_sendmsg, struct socket *sock, struct msghdr *msg,
	     int size, int ret)
{
	__u64 key = (__u64)sock;
	struct ktls_sock_state *st;

	st = bpf_map_lookup_elem(&ktls_socks, &key);
	if (!st)
		return ret;

	__u32 flags = msg->msg_flags;

	if (flags & MSG_SPLICE_PAGES) {
		/* splice()/sendfile() is putting the caller's pages into the
		 * record.  The fexit/sock_sendmsg program below pairs the
		 * in-flight counter.  A splice sendmsg without MSG_MORE
		 * closes the record: any file-backed pages in it are gone.
		 */
		__sync_fetch_and_add(&st->in_flight, 1);
		if (!(flags & MSG_MORE))
			st->file_pages_open = 0;
		return ret;
	}

	/* plain copy-send() */
	if (ktls_is_privileged()) {
		st->file_pages_open = 0;
		return ret;
	}

	/* copy into a record that may hold file-backed pages: the Dirty
	 * Wrap primitive (deterministic route and its variants). */
	if (st->file_pages_open) {
		__sync_fetch_and_add(&st->denied, 1);
		emit_event_cookie(BLOCK_REASON_KTLS_MORE, key);
		return -EPERM;
	}
	/* copy racing an in-flight splice sendmsg (>= 6.5) */
	if (st->in_flight) {
		__sync_fetch_and_add(&st->denied, 1);
		emit_event_cookie(BLOCK_REASON_KTLS_INFLIGHT, key);
		return -EPERM;
	}
	/* copy while a splice()/sendfile() syscall is writing this socket
	 * (the race route; on pre-6.5 sendpage kernels it is the only
	 * visible splice signal).  No legitimate single-writer kTLS socket
	 * sends and transfers concurrently. */
	if (st->splice_syscalls) {
		__sync_fetch_and_add(&st->denied, 1);
		emit_event_cookie(BLOCK_REASON_KTLS_SYSCALL, key);
		return -EPERM;
	}
	return ret;
}

/* pair the MSG_SPLICE_PAGES in-flight counter */
SEC("fexit/sock_sendmsg")
int BPF_PROG(ktls_sendmsg_done, struct socket *sock, struct msghdr *msg,
	     int ret)
{
	if (!(msg->msg_flags & MSG_SPLICE_PAGES))
		return 0;

	__u64 key = (__u64)sock;
	struct ktls_sock_state *st;

	st = bpf_map_lookup_elem(&ktls_socks, &key);
	if (!st)
		return 0;

	__sync_fetch_and_add(&st->in_flight, -1);
	return 0;
}

/* drop state when the socket dies */
SEC("fexit/sock_release")
int BPF_PROG(ktls_release, struct socket *sock, int ret)
{
	__u64 key = (__u64)sock;

	bpf_map_delete_elem(&ktls_socks, &key);
	return 0;
}

/*
 * Brackets for zero-copy transfers into tracked kTLS sockets.  For socket
 * destinations `out->private_data` is the struct socket *, which doubles
 * as the map key; any other destination simply misses the lookup.
 *
 * Entering such a transfer: count it (race-route enforcement) and, when
 * the source pipe holds file-backed pages, mark the socket — the record
 * is about to contain page-cache pages.  Leaving it: uncount and clear
 * the mark when the record provably closed (see ktls_bracket_exit).
 */
static __always_inline void ktls_bracket_enter(void *pipe_ptr,
					       struct file *out)
{
	__u64 key = (__u64)out->private_data;
	struct ktls_sock_state *st;

	st = bpf_map_lookup_elem(&ktls_socks, &key);
	if (!st)
		return;

	__sync_fetch_and_add(&st->splice_syscalls, 1);
	if (ktls_pipe_has_file_pages((struct pipe_inode_info *)pipe_ptr))
		st->file_pages_open = 1;
}

/*
 * Leaving it: uncount, and clear the mark when the record provably
 * closed.  On pre-6.5 sendpage kernels (where generic_splice_sendpage
 * exists) a completed splice always closes the record — the last page
 * closes it, which is why the race route there needs a send to land
 * between two pages — so its bracket clears unconditionally.  On >= 6.5
 * (do_splice only) the record survives the syscall when the caller
 * passed SPLICE_F_MORE, so the mark is kept only in that case.
 */
static __always_inline void ktls_bracket_exit(struct file *out,
					      __u32 flags, bool always_clear)
{
	__u64 key = (__u64)out->private_data;
	struct ktls_sock_state *st;

	st = bpf_map_lookup_elem(&ktls_socks, &key);
	if (!st)
		return;

	if (st->splice_syscalls)
		__sync_fetch_and_add(&st->splice_syscalls, -1);
	if (always_clear || !(flags & SPLICE_F_MORE))
		st->file_pages_open = 0;
}

/* do_splice(): every splice() syscall (including io_uring) */
SEC("fentry/do_splice")
int BPF_PROG(ktls_splice_enter, struct file *in, void *off_in,
	     struct file *out, void *off_out, __u64 len, __u32 flags)
{
	ktls_bracket_enter(in->private_data, out);
	return 0;
}

SEC("fexit/do_splice")
int BPF_PROG(ktls_splice_exit, struct file *in, void *off_in,
	     struct file *out, void *off_out, __u64 len, __u32 flags,
	     int ret)
{
	ktls_bracket_exit(out, flags, false);
	return 0;
}

/* generic_splice_sendpage(): the socket ->splice_write on pre-6.5
 * kernels; funnels both splice() and sendfile() */
SEC("fentry/generic_splice_sendpage")
int BPF_PROG(ktls_sendpage_enter, void *pipe, struct file *out, void *ppos,
	     __u64 len, __u32 flags)
{
	ktls_bracket_enter(pipe, out);
	return 0;
}

SEC("fexit/generic_splice_sendpage")
int BPF_PROG(ktls_sendpage_exit, void *pipe, struct file *out, void *ppos,
	     __u64 len, __u32 flags, int ret)
{
	ktls_bracket_exit(out, flags, true);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
