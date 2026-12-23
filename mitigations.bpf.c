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
 * — a carefully arranged copy-send() can land in those pages (CVE-2026-145930).
 *
 * Unlike the other mitigations in this file, blocking the syscall outright
 * (setsockopt(TLS_TX) or splices into kTLS sockets) would break legitimate
 * kTLS users: nginx/Envoy-style sendfile over kTLS, and the kernel-internal
 * kTLS of NVMe/TCP TLS and NFS over TLS.  Instead this tracks kTLS sockets
 * and denies only the flaw's invariant: a copy-send landing in a record that
 * a zero-copy transfer is building or holding open, for an unprivileged
 * caller.
 *
 * Hooks:
 *   lsm/socket_setsockopt     track sockets enabling kTLS TX (SOL_TLS/TLS_TX)
 *   lsm/socket_sendmsg        enforcement point (deny copy-send described above)
 *   fexit/sock_sendmsg        pairs the MSG_SPLICE_PAGES in-flight counter
 *   fentry+fexit/do_splice    brackets every splice() syscall writing a
 *                             tracked socket (pre-6.5 sendpage kernels)
 *   fentry+fexit/generic_splice_sendpage
 *                             brackets the socket ->splice_write funnel on
 *                             pre-6.5 kernels; covers splice() and sendfile()
 *   fexit/sock_release        drops state when the socket dies
 *
 * On kernels >= 6.5, splice()/sendfile() into a socket pass through
 * sock_sendmsg() with MSG_SPLICE_PAGES, so the LSM hook sees them directly
 * (MSG_MORE reflects SPLICE_F_MORE).  On older kernels (e.g. RHEL9 5.14) the
 * transfer goes through ->sendpage, invisible to lsm/socket_sendmsg, and only
 * the syscall brackets see it.  The race route of the public PoC requires the
 * helper thread's send() to land between two pages of exactly such a
 * transfer, so the brackets close it there.
 *
 * uid 0 / CAP_SYS_ADMIN callers are exempt, keeping root services and the
 * kernel handshake upcall (tlshd, used by NVMe/TCP TLS and NFS over TLS) on
 * full kTLS behaviour.  The exploit is precisely an unprivileged caller.
 */

struct ktls_sock_state {
	__u32 last_splice_flags; /* msg_flags of the last MSG_SPLICE_PAGES sendmsg */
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
		 * record.  Remember it; the fexit/sock_sendmsg program below
		 * pairs the in-flight counter.
		 */
		st->last_splice_flags = flags;
		__sync_fetch_and_add(&st->in_flight, 1);
		return ret;
	}

	/* plain copy-send() */
	if (ktls_is_privileged()) {
		st->last_splice_flags = 0;
		return ret;
	}

	if (st->last_splice_flags & MSG_SPLICE_PAGES) {
		/* copy after a splice that kept the record open (MSG_MORE):
		 * the Dirty Wrap deterministic route (>= 6.5).  A splice that
		 * closed the record is the normal sendfile pattern; allow it.
		 */
		if (st->last_splice_flags & MSG_MORE) {
			__sync_fetch_and_add(&st->denied, 1);
			emit_event_cookie(BLOCK_REASON_KTLS_MORE, key);
			return -EPERM;
		}
		/* copy racing an in-flight splice sendmsg */
		if (st->in_flight) {
			__sync_fetch_and_add(&st->denied, 1);
			emit_event_cookie(BLOCK_REASON_KTLS_INFLIGHT, key);
			return -EPERM;
		}
		st->last_splice_flags = 0;
	}

	/* copy-send while a splice()/sendfile() syscall is writing this
	 * socket: the race route on pre-6.5 sendpage kernels (and a second
	 * line of defense on 6.5+).  No legitimate single-writer kTLS socket
	 * sends and transfers concurrently.
	 */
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
 * Bracket zero-copy transfers into tracked kTLS sockets.  `out->private_data`
 * is the struct socket * for socket files; for any other destination the map
 * lookup simply misses.  do_splice() covers every splice() syscall;
 * generic_splice_sendpage() is the socket ->splice_write on pre-6.5 kernels
 * and additionally funnels sendfile().  Both are optional: the loader
 * disables programs whose symbol is missing on the running kernel.
 */
static __always_inline void ktls_bracket_splice(struct file *out, int delta)
{
	__u64 key = (__u64)out->private_data;
	struct ktls_sock_state *st;

	st = bpf_map_lookup_elem(&ktls_socks, &key);
	if (!st)
		return;

	if (delta > 0) {
		__sync_fetch_and_add(&st->splice_syscalls, 1);
	} else if (st->splice_syscalls) {
		__sync_fetch_and_add(&st->splice_syscalls, -1);
	}
}

SEC("fentry/do_splice")
int BPF_PROG(ktls_splice_enter, struct file *in, void *off_in,
	     struct file *out, void *off_out, __u64 len, __u32 flags)
{
	ktls_bracket_splice(out, +1);
	return 0;
}

SEC("fexit/do_splice")
int BPF_PROG(ktls_splice_exit, struct file *in, void *off_in,
	     struct file *out, void *off_out, __u64 len, __u32 flags,
	     int ret)
{
	ktls_bracket_splice(out, -1);
	return 0;
}

SEC("fentry/generic_splice_sendpage")
int BPF_PROG(ktls_sendpage_enter, void *pipe, struct file *out, void *ppos,
	     __u64 len, __u32 flags)
{
	ktls_bracket_splice(out, +1);
	return 0;
}

SEC("fexit/generic_splice_sendpage")
int BPF_PROG(ktls_sendpage_exit, void *pipe, struct file *out, void *ppos,
	     __u64 len, __u32 flags, int ret)
{
	ktls_bracket_splice(out, -1);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
