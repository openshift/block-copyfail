#include <stdio.h>
#include <stdlib.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>
#include <sys/utsname.h>
#include <time.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "mitigations.h"
#include "mitigations.skel.h"

static volatile sig_atomic_t running = 1;

static void sig_handler(int sig)
{
	running = 0;
}

struct mitigation_flags {
	int copyfail;
	int rxrpc;
	int udp_splice;
	int espintcp;
	int udp_encap;
	int ktls;
};

static void enable_all_default(struct mitigation_flags *f)
{
	f->copyfail = 1;
	f->udp_splice = f->udp_encap = 1;
	f->espintcp = 1;
	f->rxrpc = 0;
	f->ktls = 1;
}

static void enable_all_cves(struct mitigation_flags *f)
{
	enable_all_default(f);
	f->rxrpc = 1;
}

static void parse_mitigations(struct mitigation_flags *f)
{
	const char *env = getenv("MITIGATIONS");

	if (!env || !*env || strcmp(env, "all") == 0) {
		enable_all_default(f);
		return;
	}

	f->copyfail = f->rxrpc = f->udp_splice = 0;
	f->espintcp = f->udp_encap = 0;
	f->ktls = 0;

	char buf[256];
	strncpy(buf, env, sizeof(buf) - 1);
	buf[sizeof(buf) - 1] = '\0';

	for (char *tok = strtok(buf, ","); tok; tok = strtok(NULL, ",")) {
		while (*tok == ' ') tok++;
		if (strcmp(tok, "all") == 0) {
			enable_all_default(f);
		} else if (strcmp(tok, "all-cves") == 0) {
			enable_all_cves(f);
		} else if (strcmp(tok, "CVE-2026-31431") == 0) {
			f->copyfail = 1;
		} else if (strcmp(tok, "CVE-2026-43284") == 0) {
			f->udp_splice = f->udp_encap = 1;
		} else if (strcmp(tok, "CVE-2026-43500") == 0) {
			f->rxrpc = 1;
		} else if (strcmp(tok, "CVE-2026-46300") == 0) {
			f->espintcp = 1;
		} else if (strcmp(tok, "CVE-2026-145930") == 0) {
			f->ktls = 1;
		} else {
			fprintf(stderr, "mitigation-loader: unknown mitigation '%s', ignoring\n", tok);
			fprintf(stderr, "  valid values: all, all-cves, CVE-2026-31431, CVE-2026-43284, CVE-2026-43500, CVE-2026-46300, CVE-2026-145930\n");
		}
	}
}

static int populate_init_net_ns(struct mitigations_bpf *skel)
{
	char link[64];
	ssize_t len = readlink("/proc/1/ns/net", link, sizeof(link) - 1);
	if (len < 0) {
		fprintf(stderr, "mitigation-loader: failed to read /proc/1/ns/net\n");
		return -1;
	}
	link[len] = '\0';

	__u32 inum = 0;
	if (sscanf(link, "net:[%u]", &inum) != 1) {
		fprintf(stderr, "mitigation-loader: failed to parse net ns inum from '%s'\n", link);
		return -1;
	}

	__u32 key = 0;
	int fd = bpf_map__fd(skel->maps.init_net_ns);
	if (bpf_map_update_elem(fd, &key, &inum, BPF_ANY)) {
		fprintf(stderr, "mitigation-loader: failed to populate init_net_ns map\n");
		return -1;
	}

	fprintf(stderr, "mitigation-loader: init net namespace inum=%u\n", inum);
	return 0;
}

static __u64 boot_time_ns;

/*
 * The kTLS brackets attach to functions that not every kernel carries
 * (generic_splice_sendpage was removed from mainline once splice_to_socket
 * took over).  Loading a program whose attach target is missing fails the
 * whole skeleton, so disable such programs before load.
 */
static int symbol_exists(const char *name)
{
	char line[512];
	FILE *f = fopen("/proc/kallsyms", "r");

	if (!f)
		return 1; /* assume present; load will fail loudly if not */

	while (fgets(line, sizeof(line), f)) {
		char *p = strchr(line, ' ');
		if (!p)
			continue;
		p = strchr(p + 1, ' ');
		if (!p)
			continue;
		p++;
		if (strncmp(p, name, strlen(name)) == 0) {
			char c = p[strlen(name)];
			if (c == '\n' || c == '\0' || c == '\t') {
				fclose(f);
				return 1;
			}
		}
	}
	fclose(f);
	return 0;
}

static int handle_event(void *ctx, void *data, size_t len)
{
	if (len < sizeof(struct block_event))
		return 0;

	struct block_event *evt = data;
	time_t event_sec = (evt->ts + boot_time_ns) / 1000000000ULL;
	struct tm *tm = localtime(&event_sec);
	char ts[32];
	const char *what;

	strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", tm);
	switch (evt->reason) {
	case BLOCK_REASON_COPYFAIL:   what = "CVE-2026-31431 AF_ALG AEAD bind";         break;
	case BLOCK_REASON_RXRPC:      what = "CVE-2026-43500 AF_RXRPC socket";          break;
	case BLOCK_REASON_UDP_SPLICE: what = "CVE-2026-43284 UDP MSG_SPLICE_PAGES";     break;
	case BLOCK_REASON_ESPINTCP:   what = "CVE-2026-46300 TCP_ULP espintcp";         break;
	case BLOCK_REASON_UDP_ENCAP:  what = "CVE-2026-43284 UDP_ENCAP from container"; break;
	case BLOCK_REASON_KTLS_MORE:     what = "CVE-2026-145930 kTLS copy into record with file pages";  break;
	case BLOCK_REASON_KTLS_INFLIGHT: what = "CVE-2026-145930 kTLS copy racing splice sendmsg";      break;
	case BLOCK_REASON_KTLS_SYSCALL:  what = "CVE-2026-145930 kTLS copy during splice/sendfile";     break;
	default:                      what = "unknown";                  break;
	}
	fprintf(stderr, "mitigation-loader: BLOCKED %s pid=%-8u comm=%.*s time=%s\n",
		what, evt->pid, 16, evt->comm, ts);
	return 0;
}

int main(int argc, char **argv)
{
	struct mitigations_bpf *skel;
	struct ring_buffer *rb;
	struct mitigation_flags flags;

	parse_mitigations(&flags);

	if (!flags.copyfail && !flags.rxrpc && !flags.udp_splice &&
	    !flags.espintcp && !flags.udp_encap && !flags.ktls) {
		fprintf(stderr, "mitigation-loader: no mitigations enabled, exiting\n");
		return 1;
	}

	skel = mitigations_bpf__open();
	if (!skel) {
		fprintf(stderr, "mitigation-loader: failed to open BPF skeleton\n");
		return 1;
	}

	if (!flags.copyfail)
		bpf_program__set_autoattach(skel->progs.block_copyfail, false);
	if (!flags.rxrpc)
		bpf_program__set_autoattach(skel->progs.block_rxrpc, false);
	if (!flags.udp_splice)
		bpf_program__set_autoattach(skel->progs.block_udp_splice, false);
	if (!flags.espintcp) {
		bpf_program__set_autoattach(skel->progs.tp_setsockopt, false);
		bpf_program__set_autoattach(skel->progs.block_espintcp, false);
	}
	if (!flags.udp_encap)
		bpf_program__set_autoattach(skel->progs.block_udp_encap, false);
	/* The kTLS mitigation reads pipe and page internals via CO-RE and
	 * attaches to functions that not every kernel carries.  Both are
	 * only validated on kernels >= 5.14 (RHEL 9+); on older generations
	 * (RHEL 8 / 4.18) a failed relocation or missing symbol would fail
	 * the whole skeleton load, taking the other mitigations down with
	 * it.  Skip kTLS there. */
	if (flags.ktls) {
		struct utsname uts;
		if (uname(&uts) == 0) {
			int major = 0;
			sscanf(uts.release, "%d", &major);
			if (major < 5) {
				flags.ktls = 0;
				fprintf(stderr, "mitigation-loader: kernel %s: CVE-2026-145930 mitigation untested on this kernel generation, disabling it\n",
					uts.release);
			}
		}
	}
	if (!flags.ktls) {
		bpf_program__set_autoload(skel->progs.ktls_track, false);
		bpf_program__set_autoload(skel->progs.ktls_sendmsg, false);
		bpf_program__set_autoload(skel->progs.ktls_sendmsg_done, false);
		bpf_program__set_autoload(skel->progs.ktls_release, false);
		bpf_program__set_autoload(skel->progs.ktls_splice_enter, false);
		bpf_program__set_autoload(skel->progs.ktls_splice_exit, false);
		bpf_program__set_autoload(skel->progs.ktls_sendpage_enter, false);
		bpf_program__set_autoload(skel->progs.ktls_sendpage_exit, false);
	} else {
		/* The fentry/fexit brackets target functions that not every
		 * kernel carries.  Keep the core LSM enforcement and drop
		 * only the missing brackets (on >= 6.5 MSG_SPLICE_PAGES makes
		 * them redundant anyway). */
		if (!symbol_exists("do_splice")) {
			bpf_program__set_autoload(skel->progs.ktls_splice_enter, false);
			bpf_program__set_autoload(skel->progs.ktls_splice_exit, false);
			fprintf(stderr, "mitigation-loader: do_splice not found; splice() bracket disabled\n");
		}
		if (!symbol_exists("generic_splice_sendpage")) {
			bpf_program__set_autoload(skel->progs.ktls_sendpage_enter, false);
			bpf_program__set_autoload(skel->progs.ktls_sendpage_exit, false);
			fprintf(stderr, "mitigation-loader: generic_splice_sendpage not found; sendpage bracket disabled\n");
		}
		if (!symbol_exists("sock_release")) {
			bpf_program__set_autoload(skel->progs.ktls_release, false);
			fprintf(stderr, "mitigation-loader: sock_release not found; kTLS socket cleanup disabled\n");
		}
	}

	if (mitigations_bpf__load(skel)) {
		fprintf(stderr, "mitigation-loader: failed to load BPF programs\n");
		mitigations_bpf__destroy(skel);
		return 1;
	}

	if (flags.udp_encap && populate_init_net_ns(skel)) {
		mitigations_bpf__destroy(skel);
		return 1;
	}

	if (mitigations_bpf__attach(skel)) {
		fprintf(stderr, "mitigation-loader: failed to attach BPF programs\n");
		mitigations_bpf__destroy(skel);
		return 1;
	}

	fprintf(stderr, "mitigation-loader: active mitigations:");
	if (flags.copyfail)   fprintf(stderr, " CVE-2026-31431");
	if (flags.udp_splice || flags.udp_encap)
		fprintf(stderr, " CVE-2026-43284");
	if (flags.rxrpc)      fprintf(stderr, " CVE-2026-43500");
	if (flags.espintcp)   fprintf(stderr, " CVE-2026-46300");
	if (flags.ktls)       fprintf(stderr, " CVE-2026-145930");
	fprintf(stderr, "\n");

	rb = ring_buffer__new(bpf_map__fd(skel->maps.events),
			      handle_event, NULL, NULL);
	if (!rb) {
		fprintf(stderr, "mitigation-loader: failed to create ring buffer\n");
		mitigations_bpf__destroy(skel);
		return 1;
	}

	struct timespec rt, bt;
	clock_gettime(CLOCK_REALTIME, &rt);
	clock_gettime(CLOCK_BOOTTIME, &bt);
	boot_time_ns = (__u64)rt.tv_sec * 1000000000ULL + rt.tv_nsec
		     - (__u64)bt.tv_sec * 1000000000ULL - bt.tv_nsec;

	signal(SIGINT, sig_handler);
	signal(SIGTERM, sig_handler);

	while (running)
		ring_buffer__poll(rb, 250);

	fprintf(stderr, "mitigation-loader: detaching\n");
	ring_buffer__free(rb);
	mitigations_bpf__destroy(skel);
	return 0;
}
