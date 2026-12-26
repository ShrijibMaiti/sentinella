// Watches TLS handshakes made through OpenSSL, and outgoing TCP connections. It only reads.
//
// A handshake may take several calls on a non-blocking socket, so its state is kept per SSL
// object, while `calls` says which object a thread is working on right now.
#include <linux/bpf.h>
#include <linux/ptrace.h>
#include <linux/types.h>

#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

// Reading user memory and kernel structs is reserved for GPL-compatible programs.
char LICENSE[] SEC("license") = "Dual MIT/GPL";

#define AF_INET 2
#define AF_INET6 10
#define RECORD_HEADER 5
#define HANDSHAKE_RECORD 22
#define SERVER_HELLO 2
#define HELLO_BYTES 160
#define MAX_PID_LEVELS 8
#define RSA_PKCS1_PSS_PADDING 6
#define BIO_TYPE_SSL 0x207

// The few kernel fields needed. Their offsets are fixed up for the running kernel at load time.
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct ns_common {
	unsigned int inum;
};
struct net {
	struct ns_common ns;
};
typedef struct {
	struct net *net;
} possible_net_t;
struct in6_addr {
	__u8 bytes[16];
};
struct sock_common {
	__be32 skc_daddr;
	__be32 skc_rcv_saddr;
	__be16 skc_dport;
	__u16 skc_num;
	unsigned short skc_family;
	possible_net_t skc_net;
	struct in6_addr skc_v6_daddr;
	struct in6_addr skc_v6_rcv_saddr;
};
struct sock {
	struct sock_common __sk_common;
};
struct pid_namespace {
	struct ns_common ns;
};
struct upid {
	int nr;
	struct pid_namespace *ns;
};
struct pid {
	unsigned int level;
	struct upid numbers[1];
};
struct task_struct {
	struct task_struct *group_leader;
	struct pid *thread_pid;
};
#pragma clang attribute pop

// Keep in step with `RawEvent` in loader.rs.
struct event {
	// As seen from the agent's PID namespace. 0 if not visible there.
	__u32 pid;
	__u32 netns;
	// IPv4 addresses are IPv6-mapped.
	__u8 local[16];
	__u8 remote[16];
	__u16 local_port;
	__u16 remote_port;
	__u8 is_handshake;
	__u8 is_server;
	__u8 rsa_pss;
	__u8 has_address;
	__u32 hello_length;
	__u32 signature_length;
	// Start of the ServerHello: version, cipher suite and, in TLS 1.3, the group.
	__u8 hello[HELLO_BYTES];
	// Last group OpenSSL looked up after the ServerHello, which in TLS 1.2 is the one used.
	char group[32];
	char digest[16];
	// Set once reported, so that reads and writes of application data cost next to nothing.
	__u32 finished;
	// Whether the server's private key was used, and whether a PKCS#11 module used it.
	__u8 key_used;
	__u8 key_in_module;
	__u8 padding[2];
};

struct call {
	__u64 ssl;
	// How many BIO_read calls deep the thread is.
	__u64 reads;
	// Arguments that are only worth reading once the function returns.
	__u64 read_buffer;
	__u64 signature_length;
	// Whether the signature being set up is the server's own.
	__u64 relevant;
};

struct handshake_key {
	__u64 ssl;
	__u64 process;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240);
	__type(key, __u64);
	__type(value, struct call);
} calls SEC(".maps");

// Least recently used, so abandoned handshakes make way for new ones.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 10240);
	__type(key, struct handshake_key);
	__type(value, struct event);
} handshakes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 20);
} events SEC(".maps");

// Inode of the agent's PID namespace, set before loading.
const volatile __u32 agent_pid_ns = 0;
static const struct event empty = {};

static __always_inline struct call *current_call(void)
{
	__u64 thread = bpf_get_current_pid_tgid();
	return bpf_map_lookup_elem(&calls, &thread);
}

static __always_inline struct event *handshake_of(struct call *call)
{
	if (!call)
		return 0;
	struct handshake_key key = { call->ssl, bpf_get_current_pid_tgid() >> 32 };
	return bpf_map_lookup_elem(&handshakes, &key);
}

static __always_inline __u32 visible_pid(void)
{
	struct task_struct *task = (void *)bpf_get_current_task();
	struct pid *pid = BPF_CORE_READ(task, group_leader, thread_pid);
	unsigned int level = BPF_CORE_READ(pid, level);
	void *numbers = (void *)pid + bpf_core_field_offset(struct pid, numbers);

	for (unsigned int i = 0; i < MAX_PID_LEVELS; i++) {
		// Keeps clang from folding both limits into one that the verifier cannot follow.
		barrier_var(level);
		if (i > level)
			break;
		struct upid *number = numbers + i * bpf_core_type_size(struct upid);
		if (BPF_CORE_READ(number, ns, ns.inum) == agent_pid_ns)
			return BPF_CORE_READ(number, nr);
	}
	return 0;
}

static __always_inline void read_socket(struct event *event, struct sock *sk)
{
	unsigned short family = BPF_CORE_READ(sk, __sk_common.skc_family);
	if (family == AF_INET) {
		__be32 local = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr);
		__be32 remote = BPF_CORE_READ(sk, __sk_common.skc_daddr);
		event->local[10] = event->local[11] = 0xff;
		event->remote[10] = event->remote[11] = 0xff;
		__builtin_memcpy(&event->local[12], &local, 4);
		__builtin_memcpy(&event->remote[12], &remote, 4);
	} else if (family == AF_INET6) {
		BPF_CORE_READ_INTO(&event->local, sk, __sk_common.skc_v6_rcv_saddr);
		BPF_CORE_READ_INTO(&event->remote, sk, __sk_common.skc_v6_daddr);
	} else {
		return;
	}
	event->local_port = BPF_CORE_READ(sk, __sk_common.skc_num);
	event->remote_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
	event->netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
	event->has_address = 1;
}

// OpenSSL reads a record's header and body separately, so `data` may start at either.
static __always_inline void note_server_hello(struct event *event, const void *data, int length,
					      __u8 is_server)
{
	// Up to the first half of the ServerHello's random.
	__u8 head[RECORD_HEADER + 22];
	if (length < (int)sizeof(head) || bpf_probe_read_user(head, sizeof(head), data))
		return;
	__u8 *message = head;
	if (head[0] == HANDSHAKE_RECORD && head[1] == 3) {
		message = head + RECORD_HEADER;
		data += RECORD_HEADER;
		length -= RECORD_HEADER;
	}
	if (message[0] != SERVER_HELLO || message[4] != 3 || message[5] > 3)
		return;
	// The same message comes by again when OpenSSL flushes its buffer to the socket.
	if (event->hello_length && !__builtin_memcmp(message + 6, event->hello + 6, 16))
		return;
	__u32 wanted = length;
	if (wanted > HELLO_BYTES)
		wanted = HELLO_BYTES;
	if (bpf_probe_read_user(event->hello, wanted, data))
		return;
	event->hello_length = wanted;
	event->is_server = is_server;
	// Anything seen so far was an offer, not what the server chose.
	__builtin_memset(event->group, 0, sizeof(event->group));
	event->signature_length = 0;
	event->key_used = 0;
	event->key_in_module = 0;
}

static __always_inline int enter(__u64 ssl, int may_restart)
{
	__u64 thread = bpf_get_current_pid_tgid();
	struct call call = { .ssl = ssl };
	struct handshake_key key = { call.ssl, thread >> 32 };
	struct event *event = bpf_map_lookup_elem(&handshakes, &key);

	if (event && event->finished && !may_restart)
		return 0;
	if (!event || event->finished)
		bpf_map_update_elem(&handshakes, &key, &empty, BPF_ANY);
	bpf_map_update_elem(&calls, &thread, &call, BPF_ANY);
	return 0;
}

SEC("uprobe")
int handshake_enter(struct pt_regs *ctx)
{
	return enter(PT_REGS_PARM1(ctx), 1);
}

// Many programs never ask for a handshake: the first read or write does it.
SEC("uprobe")
int transfer_enter(struct pt_regs *ctx)
{
	return enter(PT_REGS_PARM1(ctx), 0);
}

// All of these functions return a positive number only once the handshake is done.
static __always_inline int leave(struct pt_regs *ctx)
{
	__u64 thread = bpf_get_current_pid_tgid();
	struct event *event = handshake_of(current_call());

	if (event && (int)PT_REGS_RC(ctx) > 0) {
		event->finished = 1;
		// Empty if the handshake took place before the probe was attached.
		if (event->hello_length) {
			event->is_handshake = 1;
			event->pid = visible_pid();
			bpf_ringbuf_output(&events, event, sizeof(*event), 0);
		}
	}
	bpf_map_delete_elem(&calls, &thread);
	return 0;
}

SEC("uretprobe")
int call_return(struct pt_regs *ctx)
{
	return leave(ctx);
}

// The address may be reused for a new connection.
SEC("uprobe")
int ssl_free(struct pt_regs *ctx)
{
	struct handshake_key key = { PT_REGS_PARM1(ctx), bpf_get_current_pid_tgid() >> 32 };
	bpf_map_delete_elem(&handshakes, &key);
	return 0;
}

SEC("uprobe")
int bio_write(struct pt_regs *ctx)
{
	struct event *event = handshake_of(current_call());
	if (event)
		note_server_hello(event, (void *)PT_REGS_PARM2(ctx), PT_REGS_PARM3(ctx), 1);
	return 0;
}

// The SSL object inside an SSL BIO, or 0 for any other BIO. These structs are private to OpenSSL
// but have the same layout in all of 3.x.
static __always_inline __u64 ssl_of_bio(__u64 bio)
{
	struct {
		__u64 library_context, method, callbacks[3];
		__u32 state[5];
		__u64 data;
	} head;
	int type;
	__u64 ssl;
	if (bpf_probe_read_user(&head, sizeof(head), (void *)bio) ||
	    bpf_probe_read_user(&type, sizeof(type), (void *)head.method) ||
	    type != BIO_TYPE_SSL || bpf_probe_read_user(&ssl, sizeof(ssl), (void *)head.data))
		return 0;
	return ssl;
}

// Called by OpenSSL to read from the network, and by programs to read from an SSL BIO, which
// does what SSL_read does without calling it.
SEC("uprobe")
int bio_read_enter(struct pt_regs *ctx)
{
	struct call *call = current_call();
	if (call) {
		call->reads++;
		call->read_buffer = PT_REGS_PARM2(ctx);
		return 0;
	}
	__u64 ssl = ssl_of_bio(PT_REGS_PARM1(ctx));
	return ssl ? enter(ssl, 0) : 0;
}

SEC("uretprobe")
int bio_read_return(struct pt_regs *ctx)
{
	struct call *call = current_call();
	if (!call)
		return 0;
	if (!call->reads)
		return leave(ctx);
	call->reads--;
	struct event *event = handshake_of(call);
	if (event)
		note_server_hello(event, (void *)call->read_buffer, PT_REGS_RC(ctx), 0);
	return 0;
}

SEC("uprobe")
int set_group_name(struct pt_regs *ctx)
{
	struct event *event = handshake_of(current_call());
	if (event)
		bpf_probe_read_user_str(event->group, sizeof(event->group),
					(void *)PT_REGS_PARM2(ctx));
	return 0;
}

// With mutual TLS both sides sign and verify. Only the server's signature is of interest: the
// server makes it, the client checks it.
static __always_inline int start_signature(struct pt_regs *ctx, __u8 by_server)
{
	struct call *call = current_call();
	struct event *event = handshake_of(call);
	if (!event)
		return 0;
	call->relevant = event->hello_length && event->is_server == by_server;
	if (call->relevant) {
		event->rsa_pss = 0;
		__builtin_memset(event->digest, 0, sizeof(event->digest));
		// NULL for algorithms with a built-in digest, which leaves it empty.
		bpf_probe_read_user_str(event->digest, sizeof(event->digest),
					(void *)PT_REGS_PARM3(ctx));
	}
	return 0;
}

SEC("uprobe")
int sign_init(struct pt_regs *ctx)
{
	return start_signature(ctx, 1);
}

SEC("uprobe")
int verify_init(struct pt_regs *ctx)
{
	return start_signature(ctx, 0);
}

SEC("uprobe")
int set_rsa_padding(struct pt_regs *ctx)
{
	struct call *call = current_call();
	struct event *event = handshake_of(call);
	if (event && call->relevant)
		event->rsa_pss = (int)PT_REGS_PARM2(ctx) == RSA_PKCS1_PSS_PADDING;
	return 0;
}

SEC("uprobe")
int sign_enter(struct pt_regs *ctx)
{
	struct call *call = current_call();
	if (call)
		call->signature_length = PT_REGS_PARM3(ctx);
	return 0;
}

SEC("uretprobe")
int sign_return(struct pt_regs *ctx)
{
	struct call *call = current_call();
	struct event *event = handshake_of(call);
	__u64 length;
	if (event && call->relevant && event->is_server &&
	    !bpf_probe_read_user(&length, sizeof(length), (void *)call->signature_length)) {
		event->signature_length = length;
		event->key_used = 1;
	}
	return 0;
}

static __always_inline struct event *server_handshake(void)
{
	struct event *event = handshake_of(current_call());
	return event && event->hello_length && event->is_server ? event : 0;
}

// In TLS 1.2 with RSA key transport, the server decrypts the session secret instead of signing.
SEC("uprobe")
int decrypt(struct pt_regs *ctx)
{
	struct event *event = server_handshake();
	if (event)
		event->key_used = 1;
	return 0;
}

// A PKCS#11 module about to sign or decrypt. On the server's side of a handshake that is the
// server's own key at work, which then lives in the module rather than in a file.
SEC("uprobe")
int cryptoki_use(struct pt_regs *ctx)
{
	struct event *event = server_handshake();
	if (event)
		event->key_used = event->key_in_module = 1;
	return 0;
}

// The certificate chain is checked before the handshake signature, so the last one wins.
SEC("uprobe")
int verify(struct pt_regs *ctx)
{
	struct call *call = current_call();
	struct event *event = handshake_of(call);
	if (event && call->relevant && !event->is_server)
		event->signature_length = PT_REGS_PARM3(ctx);
	return 0;
}

// Every handshake sends something, so this finds the socket whatever wraps it.
SEC("kprobe")
int tcp_sendmsg(struct pt_regs *ctx)
{
	struct event *event = handshake_of(current_call());
	if (event && !event->has_address)
		read_socket(event, (struct sock *)PT_REGS_PARM1(ctx));
	return 0;
}

SEC("kprobe")
int tcp_connect(struct pt_regs *ctx)
{
	struct event *event = bpf_ringbuf_reserve(&events, sizeof(*event), 0);
	if (!event)
		return 0;
	__builtin_memset(event, 0, sizeof(*event));
	event->pid = visible_pid();
	read_socket(event, (struct sock *)PT_REGS_PARM1(ctx));
	bpf_ringbuf_submit(event, 0);
	return 0;
}
