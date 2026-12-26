// Gives a server that uses a dynamic OpenSSL 3.5 or newer a post-quantum key exchange, without
// touching the program. Loaded into it with LD_PRELOAD or /etc/ld.so.preload.
//
// The file `policy` next to this library has one byte per local TCP port. It stays mapped, so a
// change applies to the next connection, without a restart. Ports with a zero are left alone, and
// so is everything the program does as a client.
//
// How each handshake on a port with a policy went goes to the file `events` next to it, for the
// agent to pass on. Only a process that starts as the file's owner can write there, and those it
// starts in turn.
//
// Built without any library and without OpenSSL's headers, so that one binary fits every libc.
// Declarations from there are repeated here; they are part of OpenSSL's stable ABI.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

// Same values as in mod.rs.
enum policy { OFF, OFFER, PREFER, REQUIRE };
#define PORTS 65536

// Same layout as in events.rs.
#define SLOTS 4096
enum outcome { SUCCEEDED = 1, REFUSED, FAILED };
struct slot {
    // One more than the handshake's number once it is written, and 0 while it is.
    uint64_t sequence;
    uint32_t latency_us;
    // As the program knows it; 0 if it does not say.
    uint16_t port;
    // The TLS codepoint, 0 if none was agreed.
    uint16_t group;
    uint8_t outcome, unused[7];
};
struct events {
    // How many handshakes were ever written.
    uint64_t next;
    uint8_t unused[56];
    struct slot slots[SLOTS];
};
_Static_assert(sizeof(struct slot) == 24, "as in events.rs");
_Static_assert(sizeof(struct events) == 64 + SLOTS * 24, "as in events.rs");

#define HYBRID "X25519MLKEM768"

enum {
    SSL_CTRL_SET_GROUPS = 91,
    SSL_CTRL_SET_GROUPS_LIST = 92,
    SSL_CTRL_GET_SHARED_GROUP = 93,
    SSL_CTRL_SET_MIN_PROTO_VERSION = 123,
    SSL_CTRL_SET_MAX_PROTO_VERSION = 124,
    SSL_CTRL_GET_NEGOTIATED_GROUP = 134,
    TLS1_2 = 0x0303,
    TLS1_3 = 0x0304,
    CRYPTO_EX_INDEX_SSL = 0,
    CRYPTO_EX_INDEX_SSL_CTX = 1,
    SSL_ERROR_SSL = 1,
    SSL_ERROR_SYSCALL = 5,
    SSL_ERROR_ZERO_RETURN = 6,
    // Groups without a NID of their own, such as the hybrid ones, come as this and their codepoint.
    TLSEXT_NID_UNKNOWN = 0x1000000,
};

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef void free_ex_data(void *, void *, void *, int, long, void *);

static const volatile unsigned char *policies;
static struct events *events;

// A file next to this library, mapped whole. Reading past the end of a shorter file would kill
// the program.
static void *map(const char *name, size_t size, int writable) {
    char path[4096];
    Dl_info self;
    if (!dladdr(&policies, &self) || !self.dli_fname) return NULL;
    const char *slash = strrchr(self.dli_fname, '/');
    size_t length = slash ? (size_t)(slash + 1 - self.dli_fname) : 0;
    if (!length || length + strlen(name) + 1 > sizeof path) return NULL;
    memcpy(path, self.dli_fname, length);
    strcpy(path + length, name);
    int file = open(path, (writable ? O_RDWR : O_RDONLY) | O_CLOEXEC);
    if (file < 0) return NULL;
    void *mapped = NULL;
    if (lseek(file, 0, SEEK_END) == (off_t)size) {
        int protection = writable ? PROT_READ | PROT_WRITE : PROT_READ;
        mapped = mmap(NULL, size, protection, MAP_SHARED, file, 0);
        if (mapped == MAP_FAILED) mapped = NULL;
    }
    close(file);
    return mapped;
}

__attribute__((constructor)) static void map_files(void) {
    int saved = errno;
    policies = map("policy", PORTS, 0);
    if (policies) events = map("events", sizeof(struct events), 1);
    errno = saved;
}

// A plugin's libssl is not visible to everyone in the program, but can be asked for by name.
static void *find(const char *name) {
    void *function = dlsym(RTLD_NEXT, name);
    if (function) return function;
    void *library = dlopen("libssl.so.3", RTLD_LAZY | RTLD_NOLOAD);
    if (!library) return NULL;
    function = dlsym(library, name);
    dlclose(library);
    return function;
}

// Threads that look at the same time find the same.
#define ORIGINAL(name)                                                         \
    ({                                                                         \
        static __typeof__(&name) original;                                     \
        __typeof__(&name) found = __atomic_load_n(&original, __ATOMIC_RELAXED); \
        if (!found) {                                                          \
            found = (__typeof__(&name))find(#name);                            \
            __atomic_store_n(&original, found, __ATOMIC_RELAXED);              \
        }                                                                      \
        found;                                                                 \
    })

#define HOOK __attribute__((visibility("default")))
HOOK long SSL_CTX_ctrl(SSL_CTX *, int, long, void *);
HOOK int SSL_accept(SSL *);
HOOK int SSL_do_handshake(SSL *);
HOOK void SSL_set_accept_state(SSL *);
HOOK int SSL_read(SSL *, void *, int);
HOOK int SSL_read_ex(SSL *, void *, size_t, size_t *);
HOOK int SSL_peek(SSL *, void *, int);
HOOK int SSL_peek_ex(SSL *, void *, size_t, size_t *);
HOOK int SSL_write(SSL *, const void *, int);
HOOK int SSL_write_ex(SSL *, const void *, size_t, size_t *);

long SSL_ctrl(SSL *, int, long, void *);
int SSL_in_before(const SSL *);
int SSL_is_init_finished(const SSL *);
int SSL_get_error(const SSL *, int);
int SSL_get_fd(const SSL *);
SSL_CTX *SSL_get_SSL_CTX(const SSL *);
int SSL_set_ex_data(SSL *, int, void *);
void *SSL_get_ex_data(const SSL *, int);
int SSL_CTX_set_ex_data(SSL_CTX *, int, void *);
void *SSL_CTX_get_ex_data(const SSL_CTX *, int);
int CRYPTO_get_ex_new_index(int, long, void *, void *, void *, free_ex_data *);
const char *OBJ_nid2sn(int);
void ERR_clear_error(void);

static void forget(void *parent, void *item, void *data, int index, long l, void *p) {
    (void)parent, (void)data, (void)index, (void)l, (void)p;
    free(item);
}

// Where a context keeps the groups it was configured with, and a connection its handshake.
static int ex_index(int class) {
    static int indices[] = {-1, -1};
    static int lock;
    while (__atomic_exchange_n(&lock, 1, __ATOMIC_ACQUIRE)) usleep(1);
    if (indices[class] < 0)
        indices[class] = ORIGINAL(CRYPTO_get_ex_new_index)(class, 0, NULL, NULL, NULL, forget);
    int result = indices[class];
    __atomic_store_n(&lock, 0, __ATOMIC_RELEASE);
    return result;
}

// OpenSSL has no way to ask for them later.
static char *list_of(int command, long count, const void *groups) {
    if (command == SSL_CTRL_SET_GROUPS_LIST) return strdup(groups);
    char *list = calloc(count, 64);
    if (!list) return NULL;
    for (long i = 0; i < count; i++) {
        const char *name = ORIGINAL(OBJ_nid2sn)(((const int *)groups)[i]);
        if (!name || strlen(name) > 60) continue;
        if (*list) strcat(list, ":");
        strcat(list, name);
    }
    return list;
}

long SSL_CTX_ctrl(SSL_CTX *context, int command, long number, void *argument) {
    long result = ORIGINAL(SSL_CTX_ctrl)(context, command, number, argument);
    int sets_groups = command == SSL_CTRL_SET_GROUPS || command == SSL_CTRL_SET_GROUPS_LIST;
    if (sets_groups && result > 0 && argument) {
        int index = ex_index(CRYPTO_EX_INDEX_SSL_CTX);
        free(ORIGINAL(SSL_CTX_get_ex_data)(context, index));
        ORIGINAL(SSL_CTX_set_ex_data)(context, index, list_of(command, number, argument));
    }
    return result;
}

static int policy_for(const SSL *ssl, uint16_t *port) {
    struct sockaddr_storage address;
    socklen_t length = sizeof address;
    int type = 0, file = ORIGINAL(SSL_get_fd)(ssl);
    *port = 0;
    // Programs that move the bytes themselves do not say which connection this is. The agent sets
    // port 0 if there is only one it can be.
    if (file < 0) return policies[0];
    if (getsockname(file, (struct sockaddr *)&address, &length)) return OFF;
    length = sizeof type;
    if (getsockopt(file, SOL_SOCKET, SO_TYPE, &type, &length) || type != SOCK_STREAM) return OFF;
    switch (address.ss_family) {
    case AF_INET: *port = ntohs(((struct sockaddr_in *)&address)->sin_port); break;
    case AF_INET6: *port = ntohs(((struct sockaddr_in6 *)&address)->sin6_port); break;
    default: return OFF;
    }
    return policies[*port];
}

static uint64_t now(clockid_t clock) {
    struct timespec time;
    clock_gettime(clock, &time);
    return (uint64_t)time.tv_sec * 1000000000 + (uint64_t)time.tv_nsec;
}

struct handshake {
    uint64_t started;
    uint16_t port;
    uint8_t policy, reported;
};

// Remembers when the handshake started, once, so that its end can be reported.
static void track(SSL *ssl, int policy, uint16_t port) {
    if (!events) return;
    int index = ex_index(CRYPTO_EX_INDEX_SSL);
    if (ORIGINAL(SSL_get_ex_data)(ssl, index)) return;
    struct handshake *handshake = malloc(sizeof *handshake);
    if (!handshake) return;
    *handshake = (struct handshake){now(CLOCK_MONOTONIC), port, (uint8_t)policy, 0};
    if (!ORIGINAL(SSL_set_ex_data)(ssl, index, handshake)) free(handshake);
}

static uint16_t codepoint(int nid) {
    if (nid & TLSEXT_NID_UNKNOWN) return (uint16_t)nid;
    switch (nid) {
    case 415: return 23;   // secp256r1
    case 715: return 24;   // secp384r1
    case 716: return 25;   // secp521r1
    case 1034: return 29;  // X25519
    case 1035: return 30;  // X448
    case 1126: return 256; // ffdhe2048
    case 1127: return 257; // ffdhe3072
    case 1128: return 258; // ffdhe4096
    case 1129: return 259; // ffdhe6144
    case 1130: return 260; // ffdhe8192
    default: return 0;
    }
}

static void report(const struct handshake *handshake, int outcome, uint16_t group) {
    uint64_t latency = (now(CLOCK_MONOTONIC) - handshake->started) / 1000;
    uint64_t number = __atomic_fetch_add(&events->next, 1, __ATOMIC_RELAXED);
    struct slot *slot = &events->slots[number % SLOTS];
    // As a seqlock: the agent never takes a slot that changed while it read it.
    __atomic_store_n(&slot->sequence, 0, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    __atomic_store_n(&slot->latency_us, latency > UINT32_MAX ? UINT32_MAX : (uint32_t)latency, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->port, handshake->port, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->group, group, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->outcome, (uint8_t)outcome, __ATOMIC_RELAXED);
    __atomic_store_n(&slot->sequence, number + 1, __ATOMIC_RELEASE);
}

// After every call that may finish a handshake. Once it is reported, a look at one pointer.
static void observe(SSL *ssl, int result) {
    if (!events) return;
    struct handshake *handshake = ORIGINAL(SSL_get_ex_data)(ssl, ex_index(CRYPTO_EX_INDEX_SSL));
    if (!handshake || handshake->reported) return;
    int saved = errno;
    if (ORIGINAL(SSL_is_init_finished)(ssl)) {
        long nid = ORIGINAL(SSL_ctrl)(ssl, SSL_CTRL_GET_NEGOTIATED_GROUP, 0, NULL);
        handshake->reported = 1;
        report(handshake, SUCCEEDED, codepoint((int)nid));
    } else if (result <= 0) {
        int error = ORIGINAL(SSL_get_error)(ssl, result);
        // Anything else means that it goes on later.
        if (error == SSL_ERROR_SSL || error == SSL_ERROR_SYSCALL || error == SSL_ERROR_ZERO_RETURN) {
            // Only the hybrid group is left to share then, so the client offered none.
            long shared = ORIGINAL(SSL_ctrl)(ssl, SSL_CTRL_GET_SHARED_GROUP, -1, NULL);
            int refused = handshake->policy == REQUIRE && shared == 0;
            handshake->reported = 1;
            report(handshake, refused ? REFUSED : FAILED, 0);
        }
    }
    errno = saved;
}

static void apply(SSL *ssl) {
    if (!policies || !ORIGINAL(SSL_in_before)(ssl)) return;
    uint16_t port;
    int policy = policy_for(ssl, &port);
    if (policy != OFF) track(ssl, policy, port);
    __typeof__(&SSL_ctrl) control = ORIGINAL(SSL_ctrl);
    if (policy == REQUIRE) {
        control(ssl, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_3, NULL);
        if (control(ssl, SSL_CTRL_SET_GROUPS_LIST, 0, HYBRID) <= 0)
            // No version is left then: better no connection than a classical one.
            control(ssl, SSL_CTRL_SET_MAX_PROTO_VERSION, TLS1_2, NULL);
        return;
    }
    if (policy != OFFER && policy != PREFER) return;
    const char *groups =
        ORIGINAL(SSL_CTX_get_ex_data)(ORIGINAL(SSL_get_SSL_CTX)(ssl), ex_index(CRYPTO_EX_INDEX_SSL_CTX));
    // Since OpenSSL 3.5, the hybrid group comes first by default. Otherwise it was configured.
    if (!groups || strcasestr(groups, HYBRID)) return;
    char list[1024] = HYBRID;
    if (strlen(groups) + sizeof HYBRID + 1 > sizeof list) return;
    // Within a tuple, one that the client already sent a key for wins. An earlier tuple always wins.
    strcat(list, policy == PREFER ? "/" : ":");
    strcat(list, groups);
    if (control(ssl, SSL_CTRL_SET_GROUPS_LIST, 0, list) <= 0) ORIGINAL(ERR_clear_error)();
}

// Every server calls one of these before a handshake.
void SSL_set_accept_state(SSL *ssl) {
    ORIGINAL(SSL_set_accept_state)(ssl);
    apply(ssl);
}

int SSL_accept(SSL *ssl) {
    apply(ssl);
    int result = ORIGINAL(SSL_accept)(ssl);
    observe(ssl, result);
    return result;
}

int SSL_do_handshake(SSL *ssl) {
    int result = ORIGINAL(SSL_do_handshake)(ssl);
    observe(ssl, result);
    return result;
}

// A server may leave the handshake to its first read or write.
int SSL_read(SSL *ssl, void *buffer, int size) {
    int result = ORIGINAL(SSL_read)(ssl, buffer, size);
    observe(ssl, result);
    return result;
}

int SSL_read_ex(SSL *ssl, void *buffer, size_t size, size_t *done) {
    int result = ORIGINAL(SSL_read_ex)(ssl, buffer, size, done);
    observe(ssl, result);
    return result;
}

int SSL_peek(SSL *ssl, void *buffer, int size) {
    int result = ORIGINAL(SSL_peek)(ssl, buffer, size);
    observe(ssl, result);
    return result;
}

int SSL_peek_ex(SSL *ssl, void *buffer, size_t size, size_t *done) {
    int result = ORIGINAL(SSL_peek_ex)(ssl, buffer, size, done);
    observe(ssl, result);
    return result;
}

int SSL_write(SSL *ssl, const void *buffer, int size) {
    int result = ORIGINAL(SSL_write)(ssl, buffer, size);
    observe(ssl, result);
    return result;
}

int SSL_write_ex(SSL *ssl, const void *buffer, size_t size, size_t *done) {
    int result = ORIGINAL(SSL_write_ex)(ssl, buffer, size, done);
    observe(ssl, result);
    return result;
}
