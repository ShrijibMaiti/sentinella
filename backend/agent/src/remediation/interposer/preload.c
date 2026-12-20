// Gives a server that uses a dynamic OpenSSL 3.5 or newer a post-quantum key exchange, without
// touching the program. Loaded into it with LD_PRELOAD or /etc/ld.so.preload.
//
// The file `policy` next to this library has one byte per local TCP port. It stays mapped, so a
// change applies to the next connection, without a restart. Ports with a zero are left alone, and
// so is everything the program does as a client.
//
// Built without any library and without OpenSSL's headers, so that one binary fits every libc.
// Declarations from there are repeated here; they are part of OpenSSL's stable ABI.

#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

// Same values as in mod.rs.
enum policy { OFF, OFFER, PREFER, REQUIRE };
#define PORTS 65536

#define HYBRID "X25519MLKEM768"

enum {
    SSL_CTRL_SET_GROUPS = 91,
    SSL_CTRL_SET_GROUPS_LIST = 92,
    SSL_CTRL_SET_MIN_PROTO_VERSION = 123,
    SSL_CTRL_SET_MAX_PROTO_VERSION = 124,
    TLS1_2 = 0x0303,
    TLS1_3 = 0x0304,
    CRYPTO_EX_INDEX_SSL_CTX = 1,
};

typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef void free_ex_data(void *, void *, void *, int, long, void *);

static const volatile unsigned char *policies;

__attribute__((constructor)) static void map_policies(void) {
    static const char name[] = "policy";
    char path[4096];
    Dl_info self;
    if (!dladdr(&policies, &self) || !self.dli_fname) return;
    const char *slash = strrchr(self.dli_fname, '/');
    size_t length = slash ? (size_t)(slash + 1 - self.dli_fname) : 0;
    if (!length || length + sizeof name > sizeof path) return;
    memcpy(path, self.dli_fname, length);
    memcpy(path + length, name, sizeof name);
    int file = open(path, O_RDONLY | O_CLOEXEC);
    if (file < 0) return;
    // Reading past the end of a shorter file would kill the program.
    if (lseek(file, 0, SEEK_END) == PORTS) {
        void *map = mmap(NULL, PORTS, PROT_READ, MAP_SHARED, file, 0);
        if (map != MAP_FAILED) policies = map;
    }
    close(file);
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
HOOK void SSL_set_accept_state(SSL *);

long SSL_ctrl(SSL *, int, long, void *);
int SSL_in_before(const SSL *);
int SSL_get_fd(const SSL *);
SSL_CTX *SSL_get_SSL_CTX(const SSL *);
int SSL_CTX_set_ex_data(SSL_CTX *, int, void *);
void *SSL_CTX_get_ex_data(const SSL_CTX *, int);
int CRYPTO_get_ex_new_index(int, long, void *, void *, void *, free_ex_data *);
const char *OBJ_nid2sn(int);
void ERR_clear_error(void);

static void forget(void *parent, void *groups, void *data, int index, long l, void *p) {
    (void)parent, (void)data, (void)index, (void)l, (void)p;
    free(groups);
}

// Where a context keeps the groups it was configured with, as a list of names.
static int groups_index(void) {
    static int index = -1;
    static int lock;
    while (__atomic_exchange_n(&lock, 1, __ATOMIC_ACQUIRE)) usleep(1);
    if (index < 0) index = ORIGINAL(CRYPTO_get_ex_new_index)(CRYPTO_EX_INDEX_SSL_CTX, 0, NULL, NULL, NULL, forget);
    int result = index;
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
        int index = groups_index();
        free(ORIGINAL(SSL_CTX_get_ex_data)(context, index));
        ORIGINAL(SSL_CTX_set_ex_data)(context, index, list_of(command, number, argument));
    }
    return result;
}

static int policy_for(const SSL *ssl) {
    struct sockaddr_storage address;
    socklen_t length = sizeof address;
    int type = 0, file = ORIGINAL(SSL_get_fd)(ssl);
    // Programs that move the bytes themselves do not say which connection this is. The agent sets
    // port 0 if there is only one it can be.
    if (file < 0) return policies[0];
    if (getsockname(file, (struct sockaddr *)&address, &length)) return OFF;
    length = sizeof type;
    if (getsockopt(file, SOL_SOCKET, SO_TYPE, &type, &length) || type != SOCK_STREAM) return OFF;
    switch (address.ss_family) {
    case AF_INET: return policies[ntohs(((struct sockaddr_in *)&address)->sin_port)];
    case AF_INET6: return policies[ntohs(((struct sockaddr_in6 *)&address)->sin6_port)];
    default: return OFF;
    }
}

static void apply(SSL *ssl) {
    if (!policies || !ORIGINAL(SSL_in_before)(ssl)) return;
    int policy = policy_for(ssl);
    __typeof__(&SSL_ctrl) control = ORIGINAL(SSL_ctrl);
    if (policy == REQUIRE) {
        control(ssl, SSL_CTRL_SET_MIN_PROTO_VERSION, TLS1_3, NULL);
        if (control(ssl, SSL_CTRL_SET_GROUPS_LIST, 0, HYBRID) <= 0)
            // No version is left then: better no connection than a classical one.
            control(ssl, SSL_CTRL_SET_MAX_PROTO_VERSION, TLS1_2, NULL);
        return;
    }
    if (policy != OFFER && policy != PREFER) return;
    const char *groups = ORIGINAL(SSL_CTX_get_ex_data)(ORIGINAL(SSL_get_SSL_CTX)(ssl), groups_index());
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
    return ORIGINAL(SSL_accept)(ssl);
}
