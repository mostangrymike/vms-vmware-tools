/*
 * VMWTOOLS - minimal VMware Tools equivalent for OpenVMS x86-64 guests.
 *
 * Talks to the hypervisor over the VMware backdoor I/O ports
 * (0x5658 low-bandwidth, IN instructions only) using hand-encoded
 * machine-code blobs executed from mprotect'd memory. No assembler
 * module and no privileged image install are required: VMS permits
 * IN/OUT instructions from this user-mode process on VAXA (verified
 * empirically). Protocol constants and message framing follow
 * VMware open-vm-tools (lib/backdoor, lib/message, lib/rpcin,
 * lib/rpcout) under LGPL; this is an independent clean-room style
 * reimplementation for the subset below.
 *
 * Features:
 *   - Backdoor version check (BDOOR_CMD_GETVERSION)
 *   - Heartbeat: receive-driven TCLO polling every HEARTBEAT seconds
 *     (reply to host polls; unsolicited empty sends make this host
 *     reply "reset" every cycle, so the loop stays receive-first)
 *   - Host-to-guest TCLO poll: logs host messages; "shutdown..."
 *     messages are answered "1" and optionally run a DCL command
 *     (VMWTOOLS_SHUTDOWN logical, empty = log only)
 *   - Guest info via RPCI: info-set guestinfo.ip, legacy
 *     SetGuestInfo hostname / OS name codes 1, 5, 6
 *   - Time sync: GETTIMEFULL host time vs local clock; sets VMS
 *     clock with $SETIME when drift exceeds 2 seconds (OPER priv)
 *
 * Configuration comes from settings files, layered user then project:
 *   SYS$LOGIN:VMWTOOLS.DAT   user settings
 *   VMWTOOLS.DAT             project settings (current directory)
 * Process logicals VMWTOOLS_* remain as per-session overrides.
 * Keys: HEARTBEAT (TCLO poll seconds, default 5),
 * INFO (guestinfo update seconds, default 300),
 * TIMESYNC (time-check seconds, default 60, 0=off),
 * ONCE (1 = single pass, probe+info+sync-check, then exit),
 * SETTIME (1 = allow $SETIME in ONCE mode; daemon always allows),
 * SHUTDOWN (DCL command on host shutdown message, empty = log only),
 * DEBUG (1 = verbose backdoor tracing to stderr),
 * HOSTNAME (override guestinfo hostname, empty = $GETSYI node name).
 *
 * Limits: no ballooning, no SVGA, no vmxnet driver work, no
 * clipboard/drag-drop, no VMCI. Backdoor I/O port only.
 */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <netdb.h>
#include <netinet/in.h>

#include <descrip.h>
#include <starlet.h>
#include <syidef.h>

/* ------------------------------------------------------------------ */
/* Backdoor constants (open-vm-tools lib/include/backdoor_def.h)      */
/* ------------------------------------------------------------------ */

#define VMW_MAGIC 0x564D5868UL
#define VMW_PORT_LB 0x5658UL
#define VMW_PORT_HB 0x5659UL

#define BDOOR_CMD_GETVERSION 10UL
#define BDOOR_CMD_GETTIMEFULL 46UL
#define BDOOR_CMD_MESSAGE 30UL


/* Message layer (lib/include/guest_msg_def.h) */
#define MSG_TYPE_OPEN 0UL
#define MSG_TYPE_SENDSIZE 1UL
#define MSG_TYPE_SENDPAYLOAD 2UL
#define MSG_TYPE_RECVSIZE 3UL
#define MSG_TYPE_RECVPAYLOAD 4UL
#define MSG_TYPE_RECVSTATUS 5UL
#define MSG_TYPE_CLOSE 6UL

#define MSG_STATUS_SUCCESS 0x0001UL
#define MSG_STATUS_DORECV 0x0002UL
#define MSG_STATUS_CPT 0x0010UL
#define MSG_STATUS_HB 0x0080UL

#define GUESTMSG_FLAG_COOKIE 0x80000000UL
#define MSG_MAX_SIZE (64UL * 1024UL)

#define PROTO_RPCI 0x49435052UL   /* 'RPCI' */
#define PROTO_TCLO 0x4F4C4354UL   /* 'TCLO' */

#define VMW_EPOCH_OFFSET 3506716800ULL  /* VMS abs epoch to Unix epoch, seconds */

/* ------------------------------------------------------------------ */
/* Machine-code blobs                                                 */
/* ------------------------------------------------------------------ */

/*
 * Low-bandwidth blob: void fn(unsigned long long regs[6])
 * regs layout in/out: {rax, rbx, rcx, rdx, rsi, rdi}
 * Loads all registers from the array, executes IN EAX,DX, stores back.
 * RBX is preserved (callee-saved). Verified encodings.
 */
static const unsigned char lb_blob[] = {
    0x53,                               /* push rbx */
    0x49, 0x89, 0xF8,                   /* mov r8, rdi */
    0x49, 0x8B, 0x00,                   /* mov rax, [r8] */
    0x49, 0x8B, 0x58, 0x08,             /* mov rbx, [r8+8] */
    0x49, 0x8B, 0x48, 0x10,             /* mov rcx, [r8+16] */
    0x49, 0x8B, 0x50, 0x18,             /* mov rdx, [r8+24] */
    0x49, 0x8B, 0x70, 0x20,             /* mov rsi, [r8+32] */
    0x49, 0x8B, 0x78, 0x28,             /* mov rdi, [r8+40] */
    0xED,                               /* in eax, dx */
    0x49, 0x89, 0x00,                   /* mov [r8], rax */
    0x49, 0x89, 0x58, 0x08,             /* mov [r8+8], rbx */
    0x49, 0x89, 0x48, 0x10,             /* mov [r8+16], rcx */
    0x49, 0x89, 0x50, 0x18,             /* mov [r8+24], rdx */
    0x49, 0x89, 0x70, 0x20,             /* mov [r8+32], rsi */
    0x49, 0x89, 0x78, 0x28,             /* mov [r8+40], rdi */
    0x5B,                               /* pop rbx */
    0xC3                                /* ret */
};

typedef void (*blob_fn6)(unsigned long long *);
static blob_fn6 lb_fn;
static int vmw_debug;

static void *map_blob(const unsigned char *bytes, size_t size)
{
    long page_size;
    void *mem;

    page_size = sysconf(_SC_PAGESIZE);
    if (page_size <= 0) {
        page_size = 4096;
    }
    mem = mmap(NULL, (size_t)page_size, PROT_READ | PROT_WRITE | PROT_EXEC,
               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mem == MAP_FAILED) {
        return NULL;
    }
    (void)memcpy(mem, bytes, size);
    if (mprotect(mem, (size_t)page_size, PROT_READ | PROT_EXEC) != 0) {
        (void)munmap(mem, (size_t)page_size);
        return NULL;
    }
    return mem;
}

static int blobs_init(void)
{
    void *mem6;

    mem6 = map_blob(lb_blob, sizeof(lb_blob));
    if (mem6 == NULL) {
        return 0;
    }
    (void)memcpy(&lb_fn, &mem6, sizeof(lb_fn));
    return 1;
}

/* Low-bandwidth call. regs: {rax,rbx,rcx,rdx,rsi,rdi} in/out. */
static void lb_call(unsigned long long *regs)
{
    regs[0] = VMW_MAGIC;
    regs[3] = (regs[3] & 0xFFFF0000ULL) | VMW_PORT_LB;
    lb_fn(regs);
    if (vmw_debug) {
        (void)fprintf(stderr,
                      "DEBUG lb cmd=%llu rax=%08llx rbx=%08llx rcx=%08llx rdx=%08llx\n",
                      regs[2] & 0xFFFFULL, regs[0], regs[1], regs[2], regs[3]);
    }
}

/* ------------------------------------------------------------------ */
/* Message layer (LB + HB transfer, from open-vm-tools message.c)     */
/* ------------------------------------------------------------------ */

typedef struct msg_channel {
    unsigned long id;
    unsigned long long cookie_high;
    unsigned long long cookie_low;
} msg_channel;

static unsigned long msg_status(const unsigned long long *regs)
{
    return (unsigned long)((regs[2] >> 16) & 0xFFFFULL);
}

static int msg_open(unsigned long proto, msg_channel *chan)
{
    unsigned long long regs[6];
    unsigned long flags;
    int attempt;

    /* Cookie-less open: this hypervisor issues cookies but rejects
     * them on later requests; cookie-less channels work throughout. */
    for (attempt = 1; attempt < 2; ++attempt) {
        flags = 0UL;
        (void)memset(regs, 0, sizeof(regs));
        regs[1] = proto | flags;                    /* size field = EBX */
        regs[2] = (MSG_TYPE_OPEN << 16) | BDOOR_CMD_MESSAGE;
        regs[3] = VMW_PORT_LB;
        lb_call(regs);
        if ((msg_status(regs) & MSG_STATUS_SUCCESS) != 0UL) {
            chan->id = (unsigned long)((regs[3] >> 16) & 0xFFFFULL);
            chan->cookie_high = regs[4];
            chan->cookie_low = regs[5];
            if (vmw_debug) {
                (void)fprintf(stderr,
                              "DEBUG open proto=%08lx flags=%08lx id=%lu cookie=%04llx:%04llx rsi=%llx rdi=%llx\n",
                              proto, flags, chan->id, chan->cookie_high,
                              chan->cookie_low, regs[4], regs[5]);
            }
            return 1;
        }
    }
    return 0;
}

static void msg_setup_base(unsigned long long *regs, const msg_channel *chan,
                           unsigned long msg_type)
{
    (void)memset(regs, 0, sizeof(unsigned long long) * 6U);
    regs[2] = (msg_type << 16) | BDOOR_CMD_MESSAGE;
    regs[3] = (chan->id << 16) | VMW_PORT_LB;
    regs[4] = chan->cookie_high;
    regs[5] = chan->cookie_low;
}

static int msg_send(msg_channel *chan, const unsigned char *buf, size_t size)
{
    unsigned long long regs[6];
    int retry;

    for (retry = 0; retry < 3; ++retry) {
        unsigned long status;

        msg_setup_base(regs, chan, MSG_TYPE_SENDSIZE);
        regs[1] = (unsigned long long)size;
        if (vmw_debug) {
            (void)fprintf(stderr,
                          "DEBUG sendsize id=%lu cookie=%04llx:%04llx size=%lu\n",
                          chan->id, chan->cookie_high, chan->cookie_low,
                          (unsigned long)size);
        }
        lb_call(regs);
        status = msg_status(regs);
        if ((status & MSG_STATUS_SUCCESS) == 0UL) {
            return 0;
        }
        {
            size_t remaining;
            const unsigned char *cursor;
            int failed;

            remaining = size;
            cursor = buf;
            failed = 0;
            while (remaining > 0U) {
                unsigned long chunk;
                size_t take;
                size_t k;

                take = remaining < 4U ? remaining : 4U;
                chunk = 0UL;
                for (k = 0; k < take; ++k) {
                    chunk |= (unsigned long)cursor[k] << (8U * k);
                }
                msg_setup_base(regs, chan, MSG_TYPE_SENDPAYLOAD);
                regs[1] = (unsigned long long)chunk;
                lb_call(regs);
                status = msg_status(regs);
                if ((status & MSG_STATUS_SUCCESS) == 0UL) {
                    if ((status & MSG_STATUS_CPT) != 0UL) {
                        failed = 2;
                    } else {
                        failed = 1;
                    }
                    break;
                }
                cursor += 4;
                remaining -= take;
            }
            if (failed == 0) {
                return 1;
            }
            if (failed == 1) {
                return 0;
            }
            /* checkpoint: retry whole send */
        }
    }
    return 0;
}

/* Returns 1 on success (*out_len set, 0 = no message), 0 on failure. */
static int msg_recv(msg_channel *chan, unsigned char *buf, size_t cap,
                    size_t *out_len)
{
    unsigned long long regs[6];
    unsigned long status;
    size_t size;
    int retry;

    *out_len = 0U;
    for (retry = 0; retry < 3; ++retry) {
        msg_setup_base(regs, chan, MSG_TYPE_RECVSIZE);
        lb_call(regs);
        status = msg_status(regs);
        if ((status & MSG_STATUS_SUCCESS) == 0UL) {
            return 0;
        }
        if ((status & MSG_STATUS_DORECV) == 0UL) {
            return 1;
        }
        if (((regs[3] >> 16) & 0xFFFFULL) != MSG_TYPE_SENDSIZE) {
            return 0;
        }
        size = (unsigned long)(regs[1] & 0xFFFFULL);
        if (size > cap) {
            return 0;
        }
            size_t remaining;
            unsigned char *cursor;
            int failed;

            remaining = size;
            cursor = buf;
            failed = 0;
            while (remaining > 0U) {
                unsigned long piece;
                size_t take;
                size_t k;

                msg_setup_base(regs, chan, MSG_TYPE_RECVPAYLOAD);
                regs[1] = MSG_STATUS_SUCCESS;
                lb_call(regs);
                status = msg_status(regs);
                if ((status & MSG_STATUS_SUCCESS) == 0UL) {
                    failed = (status & MSG_STATUS_CPT) != 0UL ? 2 : 1;
                    break;
                }
                if (((regs[3] >> 16) & 0xFFFFULL) != MSG_TYPE_SENDPAYLOAD) {
                    failed = 1;
                    break;
                }
                piece = (unsigned long)(regs[1] & 0xFFFFFFFFULL);
                take = remaining < 4U ? remaining : 4U;
                for (k = 0; k < take; ++k) {
                    cursor[k] = (unsigned char)((piece >> (8U * k)) & 0xFFUL);
                }
                cursor += 4;
                remaining -= take;
            }
            if (failed == 1) {
                return 0;
            }
            if (failed == 2) {
                continue;
            }
                buf[size] = '\0';
        /* Confirm reception. */
        msg_setup_base(regs, chan, MSG_TYPE_RECVSTATUS);
        regs[1] = MSG_STATUS_SUCCESS;
        lb_call(regs);
        status = msg_status(regs);
        if ((status & MSG_STATUS_SUCCESS) == 0UL) {
            if ((status & MSG_STATUS_CPT) != 0UL) {
                continue;
            }
            return 0;
        }
        *out_len = size;
        return 1;
    }
    return 0;
}

static int msg_close(msg_channel *chan)
{
    unsigned long long regs[6];

    msg_setup_base(regs, chan, MSG_TYPE_CLOSE);
    lb_call(regs);
    return (msg_status(regs) & MSG_STATUS_SUCCESS) != 0UL;
}

/* One RPCI command/response round trip. Returns 1 on success. */
static int rpc_out(const char *command, char *reply, size_t reply_cap)
{
    msg_channel chan;
    size_t len;
    size_t out_len;

    if (!msg_open(PROTO_RPCI, &chan)) {
        return 0;
    }
    len = strlen(command);
    if (!msg_send(&chan, (const unsigned char *)command, len)) {
        (void)msg_close(&chan);
        return 0;
    }
    out_len = 0U;
    reply[0] = '\0';
    if (!msg_recv(&chan, (unsigned char *)reply, reply_cap - 1U, &out_len)) {
        (void)msg_close(&chan);
        return 0;
    }
    reply[out_len] = '\0';
    (void)msg_close(&chan);
    return 1;
}

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

static const char *env_or(const char *name, const char *fallback)
{
    const char *value;

    value = getenv(name);
    return value != NULL && *value != '\0' ? value : fallback;
}

static int env_int(const char *name, int fallback)
{
    const char *value;

    value = env_or(name, "");
    return *value != '\0' ? atoi(value) : fallback;
}

/* ------------------------------------------------------------------ */
/* Settings files (layered SYS$LOGIN then project; logical overrides) */
/* ------------------------------------------------------------------ */

typedef struct vmw_config {
    int heartbeat;
    int info;
    int timesync;
    int once;
    int settime;
    int debug;
    char shutdown_cmd[256];
    char hostname[128];
} vmw_config;

static vmw_config cfg;
static char config_diag[256];

static void copy_text(char *output, size_t output_size, const char *text)
{
    (void)snprintf(output, output_size, "%s", text != NULL ? text : "");
}

static void config_diag_set(const char *path, unsigned long line,
                            const char *reason)
{
    if (config_diag[0] == '\0') {
        (void)snprintf(config_diag, sizeof(config_diag),
                       "%s(%lu): %s", path, line, reason);
    }
}

static void config_trim(char *text)
{
    char *start;
    size_t length;

    start = text;
    while (*start != '\0' && isspace((unsigned char)*start)) {
        ++start;
    }
    if (start != text) {
        (void)memmove(text, start, strlen(start) + 1U);
    }
    length = strlen(text);
    while (length > 0U && isspace((unsigned char)text[length - 1U])) {
        text[--length] = '\0';
    }
}

static int config_equal_ci(const char *left, const char *right)
{
    while (*left != '\0' && *right != '\0') {
        if (toupper((unsigned char)*left) !=
            toupper((unsigned char)*right)) {
            return 0;
        }
        ++left;
        ++right;
    }
    return *left == '\0' && *right == '\0';
}

static int config_int_value(const char *value, long minimum, long maximum,
                            int *result)
{
    char *end;
    long parsed;

    parsed = strtol(value, &end, 10);
    if (end == value || *end != '\0' || parsed < minimum ||
        parsed > maximum) {
        return 0;
    }
    *result = (int)parsed;
    return 1;
}

static void config_apply_file(const char *path)
{
    FILE *file;
    char line[512];
    unsigned long line_number;

    file = fopen(path, "r");
    if (file == NULL) {
        return;
    }
    line_number = 0UL;
    while (fgets(line, sizeof(line), file) != NULL) {
        char *equals;
        char *key;
        char *value;
        int parsed;

        ++line_number;
        config_trim(line);
        if (line[0] == '\0' || line[0] == '#' || line[0] == ';') {
            continue;
        }
        equals = strchr(line, '=');
        if (equals == NULL) {
            config_diag_set(path, line_number, "expected key=value");
            continue;
        }
        *equals = '\0';
        key = line;
        value = equals + 1;
        config_trim(key);
        config_trim(value);
        parsed = 0;
        if (config_equal_ci(key, "HEARTBEAT")) {
            parsed = config_int_value(value, 1, 3600, &cfg.heartbeat);
        } else if (config_equal_ci(key, "INFO")) {
            parsed = config_int_value(value, 1, 86400, &cfg.info);
        } else if (config_equal_ci(key, "TIMESYNC")) {
            parsed = config_int_value(value, 0, 86400, &cfg.timesync);
        } else if (config_equal_ci(key, "ONCE")) {
            parsed = config_int_value(value, 0, 1, &cfg.once);
        } else if (config_equal_ci(key, "SETTIME")) {
            parsed = config_int_value(value, 0, 1, &cfg.settime);
        } else if (config_equal_ci(key, "DEBUG")) {
            parsed = config_int_value(value, 0, 1, &cfg.debug);
        } else if (config_equal_ci(key, "SHUTDOWN")) {
            copy_text(cfg.shutdown_cmd, sizeof(cfg.shutdown_cmd), value);
            parsed = 1;
        } else if (config_equal_ci(key, "HOSTNAME")) {
            copy_text(cfg.hostname, sizeof(cfg.hostname), value);
            parsed = 1;
        } else {
            config_diag_set(path, line_number, "unknown setting (ignored)");
            continue;
        }
        if (!parsed) {
            config_diag_set(path, line_number, "invalid value (ignored)");
        }
    }
    (void)fclose(file);
}

static void config_load(void)
{
    cfg.heartbeat = 5;
    cfg.info = 300;
    cfg.timesync = 60;
    cfg.once = 0;
    cfg.settime = 0;
    cfg.debug = 0;
    cfg.shutdown_cmd[0] = '\0';
    cfg.hostname[0] = '\0';
    config_diag[0] = '\0';

    config_apply_file("SYS$LOGIN:VMWTOOLS.DAT");
    config_apply_file("VMWTOOLS.DAT");

    /* Process logicals override both files (per-session experiments). */
    cfg.heartbeat = env_int("VMWTOOLS_HEARTBEAT", cfg.heartbeat);
    cfg.info = env_int("VMWTOOLS_INFO", cfg.info);
    cfg.timesync = env_int("VMWTOOLS_TIMESYNC", cfg.timesync);
    if (env_or("VMWTOOLS_ONCE", "")[0] == '1') {
        cfg.once = 1;
    }
    if (env_or("VMWTOOLS_SETTIME", "")[0] == '1') {
        cfg.settime = 1;
    }
    if (env_or("VMWTOOLS_DEBUG", "")[0] == '1') {
        cfg.debug = 1;
    }
    if (env_or("VMWTOOLS_SHUTDOWN", "")[0] != '\0') {
        copy_text(cfg.shutdown_cmd, sizeof(cfg.shutdown_cmd),
                  env_or("VMWTOOLS_SHUTDOWN", ""));
    }
    if (env_or("VMWTOOLS_HOSTNAME", "")[0] != '\0') {
        copy_text(cfg.hostname, sizeof(cfg.hostname),
                  env_or("VMWTOOLS_HOSTNAME", ""));
    }
}

static void log_line(const char *text)
{
    time_t now;
    struct tm *tm_local;

    now = time(NULL);
    tm_local = localtime(&now);
    if (tm_local != NULL) {
        (void)printf("[%02d:%02d:%02d] %s\n", tm_local->tm_hour,
                     tm_local->tm_min, tm_local->tm_sec, text);
    } else {
        (void)printf("%s\n", text);
    }
    (void)fflush(stdout);
}

static int syi_text(unsigned short code, char *buffer, size_t size)
{
    unsigned short returned;
    struct {
        unsigned short length;
        unsigned short code;
        void *buffer;
        unsigned short *return_length;
    } items[2];
    unsigned long status;

    (void)memset(buffer, 0, size);
    returned = 0U;
    items[0].length = (unsigned short)(size - 1U);
    items[0].code = code;
    items[0].buffer = buffer;
    items[0].return_length = &returned;
    items[1].length = 0U;
    items[1].code = 0U;
    items[1].buffer = NULL;
    items[1].return_length = NULL;
    status = sys$getsyi(0, 0, 0, items, 0, 0, 0);
    return (status & 1UL) != 0UL && returned > 0U;
}

static void get_local_ip(char *buffer, size_t size)
{
    /* Best effort: primary IPv4 via gethostbyname(gethostname()). */
    buffer[0] = '\0';
#if defined(__VMS) && defined(__DECC)
    {
        char hostname[128];
        struct hostent *entry;
        unsigned char *addr;

        if (gethostname(hostname, sizeof(hostname)) != 0) {
            return;
        }
        hostname[sizeof(hostname) - 1] = '\0';
        entry = gethostbyname(hostname);
        if (entry == NULL || entry->h_addr_list == NULL ||
            entry->h_addr_list[0] == NULL) {
            return;
        }
        addr = (unsigned char *)entry->h_addr_list[0];
        (void)snprintf(buffer, size, "%u.%u.%u.%u", addr[0], addr[1],
                       addr[2], addr[3]);
    }
#endif
}

/* ------------------------------------------------------------------ */
/* Guest info + time sync                                             */
/* ------------------------------------------------------------------ */

static void send_guest_info(void)
{
    char reply[512];
    char hostname[128];
    char version[64];
    char ip[48];
    char command[256];

    if (!syi_text(SYI$_NODENAME, hostname, sizeof(hostname))) {
        (void)snprintf(hostname, sizeof(hostname), "%s",
                       cfg.hostname[0] != '\0' ? cfg.hostname : "VAXA");
    }
    if (!syi_text(SYI$_VERSION, version, sizeof(version))) {
        (void)snprintf(version, sizeof(version), "%s", __VMS_VERSION);
    }
    /* Trim trailing spaces from version text. */
    {
        size_t len;

        len = strlen(version);
        while (len > 0U && version[len - 1U] == ' ') {
            version[--len] = '\0';
        }
    }
    get_local_ip(ip, sizeof(ip));

    /*
     * Register tools version with the host (same commands vmtoolsd
     * sends on channel connect): versiontype first, legacy fallback.
     * Version number encoding: major*1000 + minor*10 + patch-ish
     * decimal (12350 ~ tools 12.3.50 family); type 4 = open-vm-tools.
     * Host acceptance is what flips vmrun checkToolsState to running.
     */
    if (rpc_out("tools.set.versiontype 13344 4", reply, sizeof(reply))) {
        log_line("guestinfo versiontype sent");
    } else {
        log_line("guestinfo versiontype FAILED");
    }
    if (rpc_out("tools.set.version 13344", reply, sizeof(reply))) {
        log_line("guestinfo version sent");
    } else {
        log_line("guestinfo version FAILED");
    }

    if (ip[0] != '\0') {
        (void)snprintf(command, sizeof(command),
                       "info-set guestinfo.ip %s", ip);
        if (rpc_out(command, reply, sizeof(reply))) {
            log_line("guestinfo.ip sent");
        } else {
            log_line("guestinfo.ip FAILED");
        }
    }
    (void)snprintf(command, sizeof(command),
                   "SetGuestInfo  1 %s", hostname);
    if (rpc_out(command, reply, sizeof(reply))) {
        log_line("guestinfo hostname sent");
    } else {
        log_line("guestinfo hostname FAILED");
    }
    (void)snprintf(command, sizeof(command),
                   "SetGuestInfo  5 OpenVMS %s x86_64", version);
    if (rpc_out(command, reply, sizeof(reply))) {
        log_line("guestinfo os-full sent");
    } else {
        log_line("guestinfo os-full FAILED");
    }
    (void)snprintf(command, sizeof(command), "SetGuestInfo  6 other-64");
    if (rpc_out(command, reply, sizeof(reply))) {
        log_line("guestinfo os sent");
    } else {
        log_line("guestinfo os FAILED");
    }
    if (vmw_debug) {
        (void)fprintf(stderr, "DEBUG last reply=[%s]\n", reply);
    }
}

/*
 * GETTIMEFULL result (verified empirically on VAXA):
 *   RDX = host Unix seconds, RBX = microseconds within second,
 *   RCX = 1000000 (microseconds per second), RAX = magic.
 */
static int host_time(unsigned long long *sec_out, unsigned long *usec_out)
{
    unsigned long long regs[6];

    (void)memset(regs, 0, sizeof(regs));
    regs[1] = ~VMW_MAGIC;
    regs[2] = BDOOR_CMD_GETTIMEFULL;
    regs[3] = VMW_PORT_LB;
    lb_call(regs);
    if ((regs[0] & 0xFFFFFFFFULL) != VMW_MAGIC) {
        return 0;
    }
    *sec_out = regs[3];
    *usec_out = (unsigned long)(regs[1] & 0xFFFFFFFFULL);
    return 1;
}

static void check_time_sync(int allow_set)
{
    unsigned long long host_sec;
    unsigned long host_usec;
    long long local_sec;
    long long delta;
    char message[160];

    if (!host_time(&host_sec, &host_usec)) {
        log_line("timesync: GETTIMEFULL failed");
        return;
    }
    local_sec = (long long)time(NULL);
    delta = (long long)host_sec - local_sec;
    (void)snprintf(message, sizeof(message),
                   "timesync: host=%lld local=%lld delta=%llds",
                   (long long)host_sec, local_sec, delta);
    log_line(message);
    if (delta >= -2 && delta <= 2) {
        return;
    }
    if (!allow_set) {
        log_line("timesync: drift beyond 2s (set disabled in this mode)");
        return;
    }
    {
        unsigned long long vms_quad;
        unsigned long status;
        long long tz_diff;

        /*
         * VMS absolute time is local wall time in 100ns units since
         * 1858-11-17, not UTC. Convert host UTC to local wall time
         * via SYS$TIMEZONE_DIFFERENTIAL (seconds, e.g. -21600 CST).
         */
        tz_diff = (long long)atoi(
            env_or("SYS$TIMEZONE_DIFFERENTIAL", "0"));
        vms_quad = (unsigned long long)(
                       (long long)host_sec + tz_diff +
                       (long long)VMW_EPOCH_OFFSET) *
                       10000000ULL +
                   (unsigned long long)host_usec * 10ULL;
        status = sys$setime(&vms_quad);
        if ((status & 1UL) != 0UL) {
            log_line("timesync: clock SET");
        } else {
            (void)snprintf(message, sizeof(message),
                           "timesync: $SETIME failed status=%08lx", status);
            log_line(message);
        }
    }
}

/* ------------------------------------------------------------------ */
/* Main                                                               */
/* ------------------------------------------------------------------ */

static msg_channel tclo_chan;
static int tclo_open;

static int open_tclo(void)
{
    if (msg_open(PROTO_TCLO, &tclo_chan)) {
        tclo_open = 1;
        return 1;
    }
    return 0;
}

int main(void)
{
    unsigned long long regs[6];
    int heartbeat_sec;
    int info_sec;
    int timesync_sec;
    int once;
    int allow_set;
    time_t last_info;
    time_t last_sync;
    char message[256];

    config_load();
    if (config_diag[0] != '\0') {
        (void)printf("VMWTOOLS-W-CONFIG, %s\n", config_diag);
    }
    vmw_debug = cfg.debug;
    heartbeat_sec = cfg.heartbeat;
    info_sec = cfg.info;
    timesync_sec = cfg.timesync;
    once = cfg.once;
    allow_set = !once || cfg.settime;
    if (heartbeat_sec < 1) {
        heartbeat_sec = 5;
    }
    if (info_sec < 1) {
        info_sec = 300;
    }
    if (timesync_sec < 0) {
        timesync_sec = 60;
    }

    if (!blobs_init()) {
        log_line("FATAL: cannot map backdoor blobs (mmap/mprotect)");
        return 2;
    }

    (void)memset(regs, 0, sizeof(regs));
    regs[1] = ~VMW_MAGIC;
    regs[2] = BDOOR_CMD_GETVERSION;
    regs[3] = VMW_PORT_LB;
    lb_call(regs);
    if ((regs[1] & 0xFFFFFFFFULL) != VMW_MAGIC) {
        log_line("FATAL: VMware backdoor not responding (not a VMware guest?)");
        return 2;
    }
    (void)snprintf(message, sizeof(message),
                   "VMware backdoor OK, protocol version %llu",
                   regs[0] & 0xFFFFFFFFULL);
    log_line(message);

    if (!open_tclo()) {
        log_line("FATAL: cannot open TCLO channel");
        return 2;
    }
    log_line("TCLO channel open");

    if (once) {
        /* One TCLO ping (empty message). */
        if (msg_send(&tclo_chan, NULL, 0U)) {
            log_line("TCLO ping sent");
        } else {
            log_line("TCLO ping FAILED");
        }
        send_guest_info();
        check_time_sync(allow_set);
        (void)msg_close(&tclo_chan);
        log_line("ONCE pass done");
        return 1;
    }

    last_info = 0;
    last_sync = 0;
    for (;;) {
        unsigned char buf[8192];
        size_t len;
        time_t now;

        /*
         * Receive first: the host queues a "reset" handshake message
         * on a fresh channel and expects an ack reply before normal
         * ping/poll cycles (mirrors RpcIn send-then-receive loop
         * after the initial exchange). Unsolicited empty sends
         * before that handshake make the host re-send "reset".
         */
        len = 0U;
        if (!msg_recv(&tclo_chan, buf, sizeof(buf) - 1U, &len)) {
            log_line("TCLO recv FAILED, reopening");
            (void)msg_close(&tclo_chan);
            tclo_open = 0;
            if (!open_tclo()) {
                log_line("FATAL: TCLO reopen failed");
                return 2;
            }
            continue;
        }
        if (len > 0U) {
            buf[len] = '\0';
            if (strncmp((char *)buf, "reset", 5U) != 0) {
                (void)snprintf(message, sizeof(message),
                               "TCLO host message: %s", (char *)buf);
                log_line(message);
            }
            if (strncmp((char *)buf, "reset", 5U) == 0) {
                /* Acknowledge channel reset on the same channel. */
                (void)msg_send(&tclo_chan,
                               (const unsigned char *)"1", 1U);
            } else if (strncmp((char *)buf, "shutdown", 8U) == 0) {
                const char *cmd;

                (void)msg_send(&tclo_chan, (const unsigned char *)"1", 1U);
                cmd = cfg.shutdown_cmd;
                if (*cmd != '\0') {
                    log_line("running VMWTOOLS_SHUTDOWN command");
                    (void)system(cmd);
                }
            } else {
                /* Generic TCLO request: empty result (like ping cb). */
                (void)msg_send(&tclo_chan, NULL, 0U);
            }
        } else if (!msg_send(&tclo_chan, NULL, 0U)) {
            /* Idle ping advances the host heartbeat value. */
            log_line("TCLO heartbeat send FAILED, reopening");
            (void)msg_close(&tclo_chan);
            tclo_open = 0;
            if (!open_tclo()) {
                log_line("FATAL: TCLO reopen failed");
                return 2;
            }
            continue;
        }
        now = time(NULL);
        if (info_sec > 0 && now - last_info >= info_sec) {
            send_guest_info();
            last_info = now;
        }
        if (timesync_sec > 0 && now - last_sync >= timesync_sec) {
            check_time_sync(allow_set);
            last_sync = now;
        }
        (void)sleep((unsigned int)heartbeat_sec);
    }
}
