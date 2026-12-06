/*
 * netmon — TCP/UDP connections on this Mac, with the app that owns each socket.
 *
 * A packet does not name the app that sent it. The kernel does keep every
 * socket inside a process, so this walks processes with libproc and reads
 * PROC_PIDFDSOCKETINFO. That is the same information lsof uses.
 *
 * insi_lport and insi_fport are network byte order. 443 arrives as 47873;
 * ntohs turns it back into 443. Checked against live sockets on this machine.
 *
 * Who initiated the call, using only what the socket table can prove:
 *   SYN_SENT       this process called connect (handshake still going out)
 *   SYN_RECEIVED   a peer's handshake reached this process
 *   local port is one this same process is listening on
 *                  the process accepted the connection
 *   any other connected socket
 *                  the process opened it (connect, or a connected UDP socket)
 *
 * Listening sockets are shown on request. They are not calls.
 * The page is served only on 127.0.0.1.
 */

#include <arpa/inet.h>
#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <getopt.h>
#include <libproc.h>
#include <mach-o/dyld.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MAX_FLOWS 8192
#define MAX_FDS 20000
#define APP_LEN 128
#define PROC_LEN 64
#define ADDR_LEN INET6_ADDRSTRLEN
#define PATH_LEN 1024
#define KEY_LEN 320
#define DETAIL_LEN 1400
#define EVENT_CAP 60
#define EVENT_LEN 700

typedef struct {
    int pid;
    char app[APP_LEN];
    char proc[PROC_LEN];
    char path[PATH_LEN];
    char proto[8];
    char state[24];
    char direction[8];
    char basis[16];
    char src[ADDR_LEN];
    char dst[ADDR_LEN];
    int sport;
    int dport;
    int loopback;
    uint32_t rxq;
    uint32_t txq;
    char key[KEY_LEN];
} flow_t;

typedef struct {
    int proto;
    int state;
    int sport;
    int dport;
    uint32_t rxq;
    uint32_t txq;
    char src[ADDR_LEN];
    char dst[ADDR_LEN];
} compact_t;

typedef struct {
    char key[KEY_LEN];
    char direction[8];
    char proto[8];
    char detail[DETAIL_LEN];
} tracked_t;

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} buffer;

static flow_t *g_flows;
static int g_nflows;
static int g_truncated;
static int g_procs;
static int g_sample_ms;
static int g_opened;
static int g_closed;
static int g_baseline_done;
static tracked_t *g_prev;
static int g_nprev;
static char g_events[EVENT_CAP][EVENT_LEN];
static int g_event_n;
static char *g_json;
static size_t g_json_len;
static FILE *g_log;
static char g_exe_dir[PATH_MAX];
static char *g_html;
static size_t g_html_len;
static char *g_d3;
static size_t g_d3_len;
static volatile sig_atomic_t g_stop;

static void on_stop(int sig) {
    (void)sig;
    g_stop = 1;
}

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "out of memory\n");
        exit(1);
    }
    return p;
}

static void buf_add(buffer *b, const char *s, size_t n) {
    if (b->len + n + 1 > b->cap) {
        size_t cap = b->cap ? b->cap : 4096;
        while (cap < b->len + n + 1) cap *= 2;
        char *p = realloc(b->data, cap);
        if (!p) {
            fprintf(stderr, "out of memory\n");
            exit(1);
        }
        b->data = p;
        b->cap = cap;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = 0;
}

static void buf_fmt(buffer *b, const char *fmt, ...) {
    va_list ap;
    char stack[1024];
    va_start(ap, fmt);
    int n = vsnprintf(stack, sizeof stack, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if ((size_t)n < sizeof stack) {
        buf_add(b, stack, (size_t)n);
        return;
    }
    char *heap = xmalloc((size_t)n + 1);
    va_start(ap, fmt);
    vsnprintf(heap, (size_t)n + 1, fmt, ap);
    va_end(ap);
    buf_add(b, heap, (size_t)n);
    free(heap);
}

static void buf_json(buffer *b, const char *s) {
    buf_add(b, "\"", 1);
    if (!s) s = "";
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char c = *p;
        if (c == '"' || c == '\\') {
            char esc[2] = {'\\', (char)c};
            buf_add(b, esc, 2);
        } else if (c == '\n') {
            buf_add(b, "\\n", 2);
        } else if (c == '\r') {
            buf_add(b, "\\r", 2);
        } else if (c < 0x20) {
            char tmp[8];
            int n = snprintf(tmp, sizeof tmp, "\\u%04x", c);
            if (n > 0) buf_add(b, tmp, (size_t)n);
        } else {
            buf_add(b, (const char *)p, 1);
        }
    }
    buf_add(b, "\"", 1);
}

static void now_stamp(char *out, size_t n) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm;
    localtime_r(&tv.tv_sec, &tm);
    char base[32];
    char zone[8];
    strftime(base, sizeof base, "%Y-%m-%dT%H:%M:%S", &tm);
    strftime(zone, sizeof zone, "%z", &tm);
    snprintf(out, n, "%s%s", base, zone);
}

static int ip_is_loopback(const char *addr) {
    if (!addr) return 0;
    if (strncmp(addr, "127.", 4) == 0) return 1;
    if (strcmp(addr, "::1") == 0) return 1;
    return 0;
}

static int unspecified(const char *addr) {
    return !addr || !addr[0] || strcmp(addr, "0.0.0.0") == 0 || strcmp(addr, "::") == 0;
}

static const char *tcp_state_name(int state) {
    switch (state) {
    case TSI_S_CLOSED: return "CLOSED";
    case TSI_S_LISTEN: return "LISTEN";
    case TSI_S_SYN_SENT: return "SYN_SENT";
    case TSI_S_SYN_RECEIVED: return "SYN_RECEIVED";
    case TSI_S_ESTABLISHED: return "ESTABLISHED";
    case TSI_S__CLOSE_WAIT: return "CLOSE_WAIT";
    case TSI_S_FIN_WAIT_1: return "FIN_WAIT_1";
    case TSI_S_CLOSING: return "CLOSING";
    case TSI_S_LAST_ACK: return "LAST_ACK";
    case TSI_S_FIN_WAIT_2: return "FIN_WAIT_2";
    case TSI_S_TIME_WAIT: return "TIME_WAIT";
    default: return "UNKNOWN";
    }
}

static void format_addr(const struct in_sockinfo *ini, int foreign, char *out, size_t n) {
    int fam = 0;
    const void *addr = NULL;
    if (ini->insi_vflag & INI_IPV4) {
        fam = AF_INET;
        addr = foreign ? (const void *)&ini->insi_faddr.ina_46.i46a_addr4
                       : (const void *)&ini->insi_laddr.ina_46.i46a_addr4;
    } else if (ini->insi_vflag & INI_IPV6) {
        fam = AF_INET6;
        addr = foreign ? (const void *)&ini->insi_faddr.ina_6
                       : (const void *)&ini->insi_laddr.ina_6;
    }
    if (!addr || !inet_ntop(fam, addr, out, (socklen_t)n)) snprintf(out, n, "?");
}

static int fill_compact(const struct socket_fdinfo *si, compact_t *c) {
    const struct in_sockinfo *ini = NULL;
    int proto = 0;
    int state = -1;
    if (si->psi.soi_kind == SOCKINFO_TCP) {
        ini = &si->psi.soi_proto.pri_tcp.tcpsi_ini;
        proto = IPPROTO_TCP;
        state = si->psi.soi_proto.pri_tcp.tcpsi_state;
    } else if (si->psi.soi_kind == SOCKINFO_IN && si->psi.soi_protocol == IPPROTO_UDP) {
        ini = &si->psi.soi_proto.pri_in;
        proto = IPPROTO_UDP;
    } else {
        return 0;
    }
    if (!(ini->insi_vflag & (INI_IPV4 | INI_IPV6))) return 0;
    memset(c, 0, sizeof *c);
    c->proto = proto;
    c->state = state;
    c->sport = (int)ntohs((uint16_t)ini->insi_lport);
    c->dport = (int)ntohs((uint16_t)ini->insi_fport);
    c->rxq = si->psi.soi_rcv.sbi_cc;
    c->txq = si->psi.soi_snd.sbi_cc;
    format_addr(ini, 0, c->src, sizeof c->src);
    format_addr(ini, 1, c->dst, sizeof c->dst);
    return 1;
}

static void derive_app(const char *path, const char *proc, char *out, size_t n) {
    const char *marker = path ? strstr(path, ".app/") : NULL;
    if (marker && marker > path) {
        const char *start = marker;
        while (start > path && start[-1] != '/') start--;
        size_t len = (size_t)(marker - start);
        if (len > 0 && len < n) {
            memcpy(out, start, len);
            out[len] = 0;
            return;
        }
    }
    if (proc && proc[0]) {
        snprintf(out, n, "%s", proc);
        return;
    }
    const char *base = path ? strrchr(path, '/') : NULL;
    if (base && base[1]) snprintf(out, n, "%s", base + 1);
    else if (path && path[0]) snprintf(out, n, "%s", path);
    else snprintf(out, n, "unknown");
}

static int port_listened(const uint16_t *ports, int n, int port) {
    if (port <= 0 || port > 65535) return 0;
    uint16_t want = (uint16_t)port;
    for (int i = 0; i < n; i++) {
        if (ports[i] == want) return 1;
    }
    return 0;
}

static int cmp_flow_key(const void *a, const void *b) {
    return strcmp(((const flow_t *)a)->key, ((const flow_t *)b)->key);
}

static int cmp_tracked(const void *a, const void *b) {
    return strcmp(((const tracked_t *)a)->key, ((const tracked_t *)b)->key);
}

static tracked_t *find_tracked(tracked_t *arr, int n, const char *key) {
    if (!arr || n <= 0) return NULL;
    tracked_t probe;
    snprintf(probe.key, sizeof probe.key, "%s", key);
    return bsearch(&probe, arr, (size_t)n, sizeof *arr, cmp_tracked);
}

static int is_call(const flow_t *f) {
    return strcmp(f->direction, "out") == 0 || strcmp(f->direction, "in") == 0;
}

static void describe(const flow_t *f, char *out, size_t n) {
    const char *arrow = strcmp(f->direction, "in") == 0 ? "<-" : "->";
    snprintf(out, n,
             "%s  pid=%d  proc=\"%s\"  local=%s:%d %s remote=%s:%d  basis=%s  path=%s",
             f->app, f->pid, f->proc, f->src, f->sport, arrow, f->dst, f->dport, f->basis, f->path);
}

static void push_event(const char *line) {
    snprintf(g_events[g_event_n % EVENT_CAP], EVENT_LEN, "%s", line);
    g_event_n++;
}

static void write_log_line(const char *line, int to_stdout, int to_ring) {
    if (g_log) {
        fprintf(g_log, "%s\n", line);
        fflush(g_log);
    }
    if (to_stdout) {
        puts(line);
        fflush(stdout);
    }
    if (to_ring) push_event(line);
}

static void log_tracked(const char *verb, const tracked_t *t, int to_stdout, int to_ring) {
    char ts[40];
    char line[2048];
    now_stamp(ts, sizeof ts);
    snprintf(line, sizeof line, "%s  %-5s  %-4s  %-3s  %s", ts, verb, t->direction, t->proto, t->detail);
    write_log_line(line, to_stdout, to_ring);
}

static void diff_and_log(void) {
    tracked_t *now = xmalloc(sizeof(tracked_t) * (size_t)(g_nflows + 1));
    int nnow = 0;
    for (int i = 0; i < g_nflows; i++) {
        if (!is_call(&g_flows[i])) continue;
        tracked_t *t = &now[nnow++];
        memset(t, 0, sizeof *t);
        snprintf(t->key, sizeof t->key, "%s", g_flows[i].key);
        snprintf(t->direction, sizeof t->direction, "%s", g_flows[i].direction);
        snprintf(t->proto, sizeof t->proto, "%s", g_flows[i].proto);
        describe(&g_flows[i], t->detail, sizeof t->detail);
    }
    qsort(now, (size_t)nnow, sizeof *now, cmp_tracked);

    g_opened = 0;
    g_closed = 0;
    if (!g_baseline_done) {
        for (int i = 0; i < nnow; i++) log_tracked("have", &now[i], 0, 0);
        char ts[40];
        char line[256];
        now_stamp(ts, sizeof ts);
        snprintf(line, sizeof line,
                 "%s  note   ----  ---  baseline %d connected flows already open; logging opens and closes from here",
                 ts, nnow);
        write_log_line(line, 1, 1);
        g_baseline_done = 1;
    } else {
        for (int i = 0; i < nnow; i++) {
            if (!find_tracked(g_prev, g_nprev, now[i].key)) {
                log_tracked("open", &now[i], 1, 1);
                g_opened++;
            }
        }
        for (int i = 0; i < g_nprev; i++) {
            if (!find_tracked(now, nnow, g_prev[i].key)) {
                log_tracked("close", &g_prev[i], 1, 1);
                g_closed++;
            }
        }
    }

    free(g_prev);
    g_prev = now;
    g_nprev = nnow;
}

/*
 * proc_listallpids is documented as returning a byte count. On this macOS it
 * returns a process count instead, and a zero pid can sit in the middle of
 * the list. Size the buffer in process slots, then decide which convention
 * the return value used by looking at what was actually written.
 */
static int collect_pids(pid_t **out) {
    int slots = 512;
    pid_t *pids = NULL;
    int np = 0;
    for (int attempt = 0; attempt < 8; attempt++) {
        pid_t *next = realloc(pids, (size_t)slots * sizeof(pid_t));
        if (!next) {
            free(pids);
            *out = NULL;
            return 0;
        }
        pids = next;
        memset(pids, 0, (size_t)slots * sizeof(pid_t));
        int bufsize = slots * (int)sizeof(pid_t);
        int got = proc_listallpids(pids, bufsize);
        if (got <= 0) {
            np = 0;
            break;
        }
        int count_mode = 0;
        if (got > slots) count_mode = 0;
        else if (got < (int)sizeof(pid_t)) count_mode = 1;
        else {
            int byte_slots = got / (int)sizeof(pid_t);
            for (int i = byte_slots; i < got && i < slots; i++) {
                if (pids[i] != 0) {
                    count_mode = 1;
                    break;
                }
            }
        }
        if (count_mode) {
            np = got;
            if (np >= slots) {
                slots *= 2;
                continue;
            }
            break;
        }
        np = got / (int)sizeof(pid_t);
        if (got >= bufsize) {
            slots *= 2;
            continue;
        }
        break;
    }
    *out = pids;
    return np;
}

static void add_flow(const flow_t *src) {
    if (g_nflows >= MAX_FLOWS) {
        g_truncated = 1;
        return;
    }
    g_flows[g_nflows++] = *src;
}

static void sample_once(void) {
    struct timeval t0, t1;
    gettimeofday(&t0, NULL);
    g_nflows = 0;
    g_truncated = 0;
    g_procs = 0;

    pid_t *pids = NULL;
    int np = collect_pids(&pids);

    for (int i = 0; i < np; i++) {
        pid_t pid = pids[i];
        if (pid <= 0) continue;

        int sz = proc_pidinfo((int)pid, PROC_PIDLISTFDS, 0, NULL, 0);
        if (sz <= 0) continue;
        sz += (int)(64 * sizeof(struct proc_fdinfo));
        struct proc_fdinfo *fds = malloc((size_t)sz);
        if (!fds) continue;
        int ng = proc_pidinfo((int)pid, PROC_PIDLISTFDS, 0, fds, sz);
        if (ng <= 0) {
            free(fds);
            continue;
        }
        int nfd = ng / (int)sizeof(*fds);
        if (nfd > MAX_FDS) {
            nfd = MAX_FDS;
            g_truncated = 1;
        }

        char proc[PROC_LEN];
        char path[PROC_PIDPATHINFO_MAXSIZE];
        char app[APP_LEN];
        memset(proc, 0, sizeof proc);
        memset(path, 0, sizeof path);
        proc_name((int)pid, proc, sizeof proc);
        if (proc_pidpath((int)pid, path, sizeof path) <= 0) path[0] = 0;
        derive_app(path, proc, app, sizeof app);

        compact_t *socks = calloc((size_t)nfd, sizeof *socks);
        if (!socks) {
            free(fds);
            continue;
        }
        int ns = 0;
        for (int f = 0; f < nfd; f++) {
            if (fds[f].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
            struct socket_fdinfo si;
            int rc = proc_pidfdinfo((int)pid, fds[f].proc_fd, PROC_PIDFDSOCKETINFO, &si, (int)sizeof si);
            if (rc <= 0) continue;
            if (fill_compact(&si, &socks[ns])) ns++;
        }
        free(fds);

        uint16_t listens[512];
        int nlisten = 0;
        for (int s = 0; s < ns; s++) {
            if (socks[s].proto == IPPROTO_TCP && socks[s].state == TSI_S_LISTEN && nlisten < 512) {
                if (socks[s].sport > 0 && socks[s].sport <= 65535)
                    listens[nlisten++] = (uint16_t)socks[s].sport;
            }
        }

        int saw = 0;
        for (int s = 0; s < ns; s++) {
            compact_t *c = &socks[s];
            if (c->proto == IPPROTO_TCP && c->state == TSI_S_CLOSED) continue;

            flow_t flow;
            memset(&flow, 0, sizeof flow);
            flow.pid = (int)pid;
            snprintf(flow.app, sizeof flow.app, "%s", app);
            snprintf(flow.proc, sizeof flow.proc, "%s", proc[0] ? proc : app);
            snprintf(flow.path, sizeof flow.path, "%s", path);
            snprintf(flow.src, sizeof flow.src, "%s", c->src);
            snprintf(flow.dst, sizeof flow.dst, "%s", c->dst);
            flow.sport = c->sport;
            flow.dport = c->dport;
            flow.rxq = c->rxq;
            flow.txq = c->txq;

            if (c->proto == IPPROTO_TCP) snprintf(flow.proto, sizeof flow.proto, "TCP");
            else snprintf(flow.proto, sizeof flow.proto, "UDP");

            if (c->proto == IPPROTO_TCP) snprintf(flow.state, sizeof flow.state, "%s", tcp_state_name(c->state));
            else snprintf(flow.state, sizeof flow.state, "OPEN");

            if (c->proto == IPPROTO_TCP && c->state == TSI_S_LISTEN) {
                snprintf(flow.direction, sizeof flow.direction, "listen");
                snprintf(flow.basis, sizeof flow.basis, "listen");
                snprintf(flow.dst, sizeof flow.dst, "*");
                flow.dport = 0;
            } else if (c->proto == IPPROTO_TCP && c->state == TSI_S_SYN_SENT) {
                snprintf(flow.direction, sizeof flow.direction, "out");
                snprintf(flow.basis, sizeof flow.basis, "syn_sent");
            } else if (c->proto == IPPROTO_TCP && c->state == TSI_S_SYN_RECEIVED) {
                snprintf(flow.direction, sizeof flow.direction, "in");
                snprintf(flow.basis, sizeof flow.basis, "syn_received");
            } else if (c->proto == IPPROTO_UDP && (c->dport == 0 || unspecified(c->dst))) {
                snprintf(flow.direction, sizeof flow.direction, "recv");
                snprintf(flow.basis, sizeof flow.basis, "bound");
                if (unspecified(c->dst)) {
                    snprintf(flow.dst, sizeof flow.dst, "*");
                    flow.dport = 0;
                }
            } else if (c->proto == IPPROTO_TCP && port_listened(listens, nlisten, c->sport)) {
                snprintf(flow.direction, sizeof flow.direction, "in");
                snprintf(flow.basis, sizeof flow.basis, "accepted");
            } else {
                snprintf(flow.direction, sizeof flow.direction, "out");
                snprintf(flow.basis, sizeof flow.basis, "connect");
            }

            flow.loopback = ip_is_loopback(flow.src) || ip_is_loopback(flow.dst);
            snprintf(flow.key, sizeof flow.key, "%s|%d|%s|%d|%s|%d",
                     flow.proto, flow.pid, flow.src, flow.sport, flow.dst, flow.dport);
            add_flow(&flow);
            saw = 1;
        }
        free(socks);
        if (saw) g_procs++;
    }
    free(pids);

    if (g_nflows > 1) qsort(g_flows, (size_t)g_nflows, sizeof *g_flows, cmp_flow_key);
    int w = 0;
    for (int i = 0; i < g_nflows; i++) {
        if (w > 0 && strcmp(g_flows[i].key, g_flows[w - 1].key) == 0) continue;
        if (w != i) g_flows[w] = g_flows[i];
        w++;
    }
    g_nflows = w;

    diff_and_log();

    gettimeofday(&t1, NULL);
    g_sample_ms = (int)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_usec - t0.tv_usec) / 1000);
    if (g_sample_ms < 0) g_sample_ms = 0;
}

static void rebuild_json(int root, int interval_ms) {
    buffer b = {0};
    char ts[40];
    now_stamp(ts, sizeof ts);
    buf_fmt(&b, "{\"time\":");
    buf_json(&b, ts);
    buf_fmt(&b, ",\"root\":%s,\"interval_ms\":%d,\"sample_ms\":%d,\"processes\":%d,\"truncated\":%s,\"opened\":%d,\"closed\":%d,\"flows\":[",
            root ? "true" : "false", interval_ms, g_sample_ms, g_procs,
            g_truncated ? "true" : "false", g_opened, g_closed);
    for (int i = 0; i < g_nflows; i++) {
        const flow_t *f = &g_flows[i];
        if (i) buf_add(&b, ",", 1);
        buf_add(&b, "{", 1);
        buf_fmt(&b, "\"pid\":%d,\"sport\":%d,\"dport\":%d,\"loopback\":%s,\"rxq\":%u,\"txq\":%u",
                f->pid, f->sport, f->dport, f->loopback ? "true" : "false", f->rxq, f->txq);
        buf_add(&b, ",\"app\":", 7);
        buf_json(&b, f->app);
        buf_add(&b, ",\"process\":", 11);
        buf_json(&b, f->proc);
        buf_add(&b, ",\"path\":", 8);
        buf_json(&b, f->path);
        buf_add(&b, ",\"proto\":", 9);
        buf_json(&b, f->proto);
        buf_add(&b, ",\"state\":", 9);
        buf_json(&b, f->state);
        buf_add(&b, ",\"direction\":", 13);
        buf_json(&b, f->direction);
        buf_add(&b, ",\"basis\":", 9);
        buf_json(&b, f->basis);
        buf_add(&b, ",\"src\":", 7);
        buf_json(&b, f->src);
        buf_add(&b, ",\"dst\":", 7);
        buf_json(&b, f->dst);
        buf_add(&b, ",\"id\":", 6);
        buf_json(&b, f->key);
        buf_add(&b, "}", 1);
    }
    buf_add(&b, "],\"events\":[", 12);
    int start = 0;
    int count = g_event_n;
    if (count > EVENT_CAP) {
        start = g_event_n - EVENT_CAP;
        count = EVENT_CAP;
    }
    for (int i = 0; i < count; i++) {
        if (i) buf_add(&b, ",", 1);
        buf_json(&b, g_events[(start + i) % EVENT_CAP]);
    }
    buf_add(&b, "]}", 2);

    free(g_json);
    g_json = b.data;
    g_json_len = b.len;
}

static int write_all(int fd, const char *buf, size_t n) {
    size_t off = 0;
    while (off < n) {
        ssize_t w = write(fd, buf + off, n - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return 0;
}

static void send_response(int fd, int code, const char *reason, const char *type, const char *body, size_t len) {
    char hdr[512];
    int n = snprintf(hdr, sizeof hdr,
                     "HTTP/1.1 %d %s\r\n"
                     "Content-Type: %s\r\n"
                     "Content-Length: %zu\r\n"
                     "Cache-Control: no-store\r\n"
                     "Connection: close\r\n"
                     "\r\n",
                     code, reason, type, len);
    if (n < 0 || (size_t)n >= sizeof hdr) return;
    if (write_all(fd, hdr, (size_t)n) < 0) return;
    if (body && len) write_all(fd, body, len);
}

static char *read_whole(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long n = ftell(f);
    if (n < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    char *p = malloc((size_t)n + 1);
    if (!p) {
        fclose(f);
        return NULL;
    }
    size_t got = fread(p, 1, (size_t)n, f);
    fclose(f);
    p[got] = 0;
    *out_len = got;
    return p;
}

extern const unsigned char embed_dashboard_html[];
extern const unsigned int embed_dashboard_html_len;
extern const unsigned char embed_d3_js[];
extern const unsigned int embed_d3_js_len;

static char *from_embed(const unsigned char *bytes, unsigned int len, size_t *out_len) {
    char *p = malloc((size_t)len + 1);
    if (!p) return NULL;
    memcpy(p, bytes, len);
    p[len] = 0;
    *out_len = len;
    return p;
}

static char *load_named(const char *name, size_t *out_len) {
    char path[PATH_MAX];
    if (g_exe_dir[0]) {
        snprintf(path, sizeof path, "%s/%s", g_exe_dir, name);
        char *p = read_whole(path, out_len);
        if (p) return p;
    }
    char *p = read_whole(name, out_len);
    if (p) return p;
    if (strcmp(name, "dashboard.html") == 0)
        return from_embed(embed_dashboard_html, embed_dashboard_html_len, out_len);
    if (strcmp(name, "d3.v7.min.js") == 0)
        return from_embed(embed_d3_js, embed_d3_js_len, out_len);
    fprintf(stderr, "could not find %s next to the program or in the current directory\n", name);
    return NULL;
}

static void find_exe_dir(void) {
    char exe[PATH_MAX];
    uint32_t sz = (uint32_t)sizeof exe;
    if (_NSGetExecutablePath(exe, &sz) != 0) return;
    char real[PATH_MAX];
    if (!realpath(exe, real)) return;
    char *slash = strrchr(real, '/');
    if (!slash) return;
    *slash = 0;
    snprintf(g_exe_dir, sizeof g_exe_dir, "%s", real);
}

static void handle_client(int fd) {
    struct timeval tv;
    tv.tv_sec = 0;
    tv.tv_usec = 200000;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    char req[8192];
    size_t n = 0;
    while (n < sizeof req - 1) {
        ssize_t r = read(fd, req + n, sizeof req - 1 - n);
        if (r < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (r == 0) break;
        n += (size_t)r;
        req[n] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    req[n] = 0;
    if (strncmp(req, "GET ", 4) != 0) {
        send_response(fd, 405, "Method Not Allowed", "text/plain", "GET only\n", 9);
        return;
    }
    char path[1024];
    const char *start = req + 4;
    const char *sp = strchr(start, ' ');
    if (!sp || sp == start || (size_t)(sp - start) >= sizeof path) {
        send_response(fd, 400, "Bad Request", "text/plain", "bad request\n", 12);
        return;
    }
    memcpy(path, start, (size_t)(sp - start));
    path[sp - start] = 0;
    char *q = strchr(path, '?');
    if (q) *q = 0;

    if (strcmp(path, "/") == 0 || strcmp(path, "/index.html") == 0) {
        send_response(fd, 200, "OK", "text/html; charset=utf-8", g_html, g_html_len);
    } else if (strcmp(path, "/d3.v7.min.js") == 0) {
        send_response(fd, 200, "OK", "text/javascript; charset=utf-8", g_d3, g_d3_len);
    } else if (strcmp(path, "/api/flows") == 0) {
        if (!g_json) send_response(fd, 503, "Unavailable", "application/json", "{}", 2);
        else send_response(fd, 200, "OK", "application/json; charset=utf-8", g_json, g_json_len);
    } else if (strcmp(path, "/favicon.ico") == 0) {
        send_response(fd, 204, "No Content", "text/plain", "", 0);
    } else {
        send_response(fd, 404, "Not Found", "text/plain", "not found\n", 10);
    }
}

static int listen_on(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof yes);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&addr, sizeof addr) < 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 16) < 0) {
        close(fd);
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    return fd;
}

static void usage(void) {
    fprintf(stderr,
            "usage: netmon [-p port] [-o logfile] [-n ms] [--no-open]\n"
            "\n"
            "  -p port     dashboard port on 127.0.0.1 (default 8765)\n"
            "  -o logfile  append opens and closes here (default netmon.log)\n"
            "  -n ms       sample interval in milliseconds (default 1000)\n"
            "  --no-open   do not open the dashboard in a browser\n");
}

int main(int argc, char **argv) {
    int port = 8765;
    int interval = 1000;
    int open_browser = 1;
    const char *logfile = "netmon.log";

    static struct option longs[] = {
        {"no-open", no_argument, NULL, 1},
        {"help", no_argument, NULL, 'h'},
        {0, 0, 0, 0},
    };
    int opt;
    while ((opt = getopt_long(argc, argv, "p:o:n:h", longs, NULL)) != -1) {
        switch (opt) {
        case 'p': port = atoi(optarg); break;
        case 'o': logfile = optarg; break;
        case 'n': interval = atoi(optarg); break;
        case 1: open_browser = 0; break;
        case 'h': usage(); return 0;
        default: usage(); return 2;
        }
    }
    if (port < 1 || port > 65535) {
        fprintf(stderr, "port must be between 1 and 65535\n");
        return 2;
    }
    if (interval < 200 || interval > 60000) {
        fprintf(stderr, "interval must be between 200 and 60000 ms\n");
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_stop);
    signal(SIGTERM, on_stop);
    setvbuf(stdout, NULL, _IOLBF, 0);

    find_exe_dir();
    g_html = load_named("dashboard.html", &g_html_len);
    g_d3 = load_named("d3.v7.min.js", &g_d3_len);
    if (!g_html || !g_d3) return 1;

    g_log = fopen(logfile, "a");
    if (!g_log) {
        fprintf(stderr, "could not open log %s: %s\n", logfile, strerror(errno));
        return 1;
    }
    setvbuf(g_log, NULL, _IOLBF, 0);

    int lfd = listen_on(port);
    if (lfd < 0) {
        fprintf(stderr, "could not listen on 127.0.0.1:%d: %s\n", port, strerror(errno));
        return 1;
    }

    int root = geteuid() == 0;
    char resolved[PATH_MAX];
    const char *shown = logfile;
    if (realpath(logfile, resolved)) shown = resolved;

    printf("dashboard  http://127.0.0.1:%d/\n", port);
    printf("log        %s\n", shown);
    if (root) printf("visibility every socket this system will report\n");
    else printf("visibility this user only — run with sudo to include other accounts\n");
    printf("sampling   every %d ms\n", interval);

    g_flows = xmalloc(sizeof(flow_t) * MAX_FLOWS);

    sample_once();
    rebuild_json(root, interval);

    if (open_browser) {
        char cmd[128];
        snprintf(cmd, sizeof cmd, "open 'http://127.0.0.1:%d/'", port);
        int rc = system(cmd);
        if (rc != 0) printf("open the dashboard at http://127.0.0.1:%d/\n", port);
    }

    while (!g_stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(lfd, &rfds);
        struct timeval tv;
        tv.tv_sec = interval / 1000;
        tv.tv_usec = (interval % 1000) * 1000;
        int rc = select(lfd + 1, &rfds, NULL, NULL, &tv);
        if (g_stop) break;
        if (rc < 0) {
            if (errno == EINTR) continue;
            perror("select");
            break;
        }
        sample_once();
        rebuild_json(root, interval);
        if (rc > 0 && FD_ISSET(lfd, &rfds)) {
            for (;;) {
                int c = accept(lfd, NULL, NULL);
                if (c < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
                handle_client(c);
                close(c);
            }
        }
    }

    printf("\nstopped\n");
    if (g_log) fclose(g_log);
    close(lfd);
    return 0;
}
