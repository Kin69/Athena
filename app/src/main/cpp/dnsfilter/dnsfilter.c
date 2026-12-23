/*
 * Copyright (C) 2025-2026 Vexzure
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/

/*
 * Root mode's DNS filter: an executable that RootDnsFilter runs under su as
 * "libdnsfilter.so -queue <n> -rules <file> -pidfile <file>". The raw table queues the device's own DNS queries
 * (UDP to port 53, IPv4 and IPv6) to it. A query whose name the rules block, the name itself or one of its subdomains
 * as in VPN mode, is dropped and answered from a raw socket with the answer VPN mode gives (NOERROR, no records, the
 * SOA of the name). Any other query goes on unchanged to the server it was sent to.
 *
 * It fails open: the rule has --queue-bypass (no listener: the kernel lets the query through) and the queue
 * NFQA_CFG_F_FAIL_OPEN (full queue: the same), and whatever it can't read or answer is let through.
 *
 * The rules file (RuleDatabase.writeRules), little-endian: "ATHDNS01", RULE_SETS counts (u32), 4 bytes of padding,
 * then the sorted, signed 64-bit FNV-1a hashes of each set. SIGHUP loads it again, SIGUSR1 prints the counters.
 * Prints on stdout: "READY <hashes>", "RELOAD <hashes>", "STATS queries=<n> blocked=<n> passed=<n>", "ERR <text>".
 */

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/mman.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netlink.h>

#include "../protocols/dns_answer.h"

#define RX_SIZE 65536
#define PKT_MAX 4096 // bytes of a query the kernel copies; a longer one is let through
#define QUEUE_MAXLEN 256 // queries waiting for a verdict; past that the kernel lets them through
#define RCVBUF (1 << 20)
#define NAME_MAX_TEXT 256
#define MAGIC "ATHDNS01"
#define HEADER_SIZE 48
#define FNV_OFFSET 0xcbf29ce484222325ULL
#define FNV_PRIME 0x100000001b3ULL
#ifndef IPV6_HDRINCL
#define IPV6_HDRINCL 36
#endif
#ifndef SOL_NETLINK
#define SOL_NETLINK 270
#endif

// The sets of the rules file, in its order: RuleDatabase's snapshot, then Domain Management's lists
enum {
    EXACT, WITH_SUBDOMAINS, ALLOW_EXACT, ALLOW_WITH_SUBDOMAINS, IMPORTANT_ALLOW, IMPORTANT, LIST_ALLOW,
    CUSTOM_ALLOW, CUSTOM_BLOCK, RULE_SETS
};

enum verdict { UNLISTED, BLOCKED, ALLOWED };

struct hashes {
    const int64_t *v;
    uint32_t n;
};

struct rules {
    void *map;
    size_t size;
    uint64_t total;
    struct hashes set[RULE_SETS];
};

static struct {
    int queue;
    const char *rules;
    const char *pidfile;
} opt = {-1, NULL, NULL};

static struct rules rules;
static int nl = -1, raw4 = -1, raw6 = -1;
static uint8_t rx[RX_SIZE] __attribute__((aligned(4)));
static uint8_t reply[PKT_MAX + 64] __attribute__((aligned(4)));
static uint64_t queries, blocked, passed;

static void say(const char *fmt, ...) {
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    fflush(stdout);
}

// ---- rules ----

static uint64_t fnv(const char *s, size_t len) {
    uint64_t h = FNV_OFFSET;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint8_t) s[i];
        h *= FNV_PRIME;
    }
    return h;
}

static int has(const struct hashes *x, int64_t h) {
    size_t lo = 0, hi = x->n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (x->v[mid] < h)
            lo = mid + 1;
        else if (x->v[mid] > h)
            hi = mid;
        else
            return 1;
    }
    return 0;
}

// The name or one of its parent domains, never a single label such as "com" (RuleDatabase.Hashes.hasDomainOrParent)
static int has_domain_or_parent(const struct hashes *x, const char *name, size_t len, int64_t full) {
    if (x->n == 0)
        return 0;
    if (has(x, full))
        return 1;
    const char *dot = memchr(name, '.', len);
    while (dot != NULL) {
        size_t start = (size_t) (dot - name) + 1;
        const char *next = memchr(name + start, '.', len - start);
        if (next == NULL)
            break;
        if (has(x, (int64_t) fnv(name + start, len - start)))
            return 1;
        dot = next;
    }
    return 0;
}

// The name or any domain above it, as Domain Management's DomainSet.matches
static int has_suffix(const struct hashes *x, const char *name, size_t len, int64_t full) {
    if (x->n == 0)
        return 0;
    if (has(x, full))
        return 1;
    for (size_t i = 0; i < len; i++) {
        if (name[i] == '.' && has(x, (int64_t) fnv(name + i + 1, len - i - 1)))
            return 1;
    }
    return 0;
}

// RuleDatabase.verdict, after Domain Management's lists as RuleHandler checks them. Wildcard and regex rules are not
// in the file.
static enum verdict verdict(const char *name, size_t len) {
    const struct hashes *s = rules.set;
    int64_t h = (int64_t) fnv(name, len);
    if (has_suffix(&s[CUSTOM_ALLOW], name, len, h))
        return ALLOWED;
    if (has_suffix(&s[CUSTOM_BLOCK], name, len, h))
        return BLOCKED;
    if (has(&s[ALLOW_EXACT], h) || has_domain_or_parent(&s[ALLOW_WITH_SUBDOMAINS], name, len, h) ||
        has_domain_or_parent(&s[IMPORTANT_ALLOW], name, len, h))
        return ALLOWED;
    if (has_domain_or_parent(&s[IMPORTANT], name, len, h))
        return BLOCKED;
    if (has_domain_or_parent(&s[LIST_ALLOW], name, len, h))
        return ALLOWED;
    if (has(&s[EXACT], h) || has_domain_or_parent(&s[WITH_SUBDOMAINS], name, len, h))
        return BLOCKED;
    return UNLISTED;
}

static uint32_t le32(const uint8_t *p) {
    return (uint32_t) p[0] | (uint32_t) p[1] << 8 | (uint32_t) p[2] << 16 | (uint32_t) p[3] << 24;
}

// Maps the rules file; the rules in use stay when it can't be read. 0, or -1 with the reason printed.
static int load_rules(void) {
    int fd = open(opt.rules, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        say("ERR rules %s: %s\n", opt.rules, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) < 0 || st.st_size < HEADER_SIZE) {
        say("ERR rules %s: too short\n", opt.rules);
        close(fd);
        return -1;
    }
    size_t size = (size_t) st.st_size;
    void *map = mmap(NULL, size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        say("ERR rules %s: mmap: %s\n", opt.rules, strerror(errno));
        return -1;
    }
    const uint8_t *p = map;
    struct rules next = {map, size, 0, {{0}}};
    size_t at = HEADER_SIZE;
    int ok = memcmp(p, MAGIC, 8) == 0;
    for (int i = 0; ok && i < RULE_SETS; i++) {
        uint32_t n = le32(p + 8 + 4 * i);
        if ((size - at) / 8 < n) {
            ok = 0;
            break;
        }
        next.set[i].v = (const int64_t *) (p + at);
        next.set[i].n = n;
        next.total += n;
        at += (size_t) n * 8;
        // A set out of order would find nothing; checked once per load
        for (uint32_t j = 1; j < n; j++) {
            if (next.set[i].v[j - 1] >= next.set[i].v[j]) {
                ok = 0;
                break;
            }
        }
    }
    if (!ok || at != size) {
        say("ERR rules %s: not a rules file of this version\n", opt.rules);
        munmap(map, size);
        return -1;
    }
    struct rules old = rules;
    rules = next;
    if (old.map != NULL)
        munmap(old.map, old.size);
    return 0;
}

// ---- answers ----

static uint16_t checksum(uint32_t sum, const uint8_t *p, size_t len) {
    for (size_t i = 0; i + 1 < len; i += 2)
        sum += (uint32_t) (p[i] << 8 | p[i + 1]);
    if (len & 1)
        sum += (uint32_t) p[len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t) ~sum;
}

// The question name of the DNS query at dns as lowercase text; the offset after the question, 0 if it is not a
// standard query with one plain question whose name rules can match
static size_t question(const uint8_t *dns, size_t len, char name[NAME_MAX_TEXT], size_t *name_len) {
    if (len < 12 || (dns[2] & 0xF8) != 0 || dns[4] != 0 || dns[5] != 1)
        return 0;
    size_t off = 12, n = 0;
    while (off < len && dns[off] != 0) {
        uint8_t l = dns[off];
        if ((l & 0xC0) || off + 1 + l > len || n + l + 1 >= NAME_MAX_TEXT)
            return 0;
        if (n > 0)
            name[n++] = '.';
        for (size_t i = 0; i < l; i++) {
            uint8_t c = dns[off + 1 + i];
            // Rules hold printable ASCII names; anything else is let through
            if (c <= ' ' || c >= 0x7F || c == '.')
                return 0;
            name[n++] = (char) (c >= 'A' && c <= 'Z' ? c + 32 : c);
        }
        off += 1 + (size_t) l;
    }
    if (n == 0 || off + 5 > len)
        return 0;
    name[n] = 0;
    *name_len = n;
    return off + 5;
}

// Sends the answer to the query in pkt (an IPv4 or IPv6 packet of len bytes, the UDP header at l4) to its sender, as if
// from the server it asked. 0 when sent.
static int answer(const uint8_t *pkt, size_t l4, size_t len, size_t qend, int v6) {
    size_t ip = v6 ? 40 : 20;
    size_t dlen = len - l4 - 8;
    if (ip + 8 + dlen > sizeof(reply))
        return -1;
    uint8_t *dns = reply + ip + 8;
    memcpy(dns, pkt + l4 + 8, dlen);
    size_t alen = dns_block(dns, dlen, sizeof(reply) - ip - 8, qend);
    if (alen == 0)
        return -1;
    uint8_t *udp = reply + ip;
    memcpy(udp, pkt + l4 + 2, 2); // from the server's port
    memcpy(udp + 2, pkt + l4, 2); // to the asking port
    size_t ulen = 8 + alen;
    udp[4] = (uint8_t) (ulen >> 8);
    udp[5] = (uint8_t) ulen;
    udp[6] = udp[7] = 0;
    uint32_t sum = IPPROTO_UDP + (uint32_t) ulen;
    ssize_t sent;
    if (v6) {
        memset(reply, 0, 8);
        reply[0] = 0x60;
        reply[4] = (uint8_t) (ulen >> 8);
        reply[5] = (uint8_t) ulen;
        reply[6] = IPPROTO_UDP;
        reply[7] = 64;
        memcpy(reply + 8, pkt + 24, 16);
        memcpy(reply + 24, pkt + 8, 16);
        for (int i = 8; i < 40; i += 2)
            sum += (uint32_t) (reply[i] << 8 | reply[i + 1]);
    } else {
        memset(reply, 0, 20);
        reply[0] = 0x45;
        reply[2] = (uint8_t) ((ip + ulen) >> 8);
        reply[3] = (uint8_t) (ip + ulen);
        reply[8] = 64;
        reply[9] = IPPROTO_UDP;
        memcpy(reply + 12, pkt + 16, 4);
        memcpy(reply + 16, pkt + 12, 4);
        for (int i = 12; i < 20; i += 2)
            sum += (uint32_t) (reply[i] << 8 | reply[i + 1]);
    }
    uint16_t c = checksum(sum, udp, ulen);
    if (c == 0)
        c = 0xffff;
    udp[6] = (uint8_t) (c >> 8);
    udp[7] = (uint8_t) c;
    if (v6) {
        struct sockaddr_in6 to = {.sin6_family = AF_INET6};
        memcpy(&to.sin6_addr, reply + 24, 16);
        sent = sendto(raw6, reply, ip + ulen, 0, (struct sockaddr *) &to, sizeof(to));
    } else {
        struct sockaddr_in to = {.sin_family = AF_INET};
        memcpy(&to.sin_addr, reply + 16, 4);
        sent = sendto(raw4, reply, ip + ulen, 0, (struct sockaddr *) &to, sizeof(to));
    }
    return sent == (ssize_t) (ip + ulen) ? 0 : -1;
}

// NF_DROP when the query was answered here, NF_ACCEPT for everything else
static uint32_t decide(const uint8_t *pkt, size_t len) {
    if (len < 1)
        return NF_ACCEPT;
    int v6 = pkt[0] >> 4 == 6;
    size_t l4, end;
    if (v6) {
        // A server on a link-local address is reached through one interface; the answer could not come back on it
        if (len < 48 || pkt[6] != IPPROTO_UDP || raw6 < 0 || (pkt[24] == 0xfe && (pkt[25] & 0xC0) == 0x80))
            return NF_ACCEPT;
        l4 = 40;
        end = 40 + (size_t) (pkt[4] << 8 | pkt[5]);
    } else {
        if (pkt[0] >> 4 != 4 || len < 28 || pkt[9] != IPPROTO_UDP || raw4 < 0)
            return NF_ACCEPT;
        // Fragments, and link-local servers as above
        if (((pkt[6] << 8 | pkt[7]) & 0x3FFF) != 0 || (pkt[16] == 169 && pkt[17] == 254))
            return NF_ACCEPT;
        l4 = (size_t) (pkt[0] & 0x0F) * 4;
        end = (size_t) (pkt[2] << 8 | pkt[3]);
    }
    if (end > len || l4 + 8 > end || (pkt[l4 + 2] << 8 | pkt[l4 + 3]) != 53)
        return NF_ACCEPT;
    size_t ulen = (size_t) (pkt[l4 + 4] << 8 | pkt[l4 + 5]);
    if (ulen < 8 || l4 + ulen > end)
        return NF_ACCEPT;
    char name[NAME_MAX_TEXT];
    size_t name_len;
    size_t qend = question(pkt + l4 + 8, ulen - 8, name, &name_len);
    if (qend == 0)
        return NF_ACCEPT;
    queries++;
    if (verdict(name, name_len) != BLOCKED || answer(pkt, l4, l4 + ulen, qend, v6) != 0) {
        passed++;
        return NF_ACCEPT;
    }
    blocked++;
    return NF_DROP;
}

// ---- netlink ----

static void handle_packet(const uint8_t *data, size_t len);

static size_t attr(uint8_t *msg, size_t at, uint16_t type, const void *value, uint16_t len) {
    struct nlattr *a = (struct nlattr *) (msg + at);
    a->nla_len = (uint16_t) (NLA_HDRLEN + len);
    a->nla_type = type;
    memcpy(msg + at + NLA_HDRLEN, value, len);
    return at + NLA_ALIGN(NLA_HDRLEN + len);
}

// A message of the queue's subsystem with its attributes at the returned offset
static size_t header(uint8_t *msg, uint16_t type, uint16_t flags) {
    struct nlmsghdr *h = (struct nlmsghdr *) msg;
    struct nfgenmsg *g = (struct nfgenmsg *) NLMSG_DATA(h);
    h->nlmsg_type = (NFNL_SUBSYS_QUEUE << 8) | type;
    h->nlmsg_flags = NLM_F_REQUEST | flags;
    h->nlmsg_seq = 0;
    g->nfgen_family = AF_UNSPEC;
    g->version = NFNETLINK_V0;
    g->res_id = htons((uint16_t) opt.queue);
    return NLMSG_LENGTH(sizeof(*g));
}

static int send_msg(uint8_t *msg, size_t len) {
    ((struct nlmsghdr *) msg)->nlmsg_len = (uint32_t) len;
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    while (sendto(nl, msg, len, 0, (struct sockaddr *) &kernel, sizeof(kernel)) < 0) {
        if (errno != EINTR)
            return -1;
    }
    return 0;
}

// A config message, acknowledged: 0, or the error
static int config(const void *a, uint16_t type, uint16_t len, const void *b, uint16_t btype, uint16_t blen) {
    static uint32_t seq;
    uint8_t msg[128] __attribute__((aligned(4)));
    memset(msg, 0, sizeof(msg));
    size_t at = header(msg, NFQNL_MSG_CONFIG, NLM_F_ACK);
    ((struct nlmsghdr *) msg)->nlmsg_seq = ++seq;
    at = attr(msg, at, type, a, len);
    if (b != NULL)
        at = attr(msg, at, btype, b, blen);
    if (send_msg(msg, at) < 0)
        return errno;
    for (;;) {
        ssize_t n = recv(nl, rx, sizeof(rx), 0);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return errno;
        }
        for (size_t i = 0; i + NLMSG_HDRLEN <= (size_t) n;) {
            const struct nlmsghdr *r = (const struct nlmsghdr *) (rx + i);
            if (r->nlmsg_len < NLMSG_HDRLEN || r->nlmsg_len > (size_t) n - i)
                break;
            if (r->nlmsg_type == NLMSG_ERROR && r->nlmsg_seq == seq && r->nlmsg_len >= NLMSG_LENGTH(4)) {
                int32_t code;
                memcpy(&code, NLMSG_DATA(r), 4);
                return -code;
            }
            // Queued before the copy mode was set: each still needs its verdict
            if ((r->nlmsg_type >> 8) == NFNL_SUBSYS_QUEUE && (r->nlmsg_type & 0xFF) == NFQNL_MSG_PACKET)
                handle_packet(NLMSG_DATA(r), r->nlmsg_len - NLMSG_HDRLEN);
            i += NLMSG_ALIGN(r->nlmsg_len);
        }
    }
}

static int open_queue(void) {
    nl = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (nl < 0) {
        say("ERR netlink socket: %s\n", strerror(errno));
        return -1;
    }
    struct sockaddr_nl local = {.nl_family = AF_NETLINK};
    if (bind(nl, (struct sockaddr *) &local, sizeof(local)) < 0) {
        say("ERR netlink bind: %s\n", strerror(errno));
        return -1;
    }
    int size = RCVBUF, one = 1;
    if (setsockopt(nl, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)) < 0)
        setsockopt(nl, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    setsockopt(nl, SOL_NETLINK, NETLINK_NO_ENOBUFS, &one, sizeof(one));

    struct nfqnl_msg_config_cmd cmd = {.command = NFQNL_CFG_CMD_BIND};
    int e = config(&cmd, NFQA_CFG_CMD, sizeof(cmd), NULL, 0, 0);
    if (e != 0) {
        // EBUSY: another program holds the queue
        say("ERR queue %d bind: %s\n", opt.queue, strerror(e));
        return -1;
    }
    struct nfqnl_msg_config_params params = {.copy_range = htonl(PKT_MAX), .copy_mode = NFQNL_COPY_PACKET};
    e = config(&params, NFQA_CFG_PARAMS, sizeof(params), NULL, 0, 0);
    if (e != 0) {
        say("ERR queue %d copy mode: %s\n", opt.queue, strerror(e));
        return -1;
    }
    uint32_t maxlen = htonl(QUEUE_MAXLEN);
    config(&maxlen, NFQA_CFG_QUEUE_MAXLEN, sizeof(maxlen), NULL, 0, 0);
    uint32_t flags = htonl(NFQA_CFG_F_FAIL_OPEN);
    e = config(&flags, NFQA_CFG_FLAGS, sizeof(flags), &flags, NFQA_CFG_MASK, sizeof(flags));
    if (e != 0)
        say("ERR queue %d fail-open: %s\n", opt.queue, strerror(e));
    return 0;
}

static void send_verdict(uint32_t id, uint32_t verdict) {
    uint8_t msg[64] __attribute__((aligned(4)));
    memset(msg, 0, sizeof(msg));
    size_t at = header(msg, NFQNL_MSG_VERDICT, 0);
    struct nfqnl_msg_verdict_hdr v = {.verdict = htonl(verdict), .id = htonl(id)};
    at = attr(msg, at, NFQA_VERDICT_HDR, &v, sizeof(v));
    send_msg(msg, at);
}

// One NFQNL_MSG_PACKET: its id and payload, then the verdict. A packet without an id can't get one.
static void handle_packet(const uint8_t *data, size_t len) {
    size_t off = NLMSG_ALIGN(sizeof(struct nfgenmsg));
    int has_id = 0;
    uint32_t id = 0;
    const uint8_t *payload = NULL;
    size_t payload_len = 0;
    while (off + NLA_HDRLEN <= len) {
        const struct nlattr *a = (const struct nlattr *) (data + off);
        if (a->nla_len < NLA_HDRLEN || a->nla_len > len - off)
            break;
        const uint8_t *v = data + off + NLA_HDRLEN;
        size_t vlen = a->nla_len - NLA_HDRLEN;
        switch (a->nla_type & NLA_TYPE_MASK) {
            case NFQA_PACKET_HDR:
                if (vlen >= sizeof(struct nfqnl_msg_packet_hdr)) {
                    uint32_t be;
                    memcpy(&be, v, 4);
                    id = ntohl(be);
                    has_id = 1;
                }
                break;
            case NFQA_PAYLOAD:
                payload = v;
                payload_len = vlen;
                break;
            default:
                break;
        }
        off += NLA_ALIGN(a->nla_len);
    }
    if (!has_id)
        return;
    send_verdict(id, payload != NULL ? decide(payload, payload_len) : NF_ACCEPT);
}

static void read_queue(void) {
    for (;;) {
        ssize_t n = recv(nl, rx, sizeof(rx), MSG_DONTWAIT);
        if (n < 0) {
            // ENOBUFS: queries were let through while the socket was full
            if (errno == EINTR || errno == ENOBUFS)
                continue;
            return;
        }
        for (size_t i = 0; i + NLMSG_HDRLEN <= (size_t) n;) {
            const struct nlmsghdr *h = (const struct nlmsghdr *) (rx + i);
            if (h->nlmsg_len < NLMSG_HDRLEN || h->nlmsg_len > (size_t) n - i)
                break;
            if ((h->nlmsg_type >> 8) == NFNL_SUBSYS_QUEUE && (h->nlmsg_type & 0xFF) == NFQNL_MSG_PACKET)
                handle_packet(NLMSG_DATA(h), h->nlmsg_len - NLMSG_HDRLEN);
            i += NLMSG_ALIGN(h->nlmsg_len);
        }
    }
}

// ---- process ----

static void write_pidfile(void) {
    char temp[4096];
    snprintf(temp, sizeof(temp), "%s.new", opt.pidfile);
    FILE *f = fopen(temp, "we");
    if (f == NULL)
        return;
    fprintf(f, "%d\n", getpid());
    fclose(f);
    rename(temp, opt.pidfile);
}

static void remove_pidfile(void) {
    FILE *f = fopen(opt.pidfile, "re");
    if (f == NULL)
        return;
    int pid = 0;
    if (fscanf(f, "%d", &pid) != 1)
        pid = 0;
    fclose(f);
    if (pid == getpid())
        unlink(opt.pidfile);
}

int main(int argc, char **argv) {
    for (int i = 1; i + 1 < argc; i += 2) {
        if (strcmp(argv[i], "-queue") == 0)
            opt.queue = atoi(argv[i + 1]);
        else if (strcmp(argv[i], "-rules") == 0)
            opt.rules = argv[i + 1];
        else if (strcmp(argv[i], "-pidfile") == 0)
            opt.pidfile = argv[i + 1];
    }
    if (opt.queue < 0 || opt.queue > 65535 || opt.rules == NULL || opt.pidfile == NULL) {
        say("ERR usage: %s -queue <n> -rules <file> -pidfile <file>\n", argc > 0 ? argv[0] : "dnsfilter");
        return 1;
    }
    signal(SIGPIPE, SIG_IGN);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask, SIGHUP);
    sigaddset(&mask, SIGUSR1);
    sigaddset(&mask, SIGTERM);
    sigaddset(&mask, SIGINT);
    sigprocmask(SIG_BLOCK, &mask, NULL);
    int sig = signalfd(-1, &mask, SFD_CLOEXEC);

    if (load_rules() < 0)
        return 1;
    raw4 = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    raw6 = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_RAW);
    int one = 1;
    // Kernels before 4.5 can't send a whole IPv6 packet: IPv6 queries are then let through
    if (raw6 >= 0 && setsockopt(raw6, IPPROTO_IPV6, IPV6_HDRINCL, &one, sizeof(one)) < 0) {
        say("ERR IPv6 answers: %s\n", strerror(errno));
        close(raw6);
        raw6 = -1;
    }
    if (raw4 < 0) {
        say("ERR raw socket: %s\n", strerror(errno));
        return 2;
    }
    if (open_queue() < 0)
        return 2;
    write_pidfile();
    say("READY %llu\n", (unsigned long long) rules.total);

    struct pollfd fds[2] = {{.fd = nl, .events = POLLIN}, {.fd = sig, .events = POLLIN}};
    for (;;) {
        if (poll(fds, sig >= 0 ? 2 : 1, -1) < 0) {
            if (errno == EINTR)
                continue;
            say("ERR poll: %s\n", strerror(errno));
            break;
        }
        if (fds[0].revents & POLLIN)
            read_queue();
        if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            // POLLERR: ENOBUFS, read by the next recv
            read_queue();
        }
        if (sig >= 0 && (fds[1].revents & POLLIN)) {
            struct signalfd_siginfo info;
            if (read(sig, &info, sizeof(info)) != sizeof(info))
                continue;
            if (info.ssi_signo == SIGHUP) {
                if (load_rules() == 0)
                    say("RELOAD %llu\n", (unsigned long long) rules.total);
            } else if (info.ssi_signo == SIGUSR1) {
                say("STATS queries=%llu blocked=%llu passed=%llu\n", (unsigned long long) queries,
                    (unsigned long long) blocked, (unsigned long long) passed);
            } else {
                break;
            }
        }
    }
    remove_pidfile();
    return 0;
}
