/*
    This file is part of Athena.

    Athena is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Athena is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Athena.  If not, see <http://www.gnu.org/licenses/>.
*/

// Addresses of blocked names (SNI_ADDRESSES). An app that kept an ad server's address from before, or got it from its own
// DNS, connects to it without asking Athena's DNS, so the blocked answer never reaches it. Athena answers a blocked query
// itself and never learns the real addresses, so it learns them here:
// - a blocked A or AAAA query that an app sent (TunnelManager calls jni_resolve_blocked): the event thread looks the name
//   up itself on a protected socket at the DNS server the app's query would have gone to, in the background, at most once
//   per name and type in IPB_RELOOK and IPB_RATE times a second, and keeps the addresses of the answer; the app already
//   has its blocked answer;
// - an answer replaced because its CNAME, DNAME or HTTPS target is blocked (dns.c): its own addresses, for free;
// - the address of a connection whose TLS server name, plain-HTTP host or QUIC server name is blocked.
// Each address is kept for the TTL of its record, IPB_TTL_MIN to IPB_TTL_MAX.
//
// A connection to such an address is blocked only when nothing names its server. A TCP connection is accepted before it
// connects upstream (as SNI_EARLY does) and its first bytes decide, with the same inspection as every connection
// (tcp_nat.c nat_sniff): a ClientHello with a server name or a plain-HTTP request with a host is judged by that name
// alone (an allowed one also marks the address shared), and only one without a name, other data, or no data at all (the
// server would speak first) is blocked by the address. A QUIC flow with a readable server name is judged by it the same
// way (udp_nat.c unat_quic_refused); other UDP datagrams to it are blocked. TunnelManager re-checks the name with the
// current rules for the app before anything is blocked, and logs it.
//
// Shared addresses are never blocked: an address that an allowed DNS answer or an allowed server name also had (sticky while
// kept), an address of the big shared CDNs and clouds (ipblock_cdn.h: Cloudflare, Fastly, CloudFront, Google's own
// services without Google Cloud's customers, Akamai, Meta, Apple, Microsoft's edge; 75% of the addresses of the Tranco
// top-1000 sites, 80% of the addresses of SDK ad hosts in 2026-12), LAN and special addresses, the DNS servers, DNS ports, and
// everything while the network is a captive portal. Athena's own connections are never checked.
//
// ipblock_cdn.h was made on 2026-12-07 from cloudflare.com/ips-v4 and ips-v6, api.fastly.com/public-ip-list,
// ip-ranges.amazonaws.com (service CLOUDFRONT), gstatic.com/ipranges goog.json minus cloud.json, iptoasn.com for
// Akamai (AS 20940 16625 12222 21342 21357 21399 23454 23455 33905 34164 35994 18680 18717 31108 31377 36183 393560),
// Meta (32934 63293) and Apple (714 6185), and 13.107.0.0/16, 150.171.0.0/16, 204.79.197.0/24, 2620:1ec::/36. IPv4 ranges
// less than 4096 addresses apart and IPv6 ranges less than a /48 apart are merged: a few more addresses are never blocked.

#include "../athena.h"
#include <android/multinetwork.h>

#include "ipblock_cdn.h"

static uint32_t ipb_hash(int version, const void *addr) {
    const uint8_t *a = (const uint8_t *) addr;
    uint32_t h = 2166136261u;
    for (int i = 0; i < (version == 4 ? 4 : 16); i++)
        h = (h ^ a[i]) * 16777619u;
    return h;
}

static uint32_t ipb_name_hash(const char *name, uint16_t qtype) {
    uint32_t h = 2166136261u ^ qtype;
    for (const char *p = name; *p; p++)
        h = (h ^ (uint8_t) *p) * 16777619u;
    return h | 1; // 0 = free slot
}

static size_t be16(const uint8_t *p) {
    return ((size_t) p[0] << 8) | p[1];
}

static struct ipb_table *ipb_table(struct context *ctx) {
    if (ctx->ipb == NULL) {
        ctx->ipb = ng_calloc(1, sizeof(struct ipb_table), "blocked addresses");
        if (ctx->ipb == NULL)
            return NULL;
        for (int i = 0; i < 2; i++) {
            ctx->ipb->fd[i] = -1;
            ctx->ipb->h[i].protocol = IPB_MARK;
            ctx->ipb->h[i].family = (uint8_t) i;
        }
        ctx->ipb->epoll_fd = -1;
        ctx->ipb->seed = (uint32_t) get_ms() ^ ((uint32_t) getpid() << 16) ^ 0x9E3779B9u;
    }
    return ctx->ipb;
}

static int ipb_on(struct context *ctx) {
    return (__atomic_load_n(&ctx->server_names, __ATOMIC_ACQUIRE) & SNI_ADDRESSES) &&
           !__atomic_load_n(&ctx->network_dns_clamp, __ATOMIC_ACQUIRE);
}

static int ipb_in4(uint32_t a) {
    size_t lo = 0, hi = sizeof(ipb_cdn4) / sizeof(ipb_cdn4[0]);
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (a < ipb_cdn4[mid][0])
            hi = mid;
        else if (a > ipb_cdn4[mid][1])
            lo = mid + 1;
        else
            return 1;
    }
    return 0;
}

static int ipb_in6(uint64_t a) {
    size_t lo = 0, hi = sizeof(ipb_cdn6) / sizeof(ipb_cdn6[0]);
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        if (a < ipb_cdn6[mid][0])
            hi = mid;
        else if (a > ipb_cdn6[mid][1])
            lo = mid + 1;
        else
            return 1;
    }
    return 0;
}

// An IPv4 address (host notation) that is never blocked: this network, private, shared (CGNAT), loopback, link-local,
// IETF protocol assignments, the VPN's own 198.18.0.0/15, multicast and reserved, or a shared CDN's
static int ipb_never4(uint32_t a) {
    return (a >> 24) == 0 || (a >> 24) == 10 || (a >> 22) == (100 << 2 | 1) || (a >> 24) == 127 || (a >> 16) == 0xA9FE ||
           (a >> 20) == 0xAC1 || (a >> 8) == 0xC00000 || (a >> 16) == 0xC0A8 || (a >> 17) == (0xC612 >> 1) ||
           (a >> 28) >= 14 || ipb_in4(a);
}

// The same for any address (network notation): IPv6 unspecified, loopback, link-local, unique local, multicast, and the
// IPv4 inside IPv4-mapped and NAT64 (64:ff9b::/96, 64:ff9b:1::/48) addresses
static int ipb_never(int version, const uint8_t *a) {
    if (version == 4)
        return ipb_never4(((uint32_t) a[0] << 24) | ((uint32_t) a[1] << 16) | ((uint32_t) a[2] << 8) | a[3]);
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF};
    static const uint8_t nat64[12] = {0, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0};
    static const uint8_t nat64l[6] = {0, 0x64, 0xFF, 0x9B, 0, 1};
    static const uint8_t zero[15] = {0};
    if (memcmp(a, zero, 15) == 0 || a[0] == 0xFF || (a[0] & 0xFE) == 0xFC || (a[0] == 0xFE && (a[1] & 0xC0) == 0x80))
        return 1;
    if (memcmp(a, mapped, 12) == 0 || memcmp(a, nat64, 12) == 0 || memcmp(a, nat64l, 6) == 0)
        return ipb_never4(((uint32_t) a[12] << 24) | ((uint32_t) a[13] << 16) | ((uint32_t) a[14] << 8) | a[15]);
    uint64_t hi = 0;
    for (int i = 0; i < 8; i++)
        hi = (hi << 8) | a[i];
    return ipb_in6(hi);
}

// A DNS server the VPN uses: its connections are never blocked by address
static int ipb_dns_server(const struct arguments *args, int version, const uint8_t *a) {
    struct context *ctx = args->ctx;
    if (version == 4) {
        uint32_t own = __atomic_load_n(&ctx->network_dns, __ATOMIC_ACQUIRE);
        struct in_addr fixed;
        return (own != 0 && memcmp(&own, a, 4) == 0) ||
               (inet_pton(AF_INET, ctx->dns_server_v4, &fixed) == 1 && memcmp(&fixed, a, 4) == 0);
    }
    return ctx->nat != NULL && ctx->nat->dns6.sin6_family == AF_INET6 && memcmp(&ctx->nat->dns6.sin6_addr, a, 16) == 0;
}

static struct ipb_addr *ipb_find(struct ipb_table *b, int version, const uint8_t *addr) {
    size_t alen = (version == 4 ? 4 : 16);
    uint32_t h = ipb_hash(version, addr);
    for (int i = 0; i < IPB_PROBE; i++) {
        struct ipb_addr *s = &b->slot[(h + i) % IPB_ADDRS];
        if (s->version == version && memcmp(s->addr, addr, alen) == 0)
            return s;
    }
    return NULL;
}

// Under ctx->lock: addr (network notation) belongs to the blocked name, for ttl seconds
static void ipb_keep(struct context *ctx, int version, const uint8_t *addr, uint32_t ttl, const char *name) {
    if (ipb_never(version, addr))
        return;
    struct ipb_table *b = ipb_table(ctx);
    if (b == NULL)
        return;
    time_t now = time(NULL);
    size_t alen = (version == 4 ? 4 : 16);
    uint32_t h = ipb_hash(version, addr);
    struct ipb_addr *use = NULL, *spare = NULL, *first = NULL;
    for (int i = 0; i < IPB_PROBE && use == NULL; i++) {
        struct ipb_addr *s = &b->slot[(h + i) % IPB_ADDRS];
        if (s->version == version && memcmp(s->addr, addr, alen) == 0)
            use = s;
        else if (s->version == 0 || s->expires < now) {
            if (spare == NULL)
                spare = s;
        } else if (first == NULL || s->expires < first->expires)
            first = s;
    }
    if (ttl < IPB_TTL_MIN)
        ttl = IPB_TTL_MIN;
    if (ttl > IPB_TTL_MAX)
        ttl = IPB_TTL_MAX;
    time_t expires = now + (time_t) ttl;
    uint8_t shared = (sni_explained(ctx, version, addr) != NULL);
    if (use != NULL && use->expires >= now) {
        shared |= use->shared;
        if (use->expires > expires)
            expires = use->expires;
    }
    if (use == NULL)
        use = (spare != NULL ? spare : first);
    int known = (use->version == version && memcmp(use->addr, addr, alen) == 0 && use->expires >= now);
    memset(use, 0, sizeof(*use));
    use->version = (uint8_t) version;
    memcpy(use->addr, addr, alen);
    use->expires = expires;
    use->shared = shared;
    strncpy(use->name, name, SNI_NAME_LEN - 1);
    if (!known) {
        b->learned++;
        char a[INET6_ADDRSTRLEN];
        inet_ntop(version == 4 ? AF_INET : AF_INET6, addr, a, sizeof(a));
        log_android(ANDROID_LOG_DEBUG, "Address %s of the blocked %s kept for %u s%s (%u learned)", a, name, ttl,
                    shared ? ", shared with an allowed name: not blocked" : "", b->learned);
    }
}

// Under ctx->lock: the host name of a connection to addr (TLS, plain HTTP, QUIC) was blocked
void ipb_learn(struct context *ctx, int version, const void *addr, const char *name) {
    if (ipb_on(ctx))
        ipb_keep(ctx, version, (const uint8_t *) addr, IPB_TTL_MIN, name);
}

// Under ctx->lock: an allowed DNS answer or an allowed host name of a connection has addr too. It stays unblocked while
// it is kept.
void ipb_allowed(struct context *ctx, int version, const void *addr) {
    if (ctx->ipb == NULL)
        return;
    struct ipb_addr *s = ipb_find(ctx->ipb, version, (const uint8_t *) addr);
    if (s != NULL && !s->shared && s->expires >= time(NULL)) {
        s->shared = 1;
        char a[INET6_ADDRSTRLEN];
        inet_ntop(version == 4 ? AF_INET : AF_INET6, addr, a, sizeof(a));
        log_android(ANDROID_LOG_DEBUG, "Address %s of the blocked %s is shared with an allowed name: not blocked", a, s->name);
    }
}

// Skips the DNS name at *off (labels, or a compression pointer). -1 if it runs past the message.
static int ipb_skip_name(const uint8_t *msg, size_t len, size_t *off) {
    for (int labels = 0; labels < 128; labels++) {
        if (*off >= len)
            return -1;
        uint8_t l = msg[*off];
        if (l == 0) {
            (*off)++;
            return 0;
        }
        if ((l & 0xC0) == 0xC0) {
            if (*off + 2 > len)
                return -1;
            *off += 2;
            return 0;
        }
        if (l > 63)
            return -1;
        *off += 1 + l;
    }
    return -1;
}

// Under ctx->lock: the A and AAAA records of an answer (msg, len bytes) for the blocked name
void ipb_answer(struct context *ctx, const uint8_t *msg, size_t len, const char *name) {
    if (!ipb_on(ctx) || len < 12 || !(msg[2] & 0x80) || (msg[3] & 0x0F) != 0)
        return;
    size_t qd = be16(msg + 4), an = be16(msg + 6);
    size_t off = 12;
    for (size_t i = 0; i < qd; i++) {
        if (ipb_skip_name(msg, len, &off) || off + 4 > len)
            return;
        off += 4;
    }
    for (size_t i = 0; i < an; i++) {
        if (ipb_skip_name(msg, len, &off) || off + 10 > len)
            return;
        size_t type = be16(msg + off), class = be16(msg + off + 2), rdlen = be16(msg + off + 8);
        uint32_t ttl = ((uint32_t) msg[off + 4] << 24) | ((uint32_t) msg[off + 5] << 16) | ((uint32_t) msg[off + 6] << 8) | msg[off + 7];
        off += 10;
        if (off + rdlen > len)
            return;
        if (class == 1 && type == 1 && rdlen == 4)
            ipb_keep(ctx, 4, msg + off, ttl, name);
        else if (class == 1 && type == 28 && rdlen == 16)
            ipb_keep(ctx, 6, msg + off, ttl, name);
        off += rdlen;
    }
}

// Under ctx->lock: the blocked name daddr (network notation) belongs to, when a connection to it on dport is blocked
// without a usable name of its own, else NULL
const char *ipb_check(const struct arguments *args, int version, const void *daddr, uint16_t dport) {
    struct context *ctx = args->ctx;
    if (ctx->ipb == NULL || !ipb_on(ctx) || dport == 53 || dport == 853 || dport == 5353)
        return NULL;
    struct ipb_addr *s = ipb_find(ctx->ipb, version, (const uint8_t *) daddr);
    if (s == NULL || s->shared || s->expires < time(NULL) || ipb_dns_server(args, version, (const uint8_t *) daddr))
        return NULL;
    if (sni_explained(ctx, version, daddr) != NULL) {
        s->shared = 1;
        return NULL;
    }
    return s->name;
}

// Event thread only, under ctx->lock: a UDP datagram of an app to daddr:dest that the rules allowed. Returns 1 when it is
// blocked as the address of a blocked name; *icmp says whether it gets an ICMP error, at most IPB_ICMP a second. A
// verdict holds IPB_RECENT_TTL seconds for the flow, so TunnelManager is asked once, not for every datagram.
int ipb_udp_blocked(const struct arguments *args, int version, const void *saddr, __be16 source, const void *daddr, __be16 dest, int *icmp) {
    const char *name = ipb_check(args, version, daddr, ntohs(dest));
    if (name == NULL)
        return 0;
    struct ipb_table *b = args->ctx->ipb;
    time_t now = time(NULL);
    size_t alen = (version == 4 ? 4 : 16);
    int blocked = -1;
    for (int i = 0; i < IPB_RECENT && blocked < 0; i++) {
        struct ipb_recent *r = &b->recent[i];
        if (r->until >= now && r->version == version && r->source == source && r->dest == dest && memcmp(r->daddr, daddr, alen) == 0)
            blocked = r->blocked;
    }
    if (blocked < 0) {
        char n[SNI_NAME_LEN];
        strncpy(n, name, sizeof(n) - 1);
        n[sizeof(n) - 1] = 0;
        blocked = (check_blocked_address(args, n, -1, IPPROTO_UDP, version, saddr, ntohs(source), daddr, ntohs(dest)) ? 1 : 0);
        struct ipb_recent *r = &b->recent[b->recent_next];
        b->recent_next = (b->recent_next + 1) % IPB_RECENT;
        memset(r, 0, sizeof(*r));
        r->until = now + IPB_RECENT_TTL;
        r->version = (uint8_t) version;
        r->blocked = (uint8_t) blocked;
        memcpy(r->daddr, daddr, alen);
        r->source = source;
        r->dest = dest;
        char d[INET6_ADDRSTRLEN];
        inet_ntop(version == 4 ? AF_INET : AF_INET6, daddr, d, sizeof(d));
        if (blocked)
            b->blocked++;
        log_android(blocked ? ANDROID_LOG_INFO : ANDROID_LOG_DEBUG, "UDP relay: :%u -> %s:%u is an address of the blocked %s, %s",
                    ntohs(source), d, ntohs(dest), n, blocked ? "blocked" : "allowed by the rules");
    }
    if (blocked) {
        if (b->icmp_sec != now) {
            b->icmp_sec = now;
            b->icmp_n = 0;
        }
        *icmp = (b->icmp_n++ < IPB_ICMP);
    }
    return blocked;
}

// The name and type of a standard query for A or AAAA with one question (msg, len bytes). 0 when it is one.
int ipb_parse_query(const uint8_t *msg, size_t len, struct ipb_query *q) {
    if (len < 12 + 1 + 4 || (msg[2] & 0xF8) != 0 || be16(msg + 4) != 1)
        return -1;
    size_t off = 12, n = 0;
    for (;;) {
        if (off >= len)
            return -1;
        uint8_t l = msg[off];
        if (l == 0)
            break;
        if (l > 63 || off + 1 + l > len || n + l + 1 >= IPB_NAME_MAX)
            return -1;
        if (n > 0)
            q->name[n++] = '.';
        for (size_t i = 1; i <= l; i++) {
            uint8_t c = msg[off + i];
            if (c >= 'A' && c <= 'Z')
                c = (uint8_t) (c + 32);
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
                return -1;
            q->name[n++] = (char) c;
        }
        off += 1 + l;
    }
    if (n == 0 || off + 5 > len)
        return -1;
    q->name[n] = 0;
    q->qtype = (uint16_t) be16(msg + off + 1);
    if (be16(msg + off + 3) != 1 || (q->qtype != 1 && q->qtype != 28))
        return -1;
    return 0;
}

static void ipb_close_fd(struct ipb_table *b, int i) {
    if (b->fd[i] < 0)
        return;
    if (b->epoll_fd >= 0)
        epoll_ctl(b->epoll_fd, EPOLL_CTL_DEL, b->fd[i], NULL);
    close(b->fd[i]);
    b->fd[i] = -1;
}

// The protected socket of the lookups to a DNS server of family, bound to net like the DNS flows' sockets
static int ipb_socket(const struct arguments *args, struct ipb_table *b, int six, uint64_t net, int epoll_fd) {
    if (b->fd[six] >= 0 && b->net[six] == net && b->epoll_fd == epoll_fd)
        return b->fd[six];
    ipb_close_fd(b, six);
    if (b->epoll_fd != epoll_fd) {
        ipb_close_fd(b, 1 - six);
        b->epoll_fd = epoll_fd;
    }
    int sock = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (sock < 0)
        return -1;
    if (protect_socket(args, sock)) {
        close(sock);
        return -1;
    }
    if (net != 0 && android_setsocknetwork((net_handle_t) net, sock))
        log_android(ANDROID_LOG_WARN, "Blocked addresses: binding the lookup socket to network %llu error %d: %s",
                    (unsigned long long) net, errno, strerror(errno));
    int on = 1;
    if (six && setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on))) {
        close(sock);
        return -1;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLERR;
    ev.data.ptr = &b->h[six];
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, sock, &ev)) {
        close(sock);
        return -1;
    }
    b->fd[six] = sock;
    b->net[six] = net;
    return sock;
}

// Sends the lookup of q to the DNS server the app's query would have gone to
static void ipb_lookup(const struct arguments *args, struct ipb_table *b, const struct ipb_query *q, int epoll_fd) {
    time_t now = time(NULL);
    struct ipb_pending *p = NULL;
    for (int i = 0; i < IPB_PENDING && p == NULL; i++)
        if (b->pending[i].sent == 0 || b->pending[i].sent + IPB_TIMEOUT < now)
            p = &b->pending[i];
    if (p == NULL)
        return;

    uint8_t msg[12 + IPB_NAME_MAX + 1 + 4];
    memset(msg, 0, 12);
    b->seed ^= b->seed << 13;
    b->seed ^= b->seed >> 17;
    b->seed ^= b->seed << 5;
    uint16_t id = (uint16_t) (b->seed ^ (uint32_t) get_ms());
    msg[0] = (uint8_t) (id >> 8);
    msg[1] = (uint8_t) id;
    msg[2] = 0x01; // RD
    msg[5] = 1;
    size_t off = 12;
    const char *label = q->name;
    while (*label) {
        const char *dot = strchr(label, '.');
        size_t l = (dot != NULL ? (size_t) (dot - label) : strlen(label));
        if (l == 0 || l > 63 || off + 1 + l + 1 + 4 > sizeof(msg))
            return;
        msg[off] = (uint8_t) l;
        memcpy(msg + off + 1, label, l);
        off += 1 + l;
        label += l + (dot != NULL ? 1 : 0);
    }
    msg[off++] = 0;
    msg[off++] = (uint8_t) (q->qtype >> 8);
    msg[off++] = (uint8_t) q->qtype;
    msg[off++] = 0;
    msg[off++] = 1;

    union unat_sock to;
    uint64_t net;
    unat_dns_target(args, &to, &net);
    int six = (to.sa.sa_family == AF_INET6);
    int sock = ipb_socket(args, b, six, net, epoll_fd);
    if (sock < 0)
        return;
    if (sendto(sock, msg, off, MSG_NOSIGNAL, &to.sa, six ? sizeof(to.in6) : sizeof(to.in4)) < 0) {
        log_android(ANDROID_LOG_DEBUG, "Blocked addresses: lookup of %s not sent, error %d: %s", q->name, errno, strerror(errno));
        return;
    }
    memset(p, 0, sizeof(*p));
    p->sent = now;
    p->id = id;
    p->qtype = q->qtype;
    p->to = to;
    strcpy(p->name, q->name);
    log_android(ANDROID_LOG_DEBUG, "Blocked addresses: looking up %s %s", q->name, q->qtype == 1 ? "A" : "AAAA");
}

// Event thread only, at the top of its loop, under ctx->lock: looks up the blocked names of jni_resolve_blocked
void ipb_run(const struct arguments *args, int epoll_fd) {
    struct context *ctx = args->ctx;
    if (__atomic_load_n(&ctx->ipb_queued, __ATOMIC_ACQUIRE) == 0)
        return;
    struct ipb_query q[IPB_QUEUE];
    int n = 0;
    if (pthread_mutex_lock(&ctx->reset_lock) == 0) {
        n = ctx->ipb_queued;
        memcpy(q, ctx->ipb_queue, (size_t) n * sizeof(q[0]));
        __atomic_store_n(&ctx->ipb_queued, 0, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&ctx->reset_lock);
    }
    if (n == 0 || !ipb_on(ctx) || ctx->nat == NULL)
        return;
    struct ipb_table *b = ipb_table(ctx);
    if (b == NULL)
        return;
    int ipv6 = __atomic_load_n(&ctx->ipv6, __ATOMIC_ACQUIRE);
    time_t now = time(NULL);
    for (int i = 0; i < n; i++) {
        // No AAAA while IPv6 is refused: the apps cannot connect over it
        if (q[i].qtype == 28 && !ipv6)
            continue;
        uint32_t h = ipb_name_hash(q[i].name, q[i].qtype);
        int slot = (int) (h % IPB_LOOKED);
        if (b->looked[slot] == h && b->looked_at[slot] + IPB_RELOOK > now)
            continue;
        if (b->rate_sec != now) {
            b->rate_sec = now;
            b->rate_n = 0;
        }
        if (b->rate_n >= IPB_RATE) {
            log_android(ANDROID_LOG_DEBUG, "Blocked addresses: more than %d lookups this second, %s not looked up", IPB_RATE, q[i].name);
            continue;
        }
        b->rate_n++;
        b->looked[slot] = h;
        b->looked_at[slot] = now;
        ipb_lookup(args, b, &q[i], epoll_fd);
    }
}

static int ipb_same_sock(const union unat_sock *a, const union unat_sock *b) {
    if (a->sa.sa_family != b->sa.sa_family)
        return 0;
    if (a->sa.sa_family == AF_INET)
        return a->in4.sin_addr.s_addr == b->in4.sin_addr.s_addr && a->in4.sin_port == b->in4.sin_port;
    return a->in6.sin6_port == b->in6.sin6_port && memcmp(&a->in6.sin6_addr, &b->in6.sin6_addr, 16) == 0;
}

// The question of an answer (msg, len bytes) is name and qtype
static int ipb_question(const uint8_t *msg, size_t len, const char *name, uint16_t qtype) {
    size_t off = 12;
    const char *p = name;
    for (;;) {
        if (off >= len)
            return 0;
        uint8_t l = msg[off];
        if (l == 0)
            break;
        if (l > 63 || off + 1 + l > len)
            return 0;
        if (p != name && *p++ != '.')
            return 0;
        for (size_t i = 1; i <= l; i++, p++)
            if (*p == 0 || tolower(msg[off + i]) != *p)
                return 0;
        off += 1 + l;
    }
    return *p == 0 && off + 5 <= len && be16(msg + off + 1) == qtype && be16(msg + off + 3) == 1;
}

// Event thread only, under ctx->lock: an answer to a lookup, or an error, on a lookup socket
void ipb_event(const struct arguments *args, const struct epoll_event *ev) {
    struct ipb_table *b = args->ctx->ipb;
    const struct ipb_handle *h = (const struct ipb_handle *) ev->data.ptr;
    if (b == NULL || b->fd[h->family] < 0)
        return;
    int sock = b->fd[h->family];
    if (ev->events & EPOLLERR) {
        int err = 0;
        socklen_t elen = sizeof(err);
        getsockopt(sock, SOL_SOCKET, SO_ERROR, &err, &elen);
    }
    uint8_t buf[4096];
    for (int n = 0; n < UDP_YIELD; n++) {
        union unat_sock from;
        socklen_t flen = sizeof(from);
        memset(&from, 0, sizeof(from));
        ssize_t r = recvfrom(sock, buf, sizeof(buf), MSG_DONTWAIT, &from.sa, &flen);
        if (r < 0)
            return;
        if (r < 12 || !(buf[2] & 0x80))
            continue;
        uint16_t id = (uint16_t) be16(buf);
        time_t now = time(NULL);
        for (int i = 0; i < IPB_PENDING; i++) {
            struct ipb_pending *p = &b->pending[i];
            if (p->sent == 0 || p->sent + IPB_TIMEOUT < now || p->id != id || !ipb_same_sock(&p->to, &from) ||
                !ipb_question(buf, (size_t) r, p->name, p->qtype))
                continue;
            ipb_answer(args->ctx, buf, (size_t) r, p->name);
            p->sent = 0;
            break;
        }
    }
}

// Event thread only, when its loop ends: the lookup sockets go with its epoll
void ipb_close(const struct arguments *args) {
    struct ipb_table *b = args->ctx->ipb;
    if (b == NULL)
        return;
    for (int i = 0; i < 2; i++)
        ipb_close_fd(b, i);
    b->epoll_fd = -1;
    memset(b->pending, 0, sizeof(b->pending));
}

void ipb_free(struct context *ctx) {
    if (ctx->ipb != NULL) {
        for (int i = 0; i < 2; i++)
            if (ctx->ipb->fd[i] >= 0)
                close(ctx->ipb->fd[i]);
        ng_free(ctx->ipb, __FILE__, __LINE__);
        ctx->ipb = NULL;
    }
}
