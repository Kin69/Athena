/*
    This file is part of NetGuard.

    NetGuard is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetGuard is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetGuard.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2015-2024 by Marcel Bokhorst (M66B)
*/

// TCP through the device kernel ("system stack"), the design of SagerNet/sing-tun's stack_system.go
// (GPL-3.0-or-later): an app's TCP packet from A:a to S:s is rewritten to come from next:n and go to tun:P, where
// tun is the VPN address, next = tun + 1, P a listener of this engine and n a NAT port that maps back to (A:a, S:s),
// and written back to the tun. The kernel delivers it to the listener, so the app's TCP talks to a real TCP stack
// (retransmission, SACK, persist, keepalive, half-close). The listener's packets to next:n come out of the tun and
// are rewritten back to S:s -> A:a. The engine relays the accepted socket's bytes to an upstream socket that is
// protected from the VPN. The app's SYN is held until the upstream connect succeeds, so a refused or unreachable
// server still refuses the app's SYN with an RST. IPv6 works the same way with a listener of its own (nat_init6).
// The app's first bytes are not relayed until the host name in them is checked (nat_sniff): the server name of a TLS
// ClientHello (sni.c), with TLS server name checks on (jni_set_server_names), or the host of a plain-HTTP request
// (http_host.c), always. A blocked name gets an RST both ways before anything goes upstream. A connection to port 443
// that no recent DNS answer explains can be accepted before its upstream connect (SNI_EARLY): then a blocked server
// never sees the connection at all.

#include "ip6.h"

#include <ifaddrs.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <android/multinetwork.h>

#define NAT_PENDING 1 // the app's SYN is held while the upstream socket connects
#define NAT_FORWARDED 2 // the SYN went to the kernel, the listener has not accepted it yet
#define NAT_RELAY 3 // accepted: the engine relays between fd[NAT_APP] and fd[NAT_UP]
#define NAT_CLOSED 4 // no sockets anymore, the mapping stays NAT_CLOSED_TIMEOUT for the last RST/FIN/ACK
#define NAT_EARLY 5 // accepted without an upstream socket (SNI_EARLY): the ClientHello is read before it connects
#define NAT_UPCONNECT 6 // accepted early, the upstream socket connects

#define NAT_APP 0
#define NAT_UP 1
#define NAT_LISTEN 2
#define NAT_LISTEN6 3

#define NAT_PUMP_MAX 4 // relay reads per direction and wake-up: a bulk transfer does not hold up the other connections

static const char *nat_state_name(uint8_t state) {
    switch (state) {
        case NAT_PENDING: return "pending";
        case NAT_FORWARDED: return "forwarded";
        case NAT_RELAY: return "relay";
        case NAT_CLOSED: return "closed";
        case NAT_EARLY: return "early";
        case NAT_UPCONNECT: return "early, connecting";
        default: return "?";
    }
}

// RFC 1624 eqn. 3: HC' = ~(~HC + ~m + m'), over 16-bit words in network notation
static void csum_replace(uint16_t *check, const void *from, const void *to, int words) {
    const uint16_t *f = (const uint16_t *) from;
    const uint16_t *t = (const uint16_t *) to;
    uint32_t sum = (uint16_t) ~*check;
    for (int i = 0; i < words; i++) {
        sum += (uint16_t) ~f[i];
        sum += t[i];
    }
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    *check = (uint16_t) ~sum;
}

// Rewrites the addresses and ports of an IPv4 TCP packet in place, with incremental IP and TCP checksums
static void nat_rewrite(struct iphdr *ip, struct tcphdr *tcp, __be32 saddr, __be16 source, __be32 daddr, __be16 dest) {
    if (ip->saddr != saddr) {
        csum_replace(&ip->check, &ip->saddr, &saddr, 2);
        csum_replace(&tcp->check, &ip->saddr, &saddr, 2);
        ip->saddr = saddr;
    }
    if (ip->daddr != daddr) {
        csum_replace(&ip->check, &ip->daddr, &daddr, 2);
        csum_replace(&tcp->check, &ip->daddr, &daddr, 2);
        ip->daddr = daddr;
    }
    if (tcp->source != source) {
        csum_replace(&tcp->check, &tcp->source, &source, 1);
        tcp->source = source;
    }
    if (tcp->dest != dest) {
        csum_replace(&tcp->check, &tcp->dest, &dest, 1);
        tcp->dest = dest;
    }
}

static void nat_rewrite6(struct ip6_hdr *ip, struct tcphdr *tcp, const struct in6_addr *saddr, __be16 source, const struct in6_addr *daddr, __be16 dest) {
    csum_replace(&tcp->check, &ip->ip6_src, saddr, 8);
    ip->ip6_src = *saddr;
    csum_replace(&tcp->check, &ip->ip6_dst, daddr, 8);
    ip->ip6_dst = *daddr;
    csum_replace(&tcp->check, &tcp->source, &source, 1);
    tcp->source = source;
    csum_replace(&tcp->check, &tcp->dest, &dest, 1);
    tcp->dest = dest;
}

// A packet of the app's connection to the listener, from the entry's NAT port
static void nat_to_listener(const struct nat_table *t, const struct nat_entry *e, uint8_t *pkt, struct tcphdr *tcp) {
    if (e->version == 4)
        nat_rewrite((struct iphdr *) pkt, tcp, t->next_addr, htons(e->port), t->tun_addr, htons(t->listen_port));
    else
        nat_rewrite6((struct ip6_hdr *) pkt, tcp, &t->next6, htons(e->port), &t->tun6, htons(t->listen6_port));
}

// The folded sum of a TCP segment with its pseudo header: 0xFFFF when the checksum is right
static uint16_t csum_fold_tcp(const uint8_t *pkt, const uint8_t *seg, size_t len) {
    uint32_t sum;
    if (pkt[0] >> 4 == 4) {
        const struct iphdr *ip = (const struct iphdr *) pkt;
        struct ippseudo pseudo;
        memset(&pseudo, 0, sizeof(pseudo));
        pseudo.ippseudo_src.s_addr = ip->saddr;
        pseudo.ippseudo_dst.s_addr = ip->daddr;
        pseudo.ippseudo_p = IPPROTO_TCP;
        pseudo.ippseudo_len = htons((uint16_t) len);
        sum = calc_checksum(0, (uint8_t *) &pseudo, sizeof(pseudo));
    } else {
        const struct ip6_hdr *ip = (const struct ip6_hdr *) pkt;
        struct ip6_hdr_pseudo pseudo;
        memset(&pseudo, 0, sizeof(pseudo));
        pseudo.ip6ph_src = ip->ip6_src;
        pseudo.ip6ph_dst = ip->ip6_dst;
        pseudo.ip6ph_len = htonl((uint32_t) len);
        pseudo.ip6ph_nxt = IPPROTO_TCP;
        sum = calc_checksum(0, (uint8_t *) &pseudo, sizeof(pseudo));
    }
    sum += calc_checksum(0, seg, len);
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t) sum;
}

static uint32_t nat_hash(__be32 saddr, __be16 source, __be32 daddr, __be16 dest) {
    uint32_t h = saddr ^ (daddr * 31) ^ (((uint32_t) source << 16) | dest);
    h *= 2654435761u;
    return (h >> 16) % NAT_HASH_SIZE;
}

static uint32_t nat_hash6(const struct in6_addr *saddr, __be16 source, const struct in6_addr *daddr, __be16 dest) {
    uint32_t h = ((uint32_t) source << 16) | dest;
    for (int i = 0; i < 4; i++)
        h = (h ^ saddr->s6_addr32[i] ^ (daddr->s6_addr32[i] * 31)) * 2654435761u;
    return (h >> 16) % NAT_HASH_SIZE;
}

static uint32_t nat_entry_hash(const struct nat_entry *e) {
    if (e->version == 4)
        return nat_hash(e->saddr.ip4, e->source, e->daddr.ip4, e->dest);
    return nat_hash6(&e->saddr.ip6, e->source, &e->daddr.ip6, e->dest);
}

static const char *nat_addr(int version, const void *addr, char *buf) {
    inet_ntop(version == 4 ? AF_INET : AF_INET6, addr, buf, INET6_ADDRSTRLEN);
    return buf;
}

// The IPv4 or IPv6 address of the tun interface: TUNGETIFF names it, else the first point-to-point tun* interface. The
// kernel gives it an fe80:: address too, which is not it.
static int get_tun_address(int tun, int family, void *addr) {
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    int named = (ioctl(tun, TUNGETIFF, &ifr) == 0);
    if (!named)
        log_android(ANDROID_LOG_WARN, "Kernel TCP: TUNGETIFF error %d: %s, looking for a tun interface", errno, strerror(errno));

    struct ifaddrs *list = NULL;
    if (getifaddrs(&list)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: getifaddrs error %d: %s", errno, strerror(errno));
        return -1;
    }
    int found = 0;
    for (struct ifaddrs *ifa = list; ifa != NULL && !found; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != family || ifa->ifa_name == NULL)
            continue;
        const struct in6_addr *ip6 = &((struct sockaddr_in6 *) ifa->ifa_addr)->sin6_addr;
        if (family == AF_INET6 && IN6_IS_ADDR_LINKLOCAL(ip6))
            continue;
        if (named ? strcmp(ifa->ifa_name, ifr.ifr_name) == 0 :
            (strncmp(ifa->ifa_name, "tun", 3) == 0 && (ifa->ifa_flags & IFF_POINTOPOINT))) {
            if (family == AF_INET6)
                memcpy(addr, ip6, sizeof(struct in6_addr));
            else
                memcpy(addr, &((struct sockaddr_in *) ifa->ifa_addr)->sin_addr, sizeof(struct in_addr));
            found = 1;
        }
    }
    freeifaddrs(list);
    return found ? 0 : -1;
}

// A listener on addr, which gets the port the kernel picked. -1 on failure
static int nat_listen(struct sockaddr *addr, socklen_t alen) {
    int fd = socket(addr->sa_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: listener socket error %d: %s", errno, strerror(errno));
        return -1;
    }
    // SO_REUSEADDR also keeps the kernel from giving an app's connection the listener's port as its local port
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    // The accepted sockets inherit it: urgent data is relayed as data
    setsockopt(fd, SOL_SOCKET, SO_OOBINLINE, &on, sizeof(on));
    if (bind(fd, addr, alen) || listen(fd, NAT_BACKLOG) || getsockname(fd, addr, &alen)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: listener error %d: %s", errno, strerror(errno));
        close(fd);
        return -1;
    }
    return fd;
}

static int nat_watch_listener(int epoll_fd, int fd, struct nat_handle *h, uint8_t side) {
    h->protocol = NAT_MARK;
    h->side = side;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLERR;
    ev.data.ptr = h;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: epoll add listener error %d: %s", errno, strerror(errno));
        return -1;
    }
    return 0;
}

int nat_init(const struct arguments *args, int epoll_fd) {
    __be32 tun_addr;
    if (get_tun_address(args->tun, AF_INET, &tun_addr)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: no address of the tun, IPv4 is dropped until there is one");
        return -1;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = tun_addr;
    int fd = nat_listen((struct sockaddr *) &addr, sizeof(addr));
    if (fd < 0)
        return -1;

    struct nat_table *t = ng_calloc(1, sizeof(struct nat_table), "nat table");
    t->by_port = ng_calloc(65536, sizeof(struct nat_entry *), "nat ports");
    t->buf = ng_malloc(NAT_BUF_SIZE, "nat buffer");
    t->epoll_fd = epoll_fd;
    t->listen_fd = fd;
    t->listen_port = ntohs(addr.sin_port);
    t->tun_addr = tun_addr;
    t->next_addr = htonl(ntohl(tun_addr) + 1);
    t->next_port = NAT_PORT_MIN;
    t->probe[0] = t->probe[1] = -1;

    if (nat_watch_listener(epoll_fd, fd, &t->hlisten, NAT_LISTEN)) {
        close(fd);
        ng_free(t->buf, __FILE__, __LINE__);
        ng_free(t->by_port, __FILE__, __LINE__);
        ng_free(t, __FILE__, __LINE__);
        return -1;
    }

    char a[INET6_ADDRSTRLEN], n[INET6_ADDRSTRLEN];
    log_android(ANDROID_LOG_WARN, "Kernel TCP: listening on %s:%u, NAT source %s", nat_addr(4, &t->tun_addr, a), t->listen_port, nat_addr(4, &t->next_addr, n));
    args->ctx->nat = t;
    return 0;
}

// Event thread only, for every IPv6 packet while IPv6 is on: sets up the IPv6 listener, tried at most once a second. The
// IPv4 one keeps running whatever happens.
void nat_init6(const struct arguments *args, int epoll_fd) {
    struct nat_table *t = args->ctx->nat;
    if (t->has6 || t->tried6 == time(NULL))
        return;
    t->tried6 = time(NULL);

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_family = AF_INET6;
    if (get_tun_address(args->tun, AF_INET6, &addr.sin6_addr)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: no IPv6 address of the tun, IPv6 TCP is refused until there is one");
        return;
    }
    int fd = nat_listen((struct sockaddr *) &addr, sizeof(addr));
    if (fd < 0)
        return;
    if (nat_watch_listener(epoll_fd, fd, &t->hlisten6, NAT_LISTEN6)) {
        close(fd);
        return;
    }

    t->listen6_fd = fd;
    t->listen6_port = ntohs(addr.sin6_port);
    t->tun6 = addr.sin6_addr;
    t->next6 = addr.sin6_addr;
    for (int i = 15; i >= 0 && ++t->next6.s6_addr[i] == 0; i--);
    t->has6 = 1;
    char a[INET6_ADDRSTRLEN], n[INET6_ADDRSTRLEN];
    log_android(ANDROID_LOG_WARN, "Kernel TCP: listening on [%s]:%u, NAT source %s", nat_addr(6, &t->tun6, a), t->listen6_port, nat_addr(6, &t->next6, n));
}

static void nat_unhash(struct nat_table *t, struct nat_entry *e) {
    if (!e->hashed)
        return;
    struct nat_entry **pp = &t->hash[nat_entry_hash(e)];
    while (*pp != NULL && *pp != e)
        pp = &(*pp)->hnext;
    if (*pp == e)
        *pp = e->hnext;
    e->hnext = NULL;
    e->hashed = 0;
}

// The time (get_ms) the entry's sniff gives up, or its early wait ends, 0 = none
static void nat_sniff_until(struct nat_table *t, struct nat_entry *e, long long at) {
    if (e->sniff_until == 0 && at > 0)
        t->sniff_due++;
    else if (e->sniff_until > 0 && at == 0)
        t->sniff_due--;
    e->sniff_until = at;
}

// The app's bytes are relayed from now on
static void nat_sniff_end(struct nat_table *t, struct nat_entry *e) {
    e->sniff = 0;
    nat_sniff_until(t, e, 0);
}

static void nat_close_fd(struct nat_entry *e, int i, int abort, int epoll_fd) {
    if (e->fd[i] < 0)
        return;
    if (e->registered[i])
        epoll_ctl(epoll_fd, EPOLL_CTL_DEL, e->fd[i], NULL);
    e->registered[i] = 0;
    if (abort) {
        // close() then sends an RST instead of a FIN: to the app through the tun, or to the server
        struct linger l = {1, 0};
        setsockopt(e->fd[i], SOL_SOCKET, SO_LINGER, &l, sizeof(l));
    }
    if (close(e->fd[i]))
        log_android(ANDROID_LOG_WARN, "Kernel TCP: close socket %d error %d: %s", e->fd[i], errno, strerror(errno));
    e->fd[i] = -1;
}

static void nat_free(struct nat_table *t, struct nat_entry *e, int epoll_fd) {
    nat_sniff_end(t, e);
    nat_close_fd(e, NAT_APP, 1, epoll_fd);
    nat_close_fd(e, NAT_UP, 1, epoll_fd);
    if (e->state != NAT_CLOSED)
        t->active--;
    nat_unhash(t, e);
    if (t->by_port[e->port] == e)
        t->by_port[e->port] = NULL;
    if (e->prev != NULL)
        e->prev->next = e->next;
    else
        t->all = e->next;
    if (e->next != NULL)
        e->next->prev = e->prev;
    t->entries--;
    for (int i = 0; i < 2; i++)
        if (e->pend[i].data != NULL)
            ng_free(e->pend[i].data, __FILE__, __LINE__);
    if (e->syn != NULL)
        ng_free(e->syn, __FILE__, __LINE__);
    nat_dns_free(e);
    ng_free(e, __FILE__, __LINE__);
}

// Closes both sockets (abort: with an RST each) and keeps the mapping for the packets still on their way
void nat_finish(struct nat_table *t, struct nat_entry *e, int abort, int epoll_fd, const char *why) {
    if (e->state == NAT_CLOSED)
        return;
    log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d %s: %s in %s after %lld ms, to app %llu B, to server %llu B",
                e->port, e->uid, abort ? "reset" : "closed", why, nat_state_name(e->state), get_ms() - e->created,
                (unsigned long long) e->bytes[NAT_APP], (unsigned long long) e->bytes[NAT_UP]);
    nat_sniff_end(t, e);
    nat_close_fd(e, NAT_APP, abort, epoll_fd);
    nat_close_fd(e, NAT_UP, abort, epoll_fd);
    for (int i = 0; i < 2; i++)
        if (e->pend[i].data != NULL) {
            ng_free(e->pend[i].data, __FILE__, __LINE__);
            e->pend[i].data = NULL;
            e->pend[i].start = e->pend[i].end = 0;
        }
    if (e->syn != NULL) {
        ng_free(e->syn, __FILE__, __LINE__);
        e->syn = NULL;
    }
    nat_dns_free(e);
    e->state = NAT_CLOSED;
    e->time = time(NULL);
    t->active--;
}

// Refuses a segment from an app with an RST from its destination: a SYN with <SEQ=0><ACK=SEG.SEQ+SEG.LEN+1>
// <CTL=RST,ACK>. Without a connection (RFC 9293 3.10.7.1) an RST gets no answer, an ACK <SEQ=SEG.ACK><CTL=RST>, anything
// else <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
static void nat_refuse(const struct arguments *args, const uint8_t *pkt, size_t length, const uint8_t *l4) {
    const struct tcphdr *tcp = (const struct tcphdr *) l4;
    if (tcp->rst)
        return;
    struct tcp_session rst;
    memset(&rst, 0, sizeof(struct tcp_session));
    rst.version = pkt[0] >> 4;
    if (rst.version == 4) {
        rst.saddr.ip4 = ((const struct iphdr *) pkt)->saddr;
        rst.daddr.ip4 = ((const struct iphdr *) pkt)->daddr;
    } else {
        rst.saddr.ip6 = ((const struct ip6_hdr *) pkt)->ip6_src;
        rst.daddr.ip6 = ((const struct ip6_hdr *) pkt)->ip6_dst;
    }
    rst.source = tcp->source;
    rst.dest = tcp->dest;
    if (tcp->ack) {
        rst.local_seq = ntohl(tcp->ack_seq);
        write_tcp(args, &rst, NULL, 0, 0, 0, 0, 1);
    } else {
        uint16_t datalen = (uint16_t) (length - (l4 - pkt) - tcp->doff * 4);
        rst.remote_seq = ntohl(tcp->seq) + datalen + (tcp->syn || tcp->fin ? 1 : 0);
        write_tcp(args, &rst, NULL, 0, 0, 1, 0, 1);
    }
}

int nat_set_events(struct nat_table *t, struct nat_entry *e, int i, uint32_t events, int epoll_fd) {
    if (e->fd[i] < 0 || e->hup[i])
        return 0;
    if (e->registered[i] && e->events[i] == events)
        return 0;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = events;
    ev.data.ptr = &e->h[i];
    if (epoll_ctl(epoll_fd, e->registered[i] ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, e->fd[i], &ev)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP port %u: epoll socket %d error %d: %s", e->port, e->fd[i], errno, strerror(errno));
        return -1;
    }
    e->registered[i] = 1;
    e->events[i] = events;
    return 0;
}

static uint16_t nat_alloc_port(struct nat_table *t) {
    for (int i = 0; i < 65536 - NAT_PORT_MIN; i++) {
        uint16_t port = t->next_port;
        t->next_port = (port == 65535 ? NAT_PORT_MIN : port + 1);
        if (t->by_port[port] == NULL)
            return port;
    }
    return 0;
}

// A new upstream TCP socket, protected from the VPN, nonblocking, TCP_NODELAY. -1 with errno on failure.
static int nat_new_socket(const struct arguments *args, int six) {
    int sock = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock < 0)
        return -1;
    if (protect_socket(args, sock)) {
        close(sock);
        errno = EPERM;
        return -1;
    }
    int on = 1;
    if (six)
        setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
    setsockopt(sock, SOL_TCP, TCP_NODELAY, &on, sizeof(on));
    setsockopt(sock, SOL_SOCKET, SO_OOBINLINE, &on, sizeof(on));
    int retries = NAT_SYN_RETRIES;
    setsockopt(sock, SOL_TCP, TCP_SYNCNT, &retries, sizeof(retries));
    return sock;
}

// Protecting a socket is a JNI call and an IPC to netd: a few protected sockets are kept ready (nat_pool_fill in the
// periodic check), so a new connection does not wait for it
static int nat_pool_take(const struct arguments *args, int six) {
    struct nat_table *t = args->ctx->nat;
    if (t->npool[six] > 0)
        return t->pool[six][--t->npool[six]];
    return nat_new_socket(args, six);
}

static void nat_pool_fill(const struct arguments *args, int six) {
    struct nat_table *t = args->ctx->nat;
    while (t->npool[six] < NAT_POOL) {
        int sock = nat_new_socket(args, six);
        if (sock < 0)
            return;
        t->pool[six][t->npool[six]++] = sock;
    }
}

// The upstream socket to the app's destination, protected from the VPN. DNS to the VPN's DNS address goes to the
// DNS server, as for UDP: the underlying network's own one, on a socket bound to that network, while it is set.
static int nat_open_upstream(const struct arguments *args, const struct nat_entry *e) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = e->daddr.ip4;
    addr.sin_port = e->dest;
    struct sockaddr_in6 addr6;
    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = e->daddr.ip6;
    addr6.sin6_port = e->dest;
    int six = (e->version == 6);
    int own = 0;
    if (!six && e->daddr.ip4 == htonl(0xC6120001) && ntohs(e->dest) == 53) {
        uint32_t dns4 = __atomic_load_n(&args->ctx->network_dns, __ATOMIC_ACQUIRE);
        struct in_addr dns;
        six = (dns4 == 0 && args->ctx->nat->dns6.sin6_family == AF_INET6);
        own = (dns4 != 0 || six);
        if (six)
            addr6 = args->ctx->nat->dns6;
        else if (own)
            addr.sin_addr.s_addr = dns4;
        else if (inet_pton(AF_INET, args->ctx->dns_server_v4, &dns) == 1)
            addr.sin_addr = dns;
    }

    int sock = nat_pool_take(args, six);
    if (sock < 0)
        return -1;
    if (e->early) {
        // The app is connected already and waits in its TLS handshake: a dead server should not hold it for minutes
        int retries = SNI_EARLY_SYN_RETRIES;
        setsockopt(sock, SOL_TCP, TCP_SYNCNT, &retries, sizeof(retries));
    }
    if (own) {
        uint64_t net = __atomic_load_n(&args->ctx->network_dns_net, __ATOMIC_ACQUIRE);
        if (net != 0 && android_setsocknetwork((net_handle_t) net, sock))
            log_android(ANDROID_LOG_WARN, "Kernel TCP: binding the DNS socket to network %llu error %d: %s",
                        (unsigned long long) net, errno, strerror(errno));
    }
    int err;
    if (connect(sock, six ? (struct sockaddr *) &addr6 : (struct sockaddr *) &addr, six ? sizeof(addr6) : sizeof(addr)) < 0 &&
        errno != EINPROGRESS) {
        err = errno;
        close(sock);
        errno = err;
        return -1;
    }
    return sock;
}

// Whether upstream has a route to the entry's destination: connect() of a protected UDP socket looks it up and sends
// nothing. An app accepted early would not see that its network lost IPv6 (RFC 8305 5), so it is not accepted early then.
static int nat_routable(const struct arguments *args, struct nat_table *t, const struct nat_entry *e) {
    int six = (e->version == 6);
    if (t->probe[six] < 0) {
        int sock = socket(six ? AF_INET6 : AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (sock < 0)
            return 0;
        if (protect_socket(args, sock)) {
            close(sock);
            return 0;
        }
        t->probe[six] = sock;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = e->daddr.ip4;
    addr.sin_port = e->dest;
    struct sockaddr_in6 addr6;
    memset(&addr6, 0, sizeof(addr6));
    addr6.sin6_family = AF_INET6;
    addr6.sin6_addr = e->daddr.ip6;
    addr6.sin6_port = e->dest;
    return connect(t->probe[six], six ? (struct sockaddr *) &addr6 : (struct sockaddr *) &addr, six ? sizeof(addr6) : sizeof(addr)) == 0;
}

int nat_active(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    return (t == NULL ? 0 : t->active);
}

// Event thread only, when all sessions are in use: ends the one idle longest, so a new one fits. A network with dead hosts
// or an app with a new UDP port per query would hold all of them for minutes. Returns 0 if none is idle.
int nat_evict(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    time_t now = time(NULL);
    time_t oldest = now - EVICT_IDLE;
    struct nat_entry *tcp = NULL;
    for (struct nat_entry *e = t->all; e != NULL; e = e->next)
        if (e->state != NAT_CLOSED && e->time < (e->state == NAT_RELAY ? now - EVICT_TCP_IDLE : now) && e->time < oldest) {
            tcp = e;
            oldest = e->time;
        }
    struct unat_flow *udp = NULL;
    for (struct unat_flow *f = t->uall; f != NULL; f = f->next)
        if (f->time < oldest) {
            udp = f;
            oldest = f->time;
        }
    struct ng_session *icmp = NULL;
    for (struct ng_session *s = args->ctx->ng_session; s != NULL; s = s->next)
        if (!s->icmp.stop && s->icmp.time < oldest) {
            icmp = s;
            oldest = s->icmp.time;
        }

    if (icmp != NULL)
        icmp->icmp.stop = 1;
    else if (udp != NULL)
        unat_free(t, udp);
    else if (tcp != NULL)
        nat_finish(t, tcp, 1, t->epoll_fd, "replaced by a new session");
    return icmp != NULL || udp != NULL || tcp != NULL;
}

static void nat_write_tun(const struct arguments *args, uint8_t *pkt, size_t length) {
    ssize_t res = write(args->tun, pkt, length);
    if (res != (ssize_t) length)
        log_android(ANDROID_LOG_WARN, "Kernel TCP: tun write %zd of %zu error %d: %s", res, length, errno, strerror(errno));
}

// A TCP packet from an app: of connection e, or of none (NULL)
static void nat_from_app(const struct arguments *args, struct nat_table *t, struct nat_entry *e, uint8_t *pkt, size_t length, uint8_t *payload, int epoll_fd, int full) {
    struct tcphdr *tcp = (struct tcphdr *) payload;
    size_t l4 = length - (payload - pkt);
    int syn = (tcp->syn && !tcp->ack && !tcp->rst);
    time_t now = time(NULL);

    // A new connection on a 4-tuple whose old one is over gets a new NAT port, see sing-tun's TCPNat.Lookup
    if (e != NULL && syn && (e->state == NAT_CLOSED || e->rst || (e->fin_app && e->fin_kernel))) {
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP: new SYN on the 4-tuple of port %u (%s), new mapping", e->port, nat_state_name(e->state));
        nat_unhash(t, e);
        e = NULL;
    }

    if (e == NULL) {
        if (!syn) {
            nat_refuse(args, pkt, length, payload);
            return;
        }
        // A SYN is checked before it opens anything (RFC 1122 4.2.2.7); later segments are checked by the kernel
        if (csum_fold_tcp(pkt, payload, l4) != 0xFFFF)
            return;

        // The rules decide once per connection, on its SYN, with the same callback as the userspace engine. A
        // blocked app gets an RST at once instead of retrying its SYN for minutes (RFC 5508 REQ-8)
        jint verdict = filter_tcp_packet(args, pkt, length, "TUN_IN");
        if (verdict == TCP_FILTER_DROP) {
            nat_refuse(args, pkt, length, payload);
            return;
        }

        if (full && !nat_evict(args))
            return;
        uint16_t port = nat_alloc_port(t);
        if (port == 0) {
            log_android(ANDROID_LOG_ERROR, "Kernel TCP: NAT ports exhausted (%d mappings), SYN dropped", t->entries);
            return;
        }

        e = ng_calloc(1, sizeof(struct nat_entry), "nat entry");
        e->version = pkt[0] >> 4;
        if (e->version == 4) {
            e->saddr.ip4 = ((struct iphdr *) pkt)->saddr;
            e->daddr.ip4 = ((struct iphdr *) pkt)->daddr;
        } else {
            e->saddr.ip6 = ((struct ip6_hdr *) pkt)->ip6_src;
            e->daddr.ip6 = ((struct ip6_hdr *) pkt)->ip6_dst;
        }
        e->source = tcp->source;
        e->dest = tcp->dest;
        e->port = port;
        e->uid = (verdict >= 0 ? verdict : -1);
        e->created = get_ms();
        e->time = now;
        e->state = NAT_PENDING;
        e->fd[NAT_APP] = -1;
        e->fd[NAT_UP] = -1;
        for (int i = 0; i < 2; i++) {
            e->h[i].protocol = NAT_MARK;
            e->h[i].side = (uint8_t) i;
            e->h[i].entry = e;
        }

        // Port 443 to an address no recent DNS answer explains (the app has its own DoH, a cached or built-in
        // address): accepted at once and connected upstream only once its ClientHello is checked. Only while
        // upstream connects of this IP version work and there is a route, as the app sees no refused or unreachable
        // server anymore.
        int mode = __atomic_load_n(&args->ctx->server_names, __ATOMIC_ACQUIRE);
        int six = (e->version == 6);
        // An address of a blocked name (ipblock.c), any port: accepted at once too, its first bytes decide whether it
        // connects upstream at all. Athena's own connections are never checked.
        e->ipb = (e->uid != (jint) getuid() && ipb_check(args, e->version, &e->daddr, ntohs(e->dest)) != NULL);
        e->early = e->ipb ||
                   ((mode & SNI_CHECK) && (mode & SNI_EARLY) && ntohs(e->dest) == 443 && t->up_ok[six] != 0 &&
                    now - t->up_ok[six] <= SNI_UP_FRESH && sni_explained(args->ctx, e->version, &e->daddr) == NULL &&
                    nat_routable(args, t, e));

        if (!e->early) {
            e->fd[NAT_UP] = nat_open_upstream(args, e);
            if (e->fd[NAT_UP] < 0) {
                // No network during a switch (ENETUNREACH): refuse the SYN now, as the app's own connect() would fail
                int err = errno;
                nat_refuse(args, pkt, length, payload);
                char d[INET6_ADDRSTRLEN];
                log_android(ANDROID_LOG_DEBUG, "Kernel TCP: upstream connection to %s:%u failed at once (%d: %s), refused the app's SYN",
                            nat_addr(e->version, &e->daddr, d), ntohs(e->dest), err, strerror(err));
                ng_free(e, __FILE__, __LINE__);
                return;
            }

            e->syn = ng_malloc(length, "nat syn");
            memcpy(e->syn, pkt, length);
            e->synlen = (uint16_t) length;
            e->synl4 = (uint8_t) (payload - pkt);
        }

        t->by_port[port] = e;
        uint32_t h = nat_entry_hash(e);
        e->hnext = t->hash[h];
        t->hash[h] = e;
        e->hashed = 1;
        e->next = t->all;
        if (t->all != NULL)
            t->all->prev = e;
        t->all = e;
        t->entries++;
        t->active++;
        if (e->version == 6)
            t->used6 = 1;

        if (e->early) {
            // The SYN goes to the listener now: the app's handshake completes in the kernel, nothing goes upstream yet
            e->state = NAT_FORWARDED;
            char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
            log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: %s:%u -> %s:%u %s, accepted before connecting",
                        port, e->uid, nat_addr(e->version, &e->saddr, s), ntohs(e->source), nat_addr(e->version, &e->daddr, d), ntohs(e->dest),
                        e->ipb ? "an address of a blocked name" : "not explained by DNS");
            nat_to_listener(t, e, pkt, tcp);
            nat_write_tun(args, pkt, length);
            return;
        }

        if (nat_set_events(t, e, NAT_UP, EPOLLOUT | EPOLLERR, epoll_fd)) {
            nat_free(t, e, epoll_fd);
            return;
        }

        char s[INET6_ADDRSTRLEN], d[INET6_ADDRSTRLEN];
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: %s:%u -> %s:%u connecting upstream", port, e->uid,
                    nat_addr(e->version, &e->saddr, s), ntohs(e->source), nat_addr(e->version, &e->daddr, d), ntohs(e->dest));
        return;
    }

    e->time = now;
    // Nothing but the SYN's own retransmits can come before the SYN-ACK, or an RST: the app gave up
    if (e->state == NAT_PENDING) {
        if (tcp->rst)
            nat_finish(t, e, 1, epoll_fd, "app reset");
        return;
    }
    if (tcp->rst)
        e->rst = 1;
    if (tcp->fin)
        e->fin_app = 1;
    nat_to_listener(t, e, pkt, tcp);
    nat_write_tun(args, pkt, length);
    if (tcp->rst && e->state == NAT_FORWARDED)
        nat_finish(t, e, 1, epoll_fd, "app reset");
}

// Event thread only: an IPv4 TCP packet read from the tun
void nat_handle_tcp(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *payload, int epoll_fd, int full) {
    struct nat_table *t = args->ctx->nat;
    struct iphdr *ip = (struct iphdr *) pkt;
    struct tcphdr *tcp = (struct tcphdr *) payload;

    // The kernel reassembles nothing here: a fragment cannot be rewritten (sing-tun drops them too)
    if (ntohs(ip->frag_off) & (IP_MF | IP_OFFMASK))
        return;
    size_t l4 = length - (payload - pkt);
    if (l4 < sizeof(struct tcphdr) || tcp->doff < 5 || (size_t) tcp->doff * 4 > l4)
        return;

    // From the listener to an app: back to the app's own connection
    if (ip->saddr == t->tun_addr && ntohs(tcp->source) == t->listen_port && ip->daddr == t->next_addr) {
        struct nat_entry *e = t->by_port[ntohs(tcp->dest)];
        if (e == NULL || e->version != 4) {
            log_android(ANDROID_LOG_DEBUG, "Kernel TCP: no mapping for port %u, dropped", ntohs(tcp->dest));
            return;
        }
        if (tcp->rst)
            e->rst = 1;
        if (tcp->fin)
            e->fin_kernel = 1;
        e->time = time(NULL);
        nat_rewrite(ip, tcp, e->daddr.ip4, e->dest, e->saddr.ip4, e->source);
        nat_write_tun(args, pkt, length);
        return;
    }

    struct nat_entry *e = t->hash[nat_hash(ip->saddr, tcp->source, ip->daddr, tcp->dest)];
    while (e != NULL && !(e->version == 4 && e->saddr.ip4 == ip->saddr && e->source == tcp->source && e->daddr.ip4 == ip->daddr && e->dest == tcp->dest))
        e = e->hnext;

    nat_from_app(args, t, e, pkt, length, payload, epoll_fd, full);
}

// Event thread only: an IPv6 TCP packet read from the tun, refused while IPv6 is off or has no listener
void nat_handle_tcp6(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd, int full) {
    struct nat_table *t = args->ctx->nat;
    struct ip6_hdr *ip = (struct ip6_hdr *) pkt;
    struct in6_addr src = ip->ip6_src, dst = ip->ip6_dst;
    struct tcphdr *tcp = (struct tcphdr *) l4;
    size_t len = length - (l4 - pkt);
    if (len < sizeof(struct tcphdr) || tcp->doff < 5 || (size_t) tcp->doff * 4 > len)
        return;

    // From the listener to an app: back to the app's own connection
    if (t != NULL && t->has6 && ntohs(tcp->source) == t->listen6_port && IN6_ARE_ADDR_EQUAL(&src, &t->tun6) &&
        IN6_ARE_ADDR_EQUAL(&dst, &t->next6)) {
        struct nat_entry *e = t->by_port[ntohs(tcp->dest)];
        if (e == NULL || e->version != 6) {
            log_android(ANDROID_LOG_DEBUG, "Kernel TCP: no IPv6 mapping for port %u, dropped", ntohs(tcp->dest));
            return;
        }
        if (tcp->rst)
            e->rst = 1;
        if (tcp->fin)
            e->fin_kernel = 1;
        e->time = time(NULL);
        nat_rewrite6(ip, tcp, &e->daddr.ip6, e->dest, &e->saddr.ip6, e->source);
        nat_write_tun(args, pkt, length);
        return;
    }

    if (t == NULL || !t->has6 || !__atomic_load_n(&args->ctx->ipv6, __ATOMIC_ACQUIRE)) {
        if (csum_fold_tcp(pkt, l4, len) == 0xFFFF)
            nat_refuse(args, pkt, length, l4);
        return;
    }

    struct nat_entry *e = t->hash[nat_hash6(&src, tcp->source, &dst, tcp->dest)];
    while (e != NULL && !(e->version == 6 && e->source == tcp->source && e->dest == tcp->dest &&
                          IN6_ARE_ADDR_EQUAL(&e->saddr.ip6, &src) && IN6_ARE_ADDR_EQUAL(&e->daddr.ip6, &dst)))
        e = e->hnext;

    nat_from_app(args, t, e, pkt, length, l4, epoll_fd, full);
}

// The upstream connect of a held SYN finished
static void nat_connected(const struct arguments *args, struct nat_table *t, struct nat_entry *e, uint32_t events, int epoll_fd) {
    int serr = 0;
    socklen_t optlen = sizeof(serr);
    if (getsockopt(e->fd[NAT_UP], SOL_SOCKET, SO_ERROR, &serr, &optlen) < 0)
        serr = errno;
    if (serr == 0 && (events & EPOLLERR))
        serr = EIO;
    if (serr != 0) {
        // Refused or unreachable: the app's connect() fails as it would without the VPN
        nat_refuse(args, e->syn, e->synlen, e->syn + e->synl4);
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: upstream connect error %d: %s, refused the app's SYN",
                    e->port, e->uid, serr, strerror(serr));
        nat_free(t, e, epoll_fd);
        return;
    }

    // Upstream is connected: the held SYN goes to the kernel listener. The upstream socket is not read until the
    // listener accepted, its errors still come (EPOLLERR and EPOLLHUP are always reported).
    t->up_ok[e->version == 6] = time(NULL);
    e->state = NAT_FORWARDED;
    if (nat_set_events(t, e, NAT_UP, 0, epoll_fd)) {
        nat_finish(t, e, 1, epoll_fd, "epoll");
        return;
    }
    nat_to_listener(t, e, e->syn, (struct tcphdr *) (e->syn + e->synl4));
    nat_write_tun(args, e->syn, e->synlen);
    ng_free(e->syn, __FILE__, __LINE__);
    e->syn = NULL;
    e->time = time(NULL);
}

// The app half-closed or reset its socket: no more of its first bytes come
static int nat_app_done(int fd) {
    struct tcp_info info;
    socklen_t len = sizeof(info);
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &info, &len) < 0)
        return 0;
    return info.tcpi_state != TCP_ESTABLISHED;
}

// A connection to an address of a blocked name (e->ipb) that has no usable name (what): blocked when TunnelManager, with
// the current rules for the app, still blocks the name. Then e->ipb is 2; else 0 and the connection goes on.
static int nat_ipb_blocked(const struct arguments *args, struct nat_entry *e, const char *what) {
    const char *name = ipb_check(args, e->version, &e->daddr, ntohs(e->dest));
    char n[SNI_NAME_LEN];
    snprintf(n, sizeof(n), "%s", name != NULL ? name : "");
    jboolean blocked = (name != NULL && check_blocked_address(args, n, e->uid, IPPROTO_TCP, e->version, &e->saddr, ntohs(e->source),
                                                              &e->daddr, ntohs(e->dest)));
    e->ipb = (blocked ? 2 : 0);
    if (name != NULL) {
        char d[INET6_ADDRSTRLEN];
        log_android(blocked ? ANDROID_LOG_INFO : ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: %s:%u is an address of the blocked %s, %s: %s after %lld ms",
                    e->port, e->uid, nat_addr(e->version, &e->daddr, d), ntohs(e->dest), n, what,
                    blocked ? "blocked" : "allowed by the rules", get_ms() - e->created);
    }
    return blocked;
}

// The app's first bytes name no server (what): SNI_NONE, they can be relayed, or SNI_NAME when the connection is blocked
// as one to an address of a blocked name
static int nat_sniff_none(const struct arguments *args, struct nat_entry *e, const char *what) {
    return (e->ipb == 1 && nat_ipb_blocked(args, e, what)) ? SNI_NAME : SNI_NONE;
}

// Peeks at the app's first bytes, which stay in its socket, and checks the host name in them: the server name of a TLS
// ClientHello (SNIFF_TLS, sni.c), else the host of a plain-HTTP request (SNIFF_HTTP, http_host.c); their first bytes
// tell them apart. SNI_MORE while it is not complete, SNI_NAME when the name is blocked, SNI_NONE when they can be
// relayed (allowed, neither, no name, too large, or incomplete when no more can come), -1 when the app's socket failed.
// One timer for both: a hello or request begun but not complete is relayed unchecked after SNI_WAIT_MS or HTTP_WAIT_MS.
// A connection to an address of a blocked name (e->ipb) is decided by the same inspection: a TLS server name or an
// HTTP host decides alone, and only without either is it blocked by the address (SNI_NAME, nat_sniff_none).
static int nat_sniff(const struct arguments *args, struct nat_table *t, struct nat_entry *e) {
    ssize_t r = recv(e->fd[NAT_APP], t->buf, SNI_PEEK_MAX, MSG_PEEK | MSG_DONTWAIT);
    if (r < 0) {
        if (errno != EAGAIN && errno != EINTR)
            return -1;
        return e->sniff_final ? nat_sniff_none(args, e, "no data") : SNI_MORE;
    }
    if (r == 0)
        return nat_sniff_none(args, e, "no data");
    char name[256];
    int http = 0, res = SNI_NONE;
    if (e->sniff & SNIFF_TLS)
        res = tls_server_name(t->buf, (size_t) r, name, sizeof(name));
    if (res == SNI_NONE && (e->sniff & SNIFF_HTTP)) {
        http = 1;
        size_t n = ((size_t) r < HTTP_PEEK_MAX ? (size_t) r : HTTP_PEEK_MAX);
        res = http_host_name(t->buf, n, name, sizeof(name));
        if (res == SNI_MORE && n >= HTTP_PEEK_MAX)
            return nat_sniff_none(args, e, "no HTTP host in the first bytes");
    }
    if (res == SNI_MORE) {
        if (e->sniff_final || r >= SNI_PEEK_MAX || nat_app_done(e->fd[NAT_APP]))
            return nat_sniff_none(args, e, http ? "an incomplete HTTP request" : "an incomplete ClientHello");
        // A ClientHello or request in several segments: the kernel has the rest soon, or never
        if (!e->sniff_data) {
            e->sniff_data = 1;
            nat_sniff_until(t, e, get_ms() + (http ? HTTP_WAIT_MS : SNI_WAIT_MS));
        }
        return SNI_MORE;
    }
    if (res != SNI_NAME)
        return nat_sniff_none(args, e, "no TLS server name or HTTP host");
    // A host name decides alone, also for an address of a blocked name: the server of a blocked name is learned, an
    // address that also serves an allowed name is shared and never blocked by address (ipblock.c)
    jboolean blocked = check_host_name(args, http, name, e->uid, e->version, &e->daddr, ntohs(e->dest), ntohs(e->source));
    if (blocked)
        ipb_learn(args->ctx, e->version, &e->daddr, name);
    else
        ipb_allowed(args->ctx, e->version, &e->daddr);
    e->ipb = 0;
    char d[INET6_ADDRSTRLEN];
    log_android(blocked ? ANDROID_LOG_INFO : ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: %s %s of %s:%u %s%s after %lld ms",
                e->port, e->uid, http ? "HTTP host" : "TLS server name", name, nat_addr(e->version, &e->daddr, d), ntohs(e->dest),
                blocked ? "blocked" : "allowed", e->early ? " before connecting" : "", get_ms() - e->created);
    return blocked ? SNI_NAME : SNI_NONE;
}

// Moves bytes both ways, without blocking. Data that a socket does not take is kept and its source not read until
// it is written: the kernel's socket buffers carry the back-pressure to both TCP peers.
static void nat_pump(const struct arguments *args, struct nat_table *t, struct nat_entry *e, int epoll_fd) {
    int abort = 0;
    const char *why = NULL;
    for (int src = 0; src < 2 && !abort; src++) {
        int dst = 1 - src;
        struct nat_pend *p = &e->pend[dst];
        // The app's bytes wait for the check of the host name in them; the server's are relayed meanwhile, it may
        // speak first
        if (src == NAT_APP && e->sniff) {
            int v = nat_sniff(args, t, e);
            if (v == SNI_NAME || v < 0) {
                abort = 1;
                why = (v < 0 ? "app reset" : e->ipb == 2 ? "address of a blocked name" : "host name blocked");
                break;
            }
            if (v == SNI_MORE)
                continue;
            nat_sniff_end(t, e);
        }
        for (int n = 0; n < NAT_PUMP_MAX; n++) {
            if (p->end > p->start) {
                ssize_t w = send(e->fd[dst], p->data + p->start, p->end - p->start, MSG_NOSIGNAL);
                if (w < 0) {
                    if (errno != EAGAIN && errno != EINTR) {
                        abort = 1;
                        why = (dst == NAT_APP ? "send to app" : "send to server");
                    }
                    break;
                }
                p->start += (uint32_t) w;
                e->bytes[dst] += (uint64_t) w;
                if (p->start < p->end)
                    break;
                p->start = p->end = 0;
            }
            if (e->eof[src])
                break;
            ssize_t r = recv(e->fd[src], t->buf, NAT_BUF_SIZE, 0);
            if (r < 0) {
                if (errno != EAGAIN && errno != EINTR) {
                    abort = 1;
                    why = (src == NAT_APP ? "app reset" : "server reset");
                }
                break;
            }
            if (r == 0) {
                e->eof[src] = 1;
                break;
            }
            e->time = time(NULL);
            ssize_t w = send(e->fd[dst], t->buf, (size_t) r, MSG_NOSIGNAL);
            if (w < 0) {
                if (errno != EAGAIN && errno != EINTR) {
                    abort = 1;
                    why = (dst == NAT_APP ? "send to app" : "send to server");
                    break;
                }
                w = 0;
            }
            e->bytes[dst] += (uint64_t) w;
            if (w < r) {
                if (p->data == NULL)
                    p->data = ng_malloc(NAT_BUF_SIZE, "nat pending");
                memcpy(p->data, t->buf + w, (size_t) (r - w));
                p->start = 0;
                p->end = (uint32_t) (r - w);
                break;
            }
        }
        // Half-close: the peer's FIN is passed on once everything before it is written
        if (!abort && e->eof[src] && p->end == p->start && !e->shut[dst]) {
            shutdown(e->fd[dst], SHUT_WR);
            e->shut[dst] = 1;
        }
    }

    if (abort) {
        nat_finish(t, e, 1, epoll_fd, why);
        return;
    }
    if (e->eof[NAT_APP] && e->eof[NAT_UP] && e->shut[NAT_APP] && e->shut[NAT_UP]) {
        nat_finish(t, e, 0, epoll_fd, "both closed");
        return;
    }
    for (int i = 0; i < 2; i++) {
        uint32_t events = EPOLLERR;
        if (!e->eof[i] && e->pend[1 - i].end == e->pend[1 - i].start)
            events |= EPOLLIN;
        if (e->pend[i].end > e->pend[i].start)
            events |= EPOLLOUT;
        // Peeked bytes stay readable: only new ones wake the sniff (edge-triggered), and a half-close ends it
        if (i == NAT_APP && e->sniff && (events & EPOLLIN))
            events |= EPOLLET | EPOLLRDHUP;
        if (nat_set_events(t, e, i, events, epoll_fd)) {
            nat_finish(t, e, 1, epoll_fd, "epoll");
            return;
        }
    }
}

// Opens the upstream socket of an early-accepted connection. A sniff still running goes on in the relay, as for any
// connection.
static void nat_early_connect(const struct arguments *args, struct nat_table *t, struct nat_entry *e, int epoll_fd) {
    e->fd[NAT_UP] = nat_open_upstream(args, e);
    if (e->fd[NAT_UP] < 0) {
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: early upstream connect failed at once (%d: %s)",
                    e->port, e->uid, errno, strerror(errno));
        nat_finish(t, e, 1, epoll_fd, "upstream connect failed");
        return;
    }
    e->state = NAT_UPCONNECT;
    e->time = time(NULL);
    // The app's socket is not read while upstream connects, its errors still come
    if (nat_set_events(t, e, NAT_UP, EPOLLOUT | EPOLLERR, epoll_fd) || nat_set_events(t, e, NAT_APP, EPOLLERR, epoll_fd))
        nat_finish(t, e, 1, epoll_fd, "epoll");
}

// An early-accepted connection (NAT_EARLY): its ClientHello decides whether it connects upstream at all
static void nat_early_sniff(const struct arguments *args, struct nat_table *t, struct nat_entry *e, int epoll_fd) {
    int v = nat_sniff(args, t, e);
    if (v == SNI_NAME) {
        nat_finish(t, e, 1, epoll_fd, e->ipb == 2 ? "address of a blocked name, before connecting" : "server name blocked before connecting");
        return;
    }
    if (v < 0) {
        nat_finish(t, e, 1, epoll_fd, "app reset");
        return;
    }
    if (v == SNI_MORE) {
        if (nat_set_events(t, e, NAT_APP, EPOLLIN | EPOLLET | EPOLLRDHUP | EPOLLERR, epoll_fd))
            nat_finish(t, e, 1, epoll_fd, "epoll");
        return;
    }
    nat_sniff_end(t, e);
    nat_early_connect(args, t, e, epoll_fd);
}

// The upstream connect of an early-accepted connection finished. The app is connected already: a refused or
// unreachable server resets it.
static void nat_early_connected(const struct arguments *args, struct nat_table *t, struct nat_entry *e, uint32_t events, int epoll_fd) {
    int serr = 0;
    socklen_t optlen = sizeof(serr);
    if (getsockopt(e->fd[NAT_UP], SOL_SOCKET, SO_ERROR, &serr, &optlen) < 0)
        serr = errno;
    if (serr == 0 && (events & EPOLLERR))
        serr = EIO;
    if (serr != 0) {
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: early upstream connect error %d: %s", e->port, e->uid, serr, strerror(serr));
        nat_finish(t, e, 1, epoll_fd, "upstream connect error");
        return;
    }
    t->up_ok[e->version == 6] = time(NULL);
    e->state = NAT_RELAY;
    e->time = time(NULL);
    nat_pump(args, t, e, epoll_fd);
}

static void nat_accept(const struct arguments *args, struct nat_table *t, int version, int epoll_fd) {
    for (;;) {
        union {
            struct sockaddr_in ip4;
            struct sockaddr_in6 ip6;
        } peer;
        socklen_t plen = sizeof(peer);
        int fd = accept4(version == 4 ? t->listen_fd : t->listen6_fd, (struct sockaddr *) &peer, &plen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                log_android(ANDROID_LOG_ERROR, "Kernel TCP: accept error %d: %s", errno, strerror(errno));
            return;
        }
        uint16_t port = ntohs(version == 4 ? peer.ip4.sin_port : peer.ip6.sin6_port);
        int next = (version == 4 ? peer.ip4.sin_addr.s_addr == t->next_addr : IN6_ARE_ADDR_EQUAL(&peer.ip6.sin6_addr, &t->next6));
        struct nat_entry *e = t->by_port[port];
        if (e == NULL || e->version != version || !next || e->state != NAT_FORWARDED) {
            // Reset or timed out meanwhile: the app gets an RST
            log_android(ANDROID_LOG_DEBUG, "Kernel TCP: accepted port %u without a waiting mapping (%s), reset",
                        port, e == NULL ? "none" : nat_state_name(e->state));
            struct linger l = {1, 0};
            setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof(l));
            close(fd);
            continue;
        }
        int on = 1;
        setsockopt(fd, SOL_TCP, TCP_NODELAY, &on, sizeof(on));
        e->fd[NAT_APP] = fd;
        e->time = time(NULL);
        if (e->early) {
            e->state = NAT_EARLY;
            e->sniff = SNIFF_TLS | SNIFF_HTTP;
            nat_sniff_until(t, e, get_ms() + SNI_EARLY_WAIT_MS);
            nat_early_sniff(args, t, e, epoll_fd);
            continue;
        }
        e->state = NAT_RELAY;
        int dns = nat_dns_start(args, e);
        if (dns < 0) {
            nat_finish(t, e, 1, epoll_fd, "no memory for DNS");
        } else if (dns) {
            // DNS over TCP to port 53 is checked by message (tcp_dns.c); another protocol there is relayed as it is, not
            // as TLS
            if (nat_dns_pump(args, t, e, epoll_fd))
                nat_pump(args, t, e, epoll_fd);
        } else {
            // A plain-HTTP request is checked by its host name, a ClientHello by its server name with SNI_CHECK. DNS
            // over TCP (port 53) never gets here.
            e->sniff = SNIFF_HTTP | ((__atomic_load_n(&args->ctx->server_names, __ATOMIC_ACQUIRE) & SNI_CHECK) ? SNIFF_TLS : 0);
            nat_pump(args, t, e, epoll_fd);
        }
    }
}

// Event thread only: an event of the listener or of a NAT'ed connection's socket
void nat_event(const struct arguments *args, const struct epoll_event *ev, int epoll_fd) {
    struct nat_table *t = args->ctx->nat;
    struct nat_handle *h = (struct nat_handle *) ev->data.ptr;
    if (t == NULL)
        return;
    if (h->side == NAT_LISTEN || h->side == NAT_LISTEN6) {
        nat_accept(args, t, h->side == NAT_LISTEN ? 4 : 6, epoll_fd);
        return;
    }

    struct nat_entry *e = h->entry;
    int i = h->side;
    if (e->state == NAT_EARLY) {
        if (i != NAT_APP)
            return;
        if (ev->events & EPOLLERR) {
            nat_finish(t, e, 1, epoll_fd, "app reset");
            return;
        }
        if (ev->events & (EPOLLRDHUP | EPOLLHUP))
            e->sniff_final = 1;
        nat_early_sniff(args, t, e, epoll_fd);
        return;
    }
    if (e->state == NAT_UPCONNECT) {
        if (i == NAT_UP)
            nat_early_connected(args, t, e, ev->events, epoll_fd);
        else if (ev->events & (EPOLLERR | EPOLLHUP))
            nat_finish(t, e, 1, epoll_fd, "app reset");
        return;
    }
    if (e->state == NAT_PENDING) {
        if (i == NAT_UP)
            nat_connected(args, t, e, ev->events, epoll_fd);
        return;
    }
    if (e->state == NAT_FORWARDED) {
        // The server reset or closed before the listener accepted
        if (ev->events & (EPOLLERR | EPOLLHUP)) {
            nat_finish(t, e, 1, epoll_fd, "server gone before accept");
        }
        return;
    }
    if (e->state != NAT_RELAY)
        return;

    // The app half-closed or failed during the sniff: no more of a ClientHello comes
    if (e->sniff && i == NAT_APP && (ev->events & (EPOLLRDHUP | EPOLLHUP | EPOLLERR)))
        e->sniff_final = 1;
    if ((ev->events & (EPOLLERR | EPOLLHUP)) && !(e->events[i] & EPOLLIN)) {
        int serr = 0;
        socklen_t optlen = sizeof(serr);
        getsockopt(e->fd[i], SOL_SOCKET, SO_ERROR, &serr, &optlen);
        if (serr != 0 || e->pend[i].end > e->pend[i].start || nat_dns_waiting(e, i) > 0) {
            nat_finish(t, e, 1, epoll_fd, i == NAT_APP ? "app socket error" : "server socket error");
            return;
        }
        // Hung up while its data waits for the other side: stop watching it, the other side's events drive the
        // rest of the relay (else epoll reports the hang-up again and again)
        if (e->registered[i])
            epoll_ctl(epoll_fd, EPOLL_CTL_DEL, e->fd[i], NULL);
        e->registered[i] = 0;
        e->hup[i] = 1;
        return;
    }
    if (e->dns == NULL || nat_dns_pump(args, t, e, epoll_fd))
        nat_pump(args, t, e, epoll_fd);
}

// Event thread only, in the periodic check: timeouts. Returns the seconds until the next timeout, 0 = none.
int nat_check(const struct arguments *args, int epoll_fd) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL)
        return 0;
    nat_pool_fill(args, 0);
    if (t->used6)
        nat_pool_fill(args, 1);
    time_t now = time(NULL);
    int next = 0;
    struct nat_entry *e = t->all;
    while (e != NULL) {
        struct nat_entry *n = e->next;
        int timeout;
        if (e->state == NAT_PENDING || e->state == NAT_FORWARDED || e->state == NAT_EARLY || e->state == NAT_UPCONNECT)
            timeout = NAT_CONNECT_TIMEOUT;
        else if (e->state == NAT_RELAY)
            timeout = TCP_IDLE_TIMEOUT;
        else
            timeout = NAT_CLOSED_TIMEOUT;

        if (e->time + timeout < now) {
            if (e->state == NAT_PENDING) {
                // As a userspace session in LISTEN: dropped, the app's next SYN retransmit starts over
                log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: upstream connect timed out", e->port, e->uid);
                nat_free(t, e, epoll_fd);
            } else if (e->state == NAT_CLOSED)
                nat_free(t, e, epoll_fd);
            else
                nat_finish(t, e, 1, epoll_fd, "timeout");
        } else {
            int left = (int) (e->time + timeout - now) + 1;
            if (next == 0 || left < next)
                next = left;
        }
        e = n;
    }
    return next;
}

// Event thread only, under ctx->lock, while sniff_due: ClientHellos and HTTP requests that did not complete in
// SNI_WAIT_MS or HTTP_WAIT_MS are relayed unchecked, and early-accepted connections without one after
// SNI_EARLY_WAIT_MS connect upstream. Returns the ms until the next of them, -1 = none.
int nat_sniff_check(const struct arguments *args, int epoll_fd) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL || t->sniff_due == 0)
        return -1;
    long long now = get_ms();
    long long next = -1;
    struct nat_entry *e = t->all;
    while (e != NULL) {
        struct nat_entry *n = e->next;
        if (e->sniff_until > 0 && e->sniff_until <= now) {
            nat_sniff_until(t, e, 0);
            if (e->state == NAT_EARLY && e->ipb == 1 && nat_ipb_blocked(args, e, e->sniff_data ? "incomplete first bytes" : "no data")) {
                // An address of a blocked name, and nothing names the server: it never sees the connection
                nat_finish(t, e, 1, epoll_fd, "address of a blocked name, before connecting");
            } else if (e->state == NAT_EARLY) {
                // The server may speak first: it connects, and a ClientHello that comes later is still checked
                log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: %s after %lld ms, connecting upstream", e->port, e->uid,
                            e->sniff_data ? "first bytes incomplete" : "no data", now - e->created);
                if (e->sniff_data)
                    nat_sniff_end(t, e);
                nat_early_connect(args, t, e, epoll_fd);
            } else if (e->state == NAT_RELAY && e->sniff) {
                log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: first bytes incomplete after %lld ms, relayed unchecked", e->port, e->uid, now - e->created);
                nat_sniff_end(t, e);
                nat_pump(args, t, e, epoll_fd);
            }
        }
        e = n;
    }
    // Handling one can set another's deadline (a relay that got the first bytes of a ClientHello)
    for (e = t->all; e != NULL; e = e->next)
        if (e->sniff_until > 0 && (next < 0 || e->sniff_until - now < next))
            next = (e->sniff_until > now ? e->sniff_until - now : 0);
    return (int) next;
}

// Event thread only, under ctx->lock: resets the NAT'ed connections of uids (count > 0), or those created before
// before (> 0), or all (all), or all over IPv6 (all 6). The apps get an RST from the kernel through the tun, the servers one from close().
// A clear drops held SYNs silently, as a clear frees userspace sessions in LISTEN. Returns the number reset.
int nat_reset(const struct arguments *args, const jint *uids, int count, long long before, int all) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL)
        return 0;
    int epoll_fd = t->epoll_fd;
    int reset = 0;
    struct nat_entry *e = t->all;
    while (e != NULL) {
        struct nat_entry *n = e->next;
        if (e->state != NAT_CLOSED) {
            int match = (all == 6 ? e->version == 6 : all);
            for (int i = 0; i < count && !match; i++)
                match = (uids[i] == e->uid);
            if (!match && before > 0)
                match = (e->created < before);
            if (match) {
                if (e->state == NAT_PENDING) {
                    if (all != 1)
                        nat_refuse(args, e->syn, e->synlen, e->syn + e->synl4);
                    nat_free(t, e, epoll_fd);
                } else
                    nat_finish(t, e, 1, epoll_fd, all ? "clear" : (count > 0 ? "uid reset" : "network change"));
                reset++;
            }
        }
        e = n;
    }
    return reset;
}

// Event thread only, when the loop ends: closes everything
void nat_done(const struct arguments *args, int epoll_fd) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL)
        return;
    while (t->all != NULL)
        nat_free(t, t->all, epoll_fd);
    unat_clear(args, 0);
    unat_reap(t);
    ipb_close(args);
    nat_reasm_free(t);
    quic_free(t);
    for (int i = 0; i < 2; i++) {
        while (t->npool[i] > 0)
            close(t->pool[i][--t->npool[i]]);
        if (t->probe[i] >= 0)
            close(t->probe[i]);
    }
    if (t->has6) {
        epoll_ctl(epoll_fd, EPOLL_CTL_DEL, t->listen6_fd, NULL);
        close(t->listen6_fd);
    }
    epoll_ctl(epoll_fd, EPOLL_CTL_DEL, t->listen_fd, NULL);
    close(t->listen_fd);
    ng_free(t->buf, __FILE__, __LINE__);
    ng_free(t->by_port, __FILE__, __LINE__);
    ng_free(t, __FILE__, __LINE__);
    args->ctx->nat = NULL;
    log_android(ANDROID_LOG_INFO, "Kernel TCP: listener closed");
}
