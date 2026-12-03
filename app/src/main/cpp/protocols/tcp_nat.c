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
// server still refuses the app's SYN with an RST.

#include "../athena.h"

#include <ifaddrs.h>
#include <net/if.h>
#include <linux/if_tun.h>
#include <android/multinetwork.h>

#define NAT_PENDING 1 // the app's SYN is held while the upstream socket connects
#define NAT_FORWARDED 2 // the SYN went to the kernel, the listener has not accepted it yet
#define NAT_RELAY 3 // accepted: the engine relays between fd[NAT_APP] and fd[NAT_UP]
#define NAT_CLOSED 4 // no sockets anymore, the mapping stays NAT_CLOSED_TIMEOUT for the last RST/FIN/ACK

#define NAT_APP 0
#define NAT_UP 1
#define NAT_LISTEN 2

#define NAT_PUMP_MAX 4 // relay reads per direction and wake-up: a bulk transfer does not hold up the other connections

static const char *nat_state_name(uint8_t state) {
    switch (state) {
        case NAT_PENDING: return "pending";
        case NAT_FORWARDED: return "forwarded";
        case NAT_RELAY: return "relay";
        case NAT_CLOSED: return "closed";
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

// The folded sum of a TCP segment with its pseudo header: 0xFFFF when the checksum is right
static uint16_t csum_fold_tcp(const struct iphdr *ip, const uint8_t *seg, size_t len) {
    struct ippseudo pseudo;
    memset(&pseudo, 0, sizeof(pseudo));
    pseudo.ippseudo_src.s_addr = ip->saddr;
    pseudo.ippseudo_dst.s_addr = ip->daddr;
    pseudo.ippseudo_p = IPPROTO_TCP;
    pseudo.ippseudo_len = htons((uint16_t) len);
    uint32_t sum = calc_checksum(0, (uint8_t *) &pseudo, sizeof(pseudo));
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

static const char *nat_addr(__be32 addr, char *buf) {
    inet_ntop(AF_INET, &addr, buf, INET_ADDRSTRLEN);
    return buf;
}

// The IPv4 address of the tun interface: TUNGETIFF names it, else the first point-to-point tun* interface
static int get_tun_address(int tun, __be32 *addr) {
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
        if (ifa->ifa_addr == NULL || ifa->ifa_addr->sa_family != AF_INET || ifa->ifa_name == NULL)
            continue;
        if (named ? strcmp(ifa->ifa_name, ifr.ifr_name) == 0 :
            (strncmp(ifa->ifa_name, "tun", 3) == 0 && (ifa->ifa_flags & IFF_POINTOPOINT))) {
            *addr = ((struct sockaddr_in *) ifa->ifa_addr)->sin_addr.s_addr;
            found = 1;
        }
    }
    freeifaddrs(list);
    return found ? 0 : -1;
}

int nat_init(const struct arguments *args, int epoll_fd) {
    __be32 tun_addr;
    if (get_tun_address(args->tun, &tun_addr)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: no address of the tun, IPv4 is dropped until there is one");
        return -1;
    }

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: listener socket error %d: %s", errno, strerror(errno));
        return -1;
    }
    // SO_REUSEADDR also keeps the kernel from giving an app's connection the listener's port as its local port
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = tun_addr;
    addr.sin_port = 0;
    socklen_t alen = sizeof(addr);
    if (bind(fd, (struct sockaddr *) &addr, sizeof(addr)) || listen(fd, NAT_BACKLOG) ||
        getsockname(fd, (struct sockaddr *) &addr, &alen)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: listener error %d: %s", errno, strerror(errno));
        close(fd);
        return -1;
    }

    struct nat_table *t = ng_calloc(1, sizeof(struct nat_table), "nat table");
    t->by_port = ng_calloc(65536, sizeof(struct nat_entry *), "nat ports");
    t->buf = ng_malloc(NAT_BUF_SIZE, "nat buffer");
    t->epoll_fd = epoll_fd;
    t->listen_fd = fd;
    t->listen_port = ntohs(addr.sin_port);
    t->tun_addr = tun_addr;
    t->next_addr = htonl(ntohl(tun_addr) + 1);
    t->next_port = NAT_PORT_MIN;
    t->hlisten.protocol = NAT_MARK;
    t->hlisten.side = NAT_LISTEN;

    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN | EPOLLERR;
    ev.data.ptr = &t->hlisten;
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, fd, &ev)) {
        log_android(ANDROID_LOG_ERROR, "Kernel TCP: epoll add listener error %d: %s", errno, strerror(errno));
        close(fd);
        ng_free(t->buf, __FILE__, __LINE__);
        ng_free(t->by_port, __FILE__, __LINE__);
        ng_free(t, __FILE__, __LINE__);
        return -1;
    }

    char a[INET_ADDRSTRLEN], n[INET_ADDRSTRLEN];
    log_android(ANDROID_LOG_WARN, "Kernel TCP: listening on %s:%u, NAT source %s", nat_addr(t->tun_addr, a), t->listen_port, nat_addr(t->next_addr, n));
    args->ctx->nat = t;
    return 0;
}

static void nat_unhash(struct nat_table *t, struct nat_entry *e) {
    if (!e->hashed)
        return;
    struct nat_entry **pp = &t->hash[nat_hash(e->saddr, e->source, e->daddr, e->dest)];
    while (*pp != NULL && *pp != e)
        pp = &(*pp)->hnext;
    if (*pp == e)
        *pp = e->hnext;
    e->hnext = NULL;
    e->hashed = 0;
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
    ng_free(e, __FILE__, __LINE__);
}

// Closes both sockets (abort: with an RST each) and keeps the mapping for the packets still on their way
static void nat_finish(struct nat_table *t, struct nat_entry *e, int abort, int epoll_fd, const char *why) {
    if (e->state == NAT_CLOSED)
        return;
    log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d %s: %s in %s after %lld ms, to app %llu B, to server %llu B",
                e->port, e->uid, abort ? "reset" : "closed", why, nat_state_name(e->state), get_ms() - e->created,
                (unsigned long long) e->bytes[NAT_APP], (unsigned long long) e->bytes[NAT_UP]);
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
    e->state = NAT_CLOSED;
    e->time = time(NULL);
    t->active--;
}

// Refuses the app's SYN like the userspace engine: <SEQ=0><ACK=SEG.SEQ+SEG.LEN+1><CTL=RST,ACK> from the server
static void nat_refuse(const struct arguments *args, const struct nat_entry *e, uint32_t seq, uint16_t datalen) {
    struct tcp_session rst;
    memset(&rst, 0, sizeof(struct tcp_session));
    rst.version = 4;
    rst.saddr.ip4 = e->saddr;
    rst.daddr.ip4 = e->daddr;
    rst.source = e->source;
    rst.dest = e->dest;
    rst.state = TCP_LISTEN;
    rst.local_seq = 0;
    rst.remote_seq = seq + datalen;
    write_rst(args, &rst);
}

static int nat_set_events(struct nat_table *t, struct nat_entry *e, int i, uint32_t events, int epoll_fd) {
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
static int nat_new_socket(const struct arguments *args) {
    int sock = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock < 0)
        return -1;
    if (protect_socket(args, sock)) {
        close(sock);
        errno = EPERM;
        return -1;
    }
    int on = 1;
    setsockopt(sock, SOL_TCP, TCP_NODELAY, &on, sizeof(on));
    return sock;
}

// Protecting a socket is a JNI call and an IPC to netd: a few protected sockets are kept ready (nat_pool_fill in the
// periodic check), so a new connection does not wait for it
static int nat_pool_take(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    if (t->npool > 0)
        return t->pool[--t->npool];
    return nat_new_socket(args);
}

static void nat_pool_fill(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    while (t->npool < NAT_POOL) {
        int sock = nat_new_socket(args);
        if (sock < 0)
            return;
        t->pool[t->npool++] = sock;
    }
}

// The upstream socket to the app's destination, protected from the VPN. DNS to the VPN's DNS address goes to the
// DNS server, as for UDP: a captive network's own one, on a socket bound to that network, while it is set.
static int nat_open_upstream(const struct arguments *args, const struct nat_entry *e) {
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = e->daddr;
    addr.sin_port = e->dest;
    uint32_t captive = 0;
    if (e->daddr == htonl(0xC6120001) && ntohs(e->dest) == 53) {
        captive = __atomic_load_n(&args->ctx->network_dns, __ATOMIC_ACQUIRE);
        struct in_addr dns;
        if (captive != 0)
            addr.sin_addr.s_addr = captive;
        else if (inet_pton(AF_INET, args->ctx->dns_server_v4, &dns) == 1)
            addr.sin_addr = dns;
    }

    int sock = nat_pool_take(args);
    if (sock < 0)
        return -1;
    if (captive != 0) {
        uint64_t net = __atomic_load_n(&args->ctx->network_dns_net, __ATOMIC_ACQUIRE);
        if (net != 0 && android_setsocknetwork((net_handle_t) net, sock))
            log_android(ANDROID_LOG_WARN, "Kernel TCP: binding the DNS socket to network %llu error %d: %s",
                        (unsigned long long) net, errno, strerror(errno));
    }
    int err;
    if (connect(sock, (struct sockaddr *) &addr, sizeof(addr)) < 0 && errno != EINPROGRESS) {
        err = errno;
        close(sock);
        errno = err;
        return -1;
    }
    return sock;
}

int nat_active(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    return (t == NULL ? 0 : t->active);
}

static void nat_write_tun(const struct arguments *args, uint8_t *pkt, size_t length) {
    ssize_t res = write(args->tun, pkt, length);
    if (res != (ssize_t) length)
        log_android(ANDROID_LOG_WARN, "Kernel TCP: tun write %zd of %zu error %d: %s", res, length, errno, strerror(errno));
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
    uint16_t datalen = (uint16_t) (l4 - tcp->doff * 4);
    time_t now = time(NULL);

    // From the listener to an app: back to the app's own connection
    if (ip->saddr == t->tun_addr && ntohs(tcp->source) == t->listen_port && ip->daddr == t->next_addr) {
        struct nat_entry *e = t->by_port[ntohs(tcp->dest)];
        if (e == NULL) {
            log_android(ANDROID_LOG_DEBUG, "Kernel TCP: no mapping for port %u, dropped", ntohs(tcp->dest));
            return;
        }
        if (tcp->rst)
            e->rst = 1;
        if (tcp->fin)
            e->fin_kernel = 1;
        e->time = now;
        nat_rewrite(ip, tcp, e->daddr, e->dest, e->saddr, e->source);
        nat_write_tun(args, pkt, length);
        return;
    }

    // From an app
    int syn = (tcp->syn && !tcp->ack);
    struct nat_entry *e = t->hash[nat_hash(ip->saddr, tcp->source, ip->daddr, tcp->dest)];
    while (e != NULL && !(e->saddr == ip->saddr && e->source == tcp->source && e->daddr == ip->daddr && e->dest == tcp->dest))
        e = e->hnext;

    // A new connection on a 4-tuple whose old one is over gets a new NAT port, see sing-tun's TCPNat.Lookup
    if (e != NULL && syn && (e->state == NAT_CLOSED || e->rst || (e->fin_app && e->fin_kernel))) {
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP: new SYN on the 4-tuple of port %u (%s), new mapping", e->port, nat_state_name(e->state));
        nat_unhash(t, e);
        e = NULL;
    }

    if (e == NULL) {
        if (!syn) {
            // No connection (RFC 9293 3.10.7.1): never answer an RST; to an ACK <SEQ=SEG.ACK><CTL=RST>, else
            // <SEQ=0><ACK=SEG.SEQ+SEG.LEN><CTL=RST,ACK>
            if (tcp->rst)
                return;
            struct tcp_session rst;
            memset(&rst, 0, sizeof(struct tcp_session));
            rst.version = 4;
            rst.saddr.ip4 = ip->saddr;
            rst.daddr.ip4 = ip->daddr;
            rst.source = tcp->source;
            rst.dest = tcp->dest;
            if (tcp->ack) {
                rst.local_seq = ntohl(tcp->ack_seq);
                write_tcp(args, &rst, NULL, 0, 0, 0, 0, 1);
            } else {
                rst.local_seq = 0;
                rst.remote_seq = ntohl(tcp->seq) + datalen + (tcp->syn ? 1 : 0) + (tcp->fin ? 1 : 0);
                write_tcp(args, &rst, NULL, 0, 0, 1, 0, 1);
            }
            return;
        }
        if (full)
            return;
        // A SYN is checked before it opens anything (RFC 1122 4.2.2.7); later segments are checked by the kernel
        if (csum_fold_tcp(ip, payload, l4) != 0xFFFF)
            return;

        // The rules decide once per connection, on its SYN, with the same callback as the userspace engine. A
        // blocked app gets an RST at once instead of retrying its SYN for minutes (RFC 5508 REQ-8)
        jint verdict = filter_tcp_packet(args, pkt, length, "TUN_IN");
        if (verdict == TCP_FILTER_DROP) {
            struct nat_entry blocked;
            memset(&blocked, 0, sizeof(blocked));
            blocked.saddr = ip->saddr;
            blocked.daddr = ip->daddr;
            blocked.source = tcp->source;
            blocked.dest = tcp->dest;
            nat_refuse(args, &blocked, ntohl(tcp->seq), datalen);
            return;
        }

        uint16_t port = nat_alloc_port(t);
        if (port == 0) {
            log_android(ANDROID_LOG_ERROR, "Kernel TCP: NAT ports exhausted (%d mappings), SYN dropped", t->entries);
            return;
        }

        e = ng_calloc(1, sizeof(struct nat_entry), "nat entry");
        e->saddr = ip->saddr;
        e->daddr = ip->daddr;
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

        e->fd[NAT_UP] = nat_open_upstream(args, e);
        if (e->fd[NAT_UP] < 0) {
            // No network during a switch (ENETUNREACH): refuse the SYN now, as the app's own connect() would fail
            int err = errno;
            nat_refuse(args, e, ntohl(tcp->seq), datalen);
            char d[INET_ADDRSTRLEN];
            log_android(ANDROID_LOG_DEBUG, "Kernel TCP: upstream connection to %s:%u failed at once (%d: %s), refused the app's SYN",
                        nat_addr(e->daddr, d), ntohs(e->dest), err, strerror(err));
            ng_free(e, __FILE__, __LINE__);
            return;
        }

        e->syn = ng_malloc(length, "nat syn");
        memcpy(e->syn, pkt, length);
        e->synlen = (uint16_t) length;

        t->by_port[port] = e;
        uint32_t h = nat_hash(e->saddr, e->source, e->daddr, e->dest);
        e->hnext = t->hash[h];
        t->hash[h] = e;
        e->hashed = 1;
        e->next = t->all;
        if (t->all != NULL)
            t->all->prev = e;
        t->all = e;
        t->entries++;
        t->active++;

        if (nat_set_events(t, e, NAT_UP, EPOLLOUT | EPOLLERR, epoll_fd)) {
            nat_free(t, e, epoll_fd);
            return;
        }

        char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: %s:%u -> %s:%u connecting upstream", port, e->uid,
                    nat_addr(e->saddr, s), ntohs(e->source), nat_addr(e->daddr, d), ntohs(e->dest));
        return;
    }

    e->time = now;
    // Nothing but the SYN's own retransmits can come before the SYN-ACK
    if (e->state == NAT_PENDING)
        return;
    if (tcp->rst)
        e->rst = 1;
    if (tcp->fin)
        e->fin_app = 1;
    nat_rewrite(ip, tcp, t->next_addr, htons(e->port), t->tun_addr, htons(t->listen_port));
    nat_write_tun(args, pkt, length);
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
        const struct iphdr *ip = (const struct iphdr *) e->syn;
        const struct tcphdr *tcp = (const struct tcphdr *) (e->syn + ip->ihl * 4);
        uint16_t datalen = (uint16_t) (e->synlen - ip->ihl * 4 - tcp->doff * 4);
        nat_refuse(args, e, ntohl(tcp->seq), datalen);
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: upstream connect error %d: %s, refused the app's SYN",
                    e->port, e->uid, serr, strerror(serr));
        nat_free(t, e, epoll_fd);
        return;
    }

    // Upstream is connected: the held SYN goes to the kernel listener. The upstream socket is not read until the
    // listener accepted, its errors still come (EPOLLERR and EPOLLHUP are always reported).
    e->state = NAT_FORWARDED;
    if (nat_set_events(t, e, NAT_UP, 0, epoll_fd)) {
        nat_finish(t, e, 1, epoll_fd, "epoll");
        return;
    }
    struct iphdr *ip = (struct iphdr *) e->syn;
    struct tcphdr *tcp = (struct tcphdr *) (e->syn + ip->ihl * 4);
    nat_rewrite(ip, tcp, t->next_addr, htons(e->port), t->tun_addr, htons(t->listen_port));
    nat_write_tun(args, e->syn, e->synlen);
    ng_free(e->syn, __FILE__, __LINE__);
    e->syn = NULL;
    e->time = time(NULL);
}

// Moves bytes both ways, without blocking. Data that a socket does not take is kept and its source not read until
// it is written: the kernel's socket buffers carry the back-pressure to both TCP peers.
static void nat_pump(const struct arguments *args, struct nat_table *t, struct nat_entry *e, int epoll_fd) {
    int abort = 0;
    const char *why = NULL;
    for (int src = 0; src < 2 && !abort; src++) {
        int dst = 1 - src;
        struct nat_pend *p = &e->pend[dst];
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
        if (nat_set_events(t, e, i, events, epoll_fd)) {
            nat_finish(t, e, 1, epoll_fd, "epoll");
            return;
        }
    }
}

static void nat_accept(const struct arguments *args, struct nat_table *t, int epoll_fd) {
    for (;;) {
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        int fd = accept4(t->listen_fd, (struct sockaddr *) &peer, &plen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EINTR || errno == ECONNABORTED)
                continue;
            if (errno != EAGAIN && errno != EWOULDBLOCK)
                log_android(ANDROID_LOG_ERROR, "Kernel TCP: accept error %d: %s", errno, strerror(errno));
            return;
        }
        uint16_t port = ntohs(peer.sin_port);
        struct nat_entry *e = t->by_port[port];
        if (e == NULL || peer.sin_addr.s_addr != t->next_addr || e->state != NAT_FORWARDED) {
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
        e->state = NAT_RELAY;
        e->time = time(NULL);
        nat_pump(args, t, e, epoll_fd);
    }
}

// Event thread only: an event of the listener or of a NAT'ed connection's socket
void nat_event(const struct arguments *args, const struct epoll_event *ev, int epoll_fd) {
    struct nat_table *t = args->ctx->nat;
    struct nat_handle *h = (struct nat_handle *) ev->data.ptr;
    if (t == NULL)
        return;
    if (h->side == NAT_LISTEN) {
        nat_accept(args, t, epoll_fd);
        return;
    }

    struct nat_entry *e = h->entry;
    int i = h->side;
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

    if ((ev->events & (EPOLLERR | EPOLLHUP)) && !(e->events[i] & EPOLLIN)) {
        int serr = 0;
        socklen_t optlen = sizeof(serr);
        getsockopt(e->fd[i], SOL_SOCKET, SO_ERROR, &serr, &optlen);
        if (serr != 0 || e->pend[i].end > e->pend[i].start) {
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
    nat_pump(args, t, e, epoll_fd);
}

// Event thread only, in the periodic check: timeouts. Returns the seconds until the next timeout, 0 = none.
int nat_check(const struct arguments *args, int epoll_fd) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL)
        return 0;
    nat_pool_fill(args);
    time_t now = time(NULL);
    int next = 0;
    struct nat_entry *e = t->all;
    while (e != NULL) {
        struct nat_entry *n = e->next;
        int timeout;
        if (e->state == NAT_PENDING || e->state == NAT_FORWARDED)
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

// Event thread only, under ctx->lock: resets the NAT'ed connections of uids (count > 0), or those created before
// before (> 0), or all (all). The apps get an RST from the kernel through the tun, the servers one from close().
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
            int match = all;
            for (int i = 0; i < count && !match; i++)
                match = (uids[i] == e->uid);
            if (!match && before > 0)
                match = (e->created < before);
            if (match) {
                if (e->state == NAT_PENDING) {
                    if (!all) {
                        const struct iphdr *ip = (const struct iphdr *) e->syn;
                        const struct tcphdr *tcp = (const struct tcphdr *) (e->syn + ip->ihl * 4);
                        nat_refuse(args, e, ntohl(tcp->seq), (uint16_t) (e->synlen - ip->ihl * 4 - tcp->doff * 4));
                    }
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
    nat_reasm_free(t);
    while (t->npool > 0)
        close(t->pool[--t->npool]);
    epoll_ctl(epoll_fd, EPOLL_CTL_DEL, t->listen_fd, NULL);
    close(t->listen_fd);
    ng_free(t->buf, __FILE__, __LINE__);
    ng_free(t->by_port, __FILE__, __LINE__);
    ng_free(t, __FILE__, __LINE__);
    args->ctx->nat = NULL;
    log_android(ANDROID_LOG_INFO, "Kernel TCP: listener closed");
}
