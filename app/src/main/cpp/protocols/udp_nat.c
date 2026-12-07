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

// UDP relay of the kernel TCP engine, after SagerNet/sing-tun's UDP NAT (GPL-3.0-or-later):
// - one upstream socket per app source address and port, whatever the destination (endpoint-independent mapping,
//   RFC 4787 REQ-1), protected from the VPN;
// - a reply is accepted only from an address and port the app sent to, and reaches the app with its real source
//   (RFC 4787 5, RFC 1122 4.1.3.6); queries to the VPN's DNS address have their own flow, whose answers come from it;
// - a forwarded DNS query is sent again when it is not answered in DNS_RESEND_MS, when it could not be sent for lack of
//   a network, and when the network is lost, so a query lost in a network switch costs about a second, not the
//   resolver's 5 s timeout;
// - ICMP errors for the flow (IP_RECVERR) go back to the app as ICMP (RFC 1122 4.1.3.3, RFC 5508 REQ-4);
// - a blocked new flow gets ICMP administratively prohibited (RFC 5508 REQ-8), DNS queries keep the blocked answer;
// - a DNS answer whose CNAME, DNAME or HTTPS/SVCB target is blocked gets the blocked answer too, and ECH keys are taken
//   out of HTTPS/SVCB records, so the TLS SNI shows the real name (dns.c);
// - with SNI_QUIC, so does a QUIC Initial to port 443 whose server name is blocked (quic.c), and one without a name to
//   be had to an address no recent DNS answer explains: the app falls back to TCP, whose TLS server name is checked
//   (sni.c);
// - the mapping lives UNAT_TIMEOUT seconds without traffic (RFC 4787 REQ-5, REQ-11), less as the sessions fill up;
// - the UDP length and a nonzero checksum are verified before anything is used (RFC 768, RFC 1122 4.1.3.4), and IPv6
//   has no zero checksum (RFC 8200 8.1).
// Fragments are reassembled before this (nat_reassemble), and replies larger than the tun MTU are fragmented.
// IPv6 apps have their own flows and AF_INET6 sockets. Without IPv6 upstream their first datagram is refused at once.

#include "ip6.h"

#include <linux/errqueue.h>
#include <android/multinetwork.h>

#define VPN_DNS4 0xC6120001 // 198.18.0.1, host notation

static uint16_t ip_id = 1;

static int reasm6_check(const struct arguments *args);

static uint16_t csum_fold(uint32_t sum) {
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t) sum;
}

// The sum of the UDP/TCP/ICMP-over-IPv4 pseudo header, for calc_checksum's start
static uint16_t pseudo4(__be32 saddr, __be32 daddr, uint8_t proto, uint16_t len) {
    struct ippseudo pseudo;
    memset(&pseudo, 0, sizeof(pseudo));
    pseudo.ippseudo_src.s_addr = saddr;
    pseudo.ippseudo_dst.s_addr = daddr;
    pseudo.ippseudo_p = proto;
    pseudo.ippseudo_len = htons(len);
    return calc_checksum(0, (uint8_t *) &pseudo, sizeof(pseudo));
}

// Writes an IPv4 datagram to the tun, in fragments of at most the tun MTU (RFC 791 2.3, RFC 1122 3.3.3)
static void write_ip4(const struct arguments *args, __be32 saddr, __be32 daddr, uint8_t proto, const uint8_t *l4, size_t l4len) {
    size_t mtu = NAT_TUN_MTU;
    size_t chunk = (l4len + sizeof(struct iphdr) <= mtu ? l4len : ((mtu - sizeof(struct iphdr)) & ~((size_t) 7)));
    uint16_t id = htons(ip_id++);
    uint8_t *buf = ng_malloc(sizeof(struct iphdr) + chunk, "ip4 write");
    for (size_t off = 0; off < l4len; off += chunk) {
        size_t n = (l4len - off < chunk ? l4len - off : chunk);
        struct iphdr *ip = (struct iphdr *) buf;
        memset(ip, 0, sizeof(struct iphdr));
        ip->version = 4;
        ip->ihl = 5;
        ip->tot_len = htons(sizeof(struct iphdr) + n);
        ip->id = id;
        uint16_t frag = (uint16_t) (off >> 3);
        if (off + n < l4len)
            frag |= IP_MF;
        ip->frag_off = htons(frag);
        ip->ttl = IPDEFTTL;
        ip->protocol = proto;
        ip->saddr = saddr;
        ip->daddr = daddr;
        ip->check = ~calc_checksum(0, (uint8_t *) ip, sizeof(struct iphdr));
        memcpy(buf + sizeof(struct iphdr), l4 + off, n);
        ssize_t res = write(args->tun, buf, sizeof(struct iphdr) + n);
        if (res != (ssize_t) (sizeof(struct iphdr) + n))
            log_android(ANDROID_LOG_WARN, "UDP relay: tun write %zd of %zu error %d: %s", res, sizeof(struct iphdr) + n, errno, strerror(errno));
    }
    ng_free(buf, __FILE__, __LINE__);
}

// A UDP datagram to the app, from saddr:source
static void write_udp4(const struct arguments *args, __be32 saddr, __be16 source, __be32 daddr, __be16 dest, const uint8_t *data, size_t datalen) {
    size_t len = sizeof(struct udphdr) + datalen;
    uint8_t *l4 = ng_malloc(len, "udp4 write");
    struct udphdr *udp = (struct udphdr *) l4;
    udp->source = source;
    udp->dest = dest;
    udp->len = htons(len);
    udp->check = 0;
    memcpy(l4 + sizeof(struct udphdr), data, datalen);
    uint16_t sum = ~calc_checksum(pseudo4(saddr, daddr, IPPROTO_UDP, (uint16_t) len), l4, len);
    udp->check = (sum == 0 ? 0xFFFF : sum); // a computed 0 is sent as all ones (RFC 768)
    write_ip4(args, saddr, daddr, IPPROTO_UDP, l4, len);
    ng_free(l4, __FILE__, __LINE__);
}

uint16_t unat_pseudo6(struct in6_addr saddr, struct in6_addr daddr, uint8_t proto, size_t len) {
    struct ip6_hdr_pseudo pseudo;
    memset(&pseudo, 0, sizeof(pseudo));
    pseudo.ip6ph_src = saddr;
    pseudo.ip6ph_dst = daddr;
    pseudo.ip6ph_len = htonl((uint32_t) len);
    pseudo.ip6ph_nxt = proto;
    return calc_checksum(0, (uint8_t *) &pseudo, sizeof(pseudo));
}

// Writes an IPv6 packet to the tun, in fragments if it is larger than the tun MTU (RFC 8200 4.5)
void unat_write6(const struct arguments *args, struct in6_addr saddr, struct in6_addr daddr, uint8_t proto, const uint8_t *l4, size_t l4len) {
    static uint32_t id = 0;
    int fragment = (sizeof(struct ip6_hdr) + l4len > NAT_TUN_MTU);
    size_t hl = sizeof(struct ip6_hdr) + (fragment ? sizeof(struct ip6_frag) : 0);
    size_t chunk = (fragment ? ((NAT_TUN_MTU - hl) & ~((size_t) 7)) : l4len);
    if (fragment)
        id++;
    uint8_t *buf = ng_malloc(hl + chunk, "ip6 write");
    struct ip6_hdr *ip = (struct ip6_hdr *) buf;
    memset(buf, 0, hl);
    ip->ip6_vfc = IPV6_VERSION;
    ip->ip6_nxt = (fragment ? IPPROTO_FRAGMENT : proto);
    ip->ip6_hlim = IPDEFTTL;
    ip->ip6_src = saddr;
    ip->ip6_dst = daddr;
    for (size_t off = 0; off < l4len; off += chunk) {
        size_t n = (l4len - off < chunk ? l4len - off : chunk);
        ip->ip6_plen = htons(hl - sizeof(struct ip6_hdr) + n);
        if (fragment) {
            struct ip6_frag *frag = (struct ip6_frag *) (buf + sizeof(struct ip6_hdr));
            frag->ip6f_nxt = proto;
            frag->ip6f_offlg = htons((uint16_t) (off | (off + n < l4len)));
            frag->ip6f_ident = htonl(id);
        }
        memcpy(buf + hl, l4 + off, n);
        ssize_t res = write(args->tun, buf, hl + n);
        if (res != (ssize_t) (hl + n))
            log_android(ANDROID_LOG_WARN, "UDP relay: tun write %zd of %zu error %d: %s", res, hl + n, errno, strerror(errno));
    }
    ng_free(buf, __FILE__, __LINE__);
}

static void write_udp6(const struct arguments *args, struct in6_addr saddr, __be16 source, struct in6_addr daddr, __be16 dest, const uint8_t *data, size_t datalen) {
    size_t len = sizeof(struct udphdr) + datalen;
    uint8_t *l4 = ng_malloc(len, "udp6 write");
    struct udphdr *udp = (struct udphdr *) l4;
    udp->source = source;
    udp->dest = dest;
    udp->len = htons(len);
    udp->check = 0;
    memcpy(l4 + sizeof(struct udphdr), data, datalen);
    uint16_t sum = ~calc_checksum(unat_pseudo6(saddr, daddr, IPPROTO_UDP, len), l4, len);
    udp->check = (sum == 0 ? 0xFFFF : sum);
    unat_write6(args, saddr, daddr, IPPROTO_UDP, l4, len);
    ng_free(l4, __FILE__, __LINE__);
}

// An ICMP error to the app about its datagram inner_src:sport -> inner_dst:dport (RFC 792: IP header + 8 bytes)
static void write_icmp4_error(const struct arguments *args, __be32 from, __be32 app, uint8_t type, uint8_t code, uint32_t info,
                              __be32 inner_src, __be16 sport, __be32 inner_dst, __be16 dport, size_t inner_udplen) {
    uint8_t l4[8 + sizeof(struct iphdr) + 8];
    memset(l4, 0, sizeof(l4));
    l4[0] = type;
    l4[1] = code;
    if (type == ICMP_UNREACH && code == ICMP_UNREACH_NEEDFRAG)
        *((uint16_t *) (l4 + 6)) = htons((uint16_t) info); // next-hop MTU (RFC 1191)
    struct iphdr *ip = (struct iphdr *) (l4 + 8);
    ip->version = 4;
    ip->ihl = 5;
    ip->tot_len = htons(sizeof(struct iphdr) + inner_udplen);
    ip->ttl = IPDEFTTL;
    ip->protocol = IPPROTO_UDP;
    ip->saddr = inner_src;
    ip->daddr = inner_dst;
    ip->check = ~calc_checksum(0, (uint8_t *) ip, sizeof(struct iphdr));
    struct udphdr *udp = (struct udphdr *) (l4 + 8 + sizeof(struct iphdr));
    udp->source = sport;
    udp->dest = dport;
    udp->len = htons(inner_udplen);
    *((uint16_t *) (l4 + 2)) = ~calc_checksum(0, l4, sizeof(l4));
    write_ip4(args, from, app, IPPROTO_ICMP, l4, sizeof(l4));
}

static uint32_t unat_hash(uint8_t version, const union unat_addr *saddr, __be16 source, uint8_t dns) {
    uint32_t a = saddr->ip4;
    if (version == 6)
        a ^= saddr->ip6.s6_addr32[1] ^ saddr->ip6.s6_addr32[2] ^ saddr->ip6.s6_addr32[3];
    uint32_t h = (a ^ ((uint32_t) source << 16) ^ dns) * 2654435761u;
    return (h >> 16) % NAT_HASH_SIZE;
}

static int unat_same_addr(uint8_t version, const union unat_addr *a, const union unat_addr *b) {
    return (version == 4 ? a->ip4 == b->ip4 : memcmp(&a->ip6, &b->ip6, 16) == 0);
}

static int unat_same_sock(const union unat_sock *a, const union unat_sock *b) {
    if (a->sa.sa_family != b->sa.sa_family)
        return 0;
    if (a->sa.sa_family == AF_INET)
        return a->in4.sin_addr.s_addr == b->in4.sin_addr.s_addr && a->in4.sin_port == b->in4.sin_port;
    return a->in6.sin6_port == b->in6.sin6_port && memcmp(&a->in6.sin6_addr, &b->in6.sin6_addr, 16) == 0;
}

static socklen_t unat_socklen(const union unat_sock *a) {
    return (a->sa.sa_family == AF_INET ? sizeof(a->in4) : sizeof(a->in6));
}

// The port is at the same place in both families
static __be16 unat_port(const union unat_sock *a) {
    return a->in4.sin_port;
}

// The upstream address of the VPN's DNS address: the underlying network's own DNS server (jni_set_network_dns), else the
// fixed DNS server
static void unat_dns_server(const struct arguments *args, union unat_sock *to) {
    memset(to, 0, sizeof(*to));
    to->in4.sin_family = AF_INET;
    to->in4.sin_port = htons(53);
    uint32_t own = __atomic_load_n(&args->ctx->network_dns, __ATOMIC_ACQUIRE);
    if (own != 0) {
        to->in4.sin_addr.s_addr = own;
        return;
    }
    if (args->ctx->nat->dns6.sin6_family == AF_INET6) {
        to->in6 = args->ctx->nat->dns6;
        return;
    }
    struct in_addr server;
    if (inet_pton(AF_INET, args->ctx->dns_server_v4, &server) == 1)
        to->in4.sin_addr = server;
    else
        to->in4.sin_addr.s_addr = htonl(0x09090909);
}

// The network new DNS sockets are bound to: the underlying network while its own DNS server is used, 0 = none
static uint64_t unat_dns_net(const struct arguments *args) {
    if (__atomic_load_n(&args->ctx->network_dns, __ATOMIC_ACQUIRE) == 0 && args->ctx->nat->dns6.sin6_family != AF_INET6)
        return 0;
    return __atomic_load_n(&args->ctx->network_dns_net, __ATOMIC_ACQUIRE);
}

// Event thread only, with the NAT set up: where a query to the VPN's DNS address goes now, and the network its socket is
// bound to (ipblock.c looks up blocked names there)
void unat_dns_target(const struct arguments *args, union unat_sock *to, uint64_t *net) {
    *net = unat_dns_net(args);
    unat_dns_server(args, to);
}

// A new upstream socket, protected from the VPN and, with net, bound to that network. -1 on failure.
static int unat_socket(const struct arguments *args, int family, uint64_t net) {
    int sock = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP);
    if (sock < 0) {
        log_android(ANDROID_LOG_ERROR, "UDP relay: socket error %d: %s", errno, strerror(errno));
        return -1;
    }
    if (protect_socket(args, sock)) {
        close(sock);
        return -1;
    }
    // Still protected when this fails: the query goes out on the default network, which is that network
    if (net != 0 && android_setsocknetwork((net_handle_t) net, sock))
        log_android(ANDROID_LOG_WARN, "UDP relay: binding the DNS socket to network %llu error %d: %s",
                    (unsigned long long) net, errno, strerror(errno));
    int on = 1;
    if (family == AF_INET) {
        setsockopt(sock, SOL_IP, IP_RECVERR, &on, sizeof(on));
        setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on));
    } else {
        // Never IPv4 through a mapped address, the IPv4 rules have not seen it
        if (setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on))) {
            log_android(ANDROID_LOG_ERROR, "UDP relay: IPV6_V6ONLY error %d: %s", errno, strerror(errno));
            close(sock);
            return -1;
        }
        setsockopt(sock, IPPROTO_IPV6, IPV6_RECVERR, &on, sizeof(on));
    }
    return sock;
}

// Skips the DNS name at *off (labels, or a compression pointer). -1 if it runs past the message.
static int dns_skip_name(const uint8_t *msg, size_t len, size_t *off) {
    while (*off < len) {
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
        if (l & 0xC0)
            return -1;
        *off += 1 + (size_t) l;
    }
    return -1;
}

// Lowers the TTL of every record of the DNS message to at most max seconds, except OPT (type 41), whose TTL field holds
// flags. Negative answers are cached for at most the TTL of their SOA record (RFC 2308), so they are covered too. Stops
// at the first part that runs past the message. Returns the records changed. DNS over TCP uses it too (tcp_dns.c).
int dns_clamp_ttl(uint8_t *msg, size_t len, uint32_t max) {
    if (len < 12)
        return 0;
    int qd = (msg[4] << 8) | msg[5];
    int rr = ((msg[6] << 8) | msg[7]) + ((msg[8] << 8) | msg[9]) + ((msg[10] << 8) | msg[11]);
    size_t off = 12;
    int n = 0;
    for (int i = 0; i < qd; i++) {
        if (dns_skip_name(msg, len, &off) || off + 4 > len)
            return n;
        off += 4;
    }
    for (int i = 0; i < rr; i++) {
        if (dns_skip_name(msg, len, &off) || off + 10 > len)
            return n;
        uint16_t type = (uint16_t) ((msg[off] << 8) | msg[off + 1]);
        uint32_t ttl = ((uint32_t) msg[off + 4] << 24) | ((uint32_t) msg[off + 5] << 16) | ((uint32_t) msg[off + 6] << 8) | msg[off + 7];
        uint16_t rdlen = (uint16_t) ((msg[off + 8] << 8) | msg[off + 9]);
        if (type != 41 && ttl > max) {
            msg[off + 4] = (uint8_t) (max >> 24);
            msg[off + 5] = (uint8_t) (max >> 16);
            msg[off + 6] = (uint8_t) (max >> 8);
            msg[off + 7] = (uint8_t) max;
            n++;
        }
        off += 10 + (size_t) rdlen;
    }
    return n;
}

// Sendto errors that mean there is no network for the socket right now: a switch is under way
static int unat_no_network(int err) {
    return (err == ENETUNREACH || err == EHOSTUNREACH || err == ENETDOWN || err == ENONET || err == EADDRNOTAVAIL);
}

// The next send of the flow's kept DNS query at get_ms() at, 0 = none
static void unat_dns_schedule(struct nat_table *t, struct unat_flow *f, long long at) {
    if (f->dns_resend_at == 0 && at > 0)
        t->dns_pending++;
    else if (f->dns_resend_at > 0 && at == 0)
        t->dns_pending--;
    f->dns_resend_at = at;
}

// The kept DNS query was answered, or is not worth sending again
static void unat_dns_forget(struct nat_table *t, struct unat_flow *f) {
    unat_dns_schedule(t, f, 0);
    if (f->dns_query != NULL) {
        ng_free(f->dns_query, __FILE__, __LINE__);
        f->dns_query = NULL;
    }
}

// Sends the flow's kept DNS query again and schedules the next send. 0, or the errno of a failed send.
static int unat_dns_resend(const struct arguments *args, struct nat_table *t, struct unat_flow *f, const char *why) {
    union unat_sock to;
    unat_dns_server(args, &to);
    if (f->net != unat_dns_net(args) || f->family != to.sa.sa_family) {
        // Made for the other DNS server (another network's, or the fixed one): the resolver asks again on a new flow
        unat_dns_forget(t, f);
        return 0;
    }
    long long now = get_ms();
    if (sendto(f->fd, f->dns_query, f->dns_qlen, MSG_NOSIGNAL, &to.sa, unat_socklen(&to)) < 0) {
        int err = errno;
        if (unat_no_network(err) || err == EAGAIN || err == EINTR) {
            f->dns_unsent = 1;
            unat_dns_schedule(t, f, now + DNS_RETRY_MS);
        } else
            unat_dns_forget(t, f);
        log_android(ANDROID_LOG_DEBUG, "UDP relay: DNS query of :%u not sent again (%s) error %d: %s",
                    ntohs(f->source), why, err, strerror(err));
        return err;
    }
    if (!f->dns_unsent)
        f->dns_resends++;
    f->dns_unsent = 0;
    f->sent += f->dns_qlen;
    unat_dns_schedule(t, f, f->dns_resends < DNS_RESENDS ? now + DNS_RESEND_MS : 0);
    log_android(ANDROID_LOG_DEBUG, "UDP relay: DNS query of :%u sent again (%s), %lld ms after the first send",
                ntohs(f->source), why, now - f->dns_sent);
    return 0;
}

// Ends a flow. Its memory is freed in the next unat_reap: the events being handled may still name it
void unat_free(struct nat_table *t, struct unat_flow *f) {
    unat_dns_forget(t, f);
    epoll_ctl(t->epoll_fd, EPOLL_CTL_DEL, f->fd, NULL);
    close(f->fd);
    f->fd = -1;
    struct unat_flow **pp = &t->uhash[unat_hash(f->version, &f->saddr, f->source, f->dns)];
    while (*pp != NULL && *pp != f)
        pp = &(*pp)->hnext;
    if (*pp == f)
        *pp = f->hnext;
    if (f->prev != NULL)
        f->prev->next = f->next;
    else
        t->uall = f->next;
    if (f->next != NULL)
        f->next->prev = f->prev;
    t->uflows--;
    f->next = t->udead;
    t->udead = f;
}

// Event thread only, between two rounds of events
void unat_reap(struct nat_table *t) {
    while (t->udead != NULL) {
        struct unat_flow *f = t->udead;
        t->udead = f->next;
        ng_free(f, __FILE__, __LINE__);
    }
}

int unat_active(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    return (t == NULL ? 0 : t->uflows);
}

static int unat_lan(__be32 addr) {
    uint32_t a = ntohl(addr);
    return ((a >> 24) == 10 || (a >> 20) == 0xAC1 || (a >> 16) == 0xC0A8 || (a >> 16) == 0xA9FE);
}

// Multicast or broadcast: 224.0.0.0/4, 255.255.255.255, or x.x.x.255 of a LAN
static int unat_group(__be32 addr) {
    uint32_t a = ntohl(addr);
    return ((a >> 28) == 14 || a == 0xFFFFFFFF || ((a & 0xFF) == 0xFF && unat_lan(addr)));
}

static int unat_peer(const struct unat_flow *f, const union unat_sock *from) {
    for (int i = 0; i < f->npeers; i++)
        if (unat_same_sock(&f->peers[i].to, from))
            return i;
    return -1;
}

// An ICMPv6 error about the app's datagram to dst:dest, of which data is the start
static void unat_error6(const struct arguments *args, const struct unat_flow *f, struct in6_addr from, struct in6_addr dst, __be16 dest,
                        const struct sock_extended_err *ee, const uint8_t *data, size_t datalen) {
    uint8_t pkt[sizeof(struct ip6_hdr) + sizeof(struct udphdr) + 64] __attribute__((aligned(4)));
    struct ip6_hdr *ip = (struct ip6_hdr *) pkt;
    struct udphdr *udp = (struct udphdr *) (pkt + sizeof(struct ip6_hdr));
    size_t length = sizeof(pkt) - 64 + datalen;
    memset(pkt, 0, sizeof(pkt));
    ip->ip6_vfc = IPV6_VERSION;
    ip->ip6_plen = htons(sizeof(struct udphdr) + datalen);
    ip->ip6_nxt = IPPROTO_UDP;
    ip->ip6_hlim = IPDEFTTL;
    ip->ip6_src = f->saddr.ip6;
    ip->ip6_dst = dst;
    udp->source = f->source;
    udp->dest = dest;
    udp->len = htons(sizeof(struct udphdr) + datalen);
    memcpy(udp + 1, data, datalen);
    udp->check = ~calc_checksum(unat_pseudo6(ip->ip6_src, dst, IPPROTO_UDP, sizeof(struct udphdr) + datalen), (uint8_t *) udp, sizeof(struct udphdr) + datalen);
    icmp6_error_from(args, from, pkt, length, ee->ee_type, ee->ee_code, ee->ee_info);
}

// ICMP errors the kernel queued for the flow's datagrams (IP_RECVERR), passed on to the app. Returns the path MTU that the
// last datagram did not fit (IPV6_DONTFRAG), 0 = none.
static uint32_t unat_errors(const struct arguments *args, struct unat_flow *f) {
    uint32_t mtu = 0;
    for (int n = 0; n < 16; n++) {
        uint8_t data[64];
        uint8_t control[256];
        union unat_sock to;
        struct iovec iov = {data, sizeof(data)};
        struct msghdr msg;
        memset(&to, 0, sizeof(to));
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = &to;
        msg.msg_namelen = sizeof(to);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        ssize_t r = recvmsg(f->fd, &msg, MSG_ERRQUEUE | MSG_DONTWAIT);
        if (r < 0)
            break;
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c != NULL; c = CMSG_NXTHDR(&msg, c)) {
            struct sock_extended_err *ee = (struct sock_extended_err *) CMSG_DATA(c);
            if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR && ee->ee_origin == SO_EE_ORIGIN_LOCAL && ee->ee_errno == EMSGSIZE)
                mtu = ee->ee_info;
            if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_RECVERR && ee->ee_origin == SO_EE_ORIGIN_ICMP6) {
                int p = unat_peer(f, &to);
                if (p < 0 || (ee->ee_type == ICMP6_PACKET_TOO_BIG && ee->ee_info < 1280)) // less than any IPv6 path has (RFC 8201 4)
                    continue;
                if (f->dns) {
                    // The VPN's DNS address is IPv4: the error as RFC 7915 4.2 translates it
                    if (ee->ee_type == ICMP6_DST_UNREACH)
                        write_icmp4_error(args, f->peers[p].dst.ip4, f->saddr.ip4, ICMP_UNREACH,
                                          ee->ee_code == ICMP6_DST_UNREACH_NOPORT ? ICMP_UNREACH_PORT : ICMP_UNREACH_HOST, 0,
                                          f->saddr.ip4, f->source, f->peers[p].dst.ip4, htons(53), sizeof(struct udphdr) + (size_t) r);
                    continue;
                }
                struct sockaddr_in6 *offender = (struct sockaddr_in6 *) SO_EE_OFFENDER(ee);
                int known = (offender->sin6_family == AF_INET6 && !IN6_IS_ADDR_LINKLOCAL(&offender->sin6_addr));
                log_android(ANDROID_LOG_DEBUG, "UDP relay: ICMPv6 %u/%u for :%u -> :%u, passed to the app",
                            ee->ee_type, ee->ee_code, ntohs(f->source), ntohs(unat_port(&to)));
                unat_error6(args, f, known ? offender->sin6_addr : f->peers[p].dst.ip6, f->peers[p].dst.ip6, unat_port(&to), ee, data, (size_t) r);
                continue;
            }
            if (c->cmsg_level != SOL_IP || c->cmsg_type != IP_RECVERR)
                continue;
            if (ee->ee_origin != SO_EE_ORIGIN_ICMP)
                continue;
            int p = unat_peer(f, &to);
            if (p < 0)
                continue;
            struct sockaddr_in *offender = (struct sockaddr_in *) SO_EE_OFFENDER(ee);
            __be32 dst = f->peers[p].dst.ip4; // what the app sent to (198.18.0.1 for the VPN DNS)
            __be32 from = (f->dns || offender->sin_family != AF_INET ? dst : offender->sin_addr.s_addr);
            log_android(ANDROID_LOG_DEBUG, "UDP relay: ICMP %u/%u for :%u -> :%u, passed to the app",
                        ee->ee_type, ee->ee_code, ntohs(f->source), ntohs(unat_port(&to)));
            write_icmp4_error(args, from, f->saddr.ip4, ee->ee_type, ee->ee_code, ee->ee_info,
                              f->saddr.ip4, f->source, dst, f->dns ? htons(53) : unat_port(&to), sizeof(struct udphdr) + (size_t) r);
        }
    }
    return mtu;
}

// Sends a datagram of an IPv6 app, in fragments only if it came in fragments. One that does not fit the path gets a
// Packet Too Big (RFC 8200 5), as from a router.
static ssize_t unat_send6(const struct arguments *args, struct unat_flow *f, const uint8_t *pkt, size_t length,
                          const union unat_sock *to, const uint8_t *data, size_t datalen) {
    struct iovec iov = {(void *) data, datalen};
    union {
        struct cmsghdr c;
        uint8_t buf[CMSG_SPACE(sizeof(int))];
    } control;
    struct msghdr msg;
    memset(&control, 0, sizeof(control));
    memset(&msg, 0, sizeof(msg));
    msg.msg_name = (void *) &to->sa;
    msg.msg_namelen = sizeof(to->in6);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = &control;
    msg.msg_controllen = sizeof(control);
    control.c.cmsg_level = IPPROTO_IPV6;
    control.c.cmsg_type = IPV6_DONTFRAG;
    control.c.cmsg_len = CMSG_LEN(sizeof(int));
    *((int *) CMSG_DATA(&control.c)) = (pkt != args->ctx->nat->fragmented6);

    ssize_t res = sendmsg(f->fd, &msg, MSG_NOSIGNAL);
    for (int i = 0; i < 2 && res < 0 && errno != EAGAIN && errno != EINTR; i++) {
        int err = errno;
        uint32_t mtu = unat_errors(args, f);
        if (mtu > 0)
            icmp6_error(args, pkt, length, ICMP6_PACKET_TOO_BIG, 0, mtu);
        if (mtu > 0 || i > 0) {
            errno = err;
            break;
        }
        // Perhaps the error of an earlier datagram, returned once instead of sending this one
        res = sendmsg(f->fd, &msg, MSG_NOSIGNAL);
    }
    return res;
}

// Sends an allowed datagram of the app (pkt, from saddr:source to dst) to to, from its mapping's upstream socket
static void unat_forward(const struct arguments *args, const uint8_t *pkt, size_t length, const union unat_addr *saddr, __be16 source, const union unat_addr *dst,
                         union unat_sock *to, uint8_t dns, const uint8_t *data, size_t datalen, int epoll_fd, int full) {
    struct nat_table *t = args->ctx->nat;
    uint8_t version = pkt[0] >> 4;
    struct unat_flow *f = t->uhash[unat_hash(version, saddr, source, dns)];
    while (f != NULL && !(f->version == version && unat_same_addr(version, &f->saddr, saddr) && f->source == source && f->dns == dns))
        f = f->hnext;

    // A DNS flow made for another DNS server (another network, or the network became or stopped being captive) gets a
    // new socket, bound to the network whose DNS server it uses
    uint64_t net = (dns ? unat_dns_net(args) : 0);
    if (dns)
        unat_dns_server(args, to);
    if (f != NULL && dns && (f->net != net || f->family != to->sa.sa_family)) {
        log_android(ANDROID_LOG_DEBUG, "UDP relay: DNS mapping for :%u made for network %llu, now %llu: new socket",
                    ntohs(f->source), (unsigned long long) f->net, (unsigned long long) net);
        unat_free(t, f);
        f = NULL;
    }

    int created = (f == NULL);
    if (created) {
        if (full && !nat_evict(args))
            return;
        int sock = unat_socket(args, to->sa.sa_family, net);
        if (sock < 0)
            return;

        f = ng_calloc(1, sizeof(struct unat_flow), "udp flow");
        f->protocol = UNAT_MARK;
        f->version = version;
        f->saddr = *saddr;
        f->source = source;
        f->dns = dns;
        f->family = (uint8_t) to->sa.sa_family;
        f->net = net;
        f->clamp = (uint8_t) (dns ? __atomic_load_n(&args->ctx->network_dns_clamp, __ATOMIC_ACQUIRE) : 0);
        f->fd = sock;
        f->created = get_ms();
        if (version == 6 && time(NULL) - t->cleared < UNAT_SWITCH_TIMEOUT)
            for (int i = 0; i < t->nlive6; i++)
                f->alive |= (t->live6[i] == source);
        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN | EPOLLERR;
        ev.data.ptr = f;
        if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, sock, &ev)) {
            log_android(ANDROID_LOG_ERROR, "UDP relay: epoll add error %d: %s", errno, strerror(errno));
            close(sock);
            ng_free(f, __FILE__, __LINE__);
            return;
        }
        uint32_t h = unat_hash(f->version, &f->saddr, f->source, f->dns);
        f->hnext = t->uhash[h];
        t->uhash[h] = f;
        f->next = t->uall;
        if (t->uall != NULL)
            t->uall->prev = f;
        t->uall = f;
        t->uflows++;
        log_android(ANDROID_LOG_DEBUG, "UDP relay: new mapping for :%u%s", ntohs(f->source), dns ? " (VPN DNS)" : "");
    }
    f->time = time(NULL);
    if (version == 4 && unat_group(dst->ip4))
        f->group = 1;

    if (dns && f->dns_sent == 0)
        f->dns_sent = get_ms();

    // The peers the app sent to: the only sources whose replies are let through
    int slot = -1, oldest = 0;
    for (int i = 0; i < f->npeers; i++) {
        if (unat_same_sock(&f->peers[i].to, to)) {
            slot = i;
            break;
        }
        if (f->peers[i].time < f->peers[oldest].time)
            oldest = i;
    }
    if (slot < 0)
        slot = (f->npeers < UNAT_PEERS ? f->npeers++ : oldest);
    f->peers[slot].to = *to;
    f->peers[slot].dst = *dst;
    f->peers[slot].time = f->time;

    int err = 0;
    ssize_t res = (version == 6 ? unat_send6(args, f, pkt, length, to, data, datalen) :
                   sendto(f->fd, data, datalen, MSG_NOSIGNAL, &to->sa, unat_socklen(to)));
    if (res < 0) {
        err = errno;
        if (err != EAGAIN && err != EINTR)
            log_android(ANDROID_LOG_DEBUG, "UDP relay: sendto :%u error %d: %s", ntohs(unat_port(to)), err, strerror(err));
    } else {
        f->alive = 1;
        f->sent += datalen;
    }

    // No IPv6 upstream: the app hears it at once and uses IPv4. A flow that worked before waits out a network switch.
    if (version == 6 && unat_no_network(err) && !f->alive) {
        icmp6_error(args, pkt, length, ICMP6_DST_UNREACH, 6, 0); // reject route: a connected socket ignores codes 0 and 3
        if (created)
            unat_free(t, f);
        return;
    }

    // A DNS query is kept until its answer: sent again if none comes in DNS_RESEND_MS, at once when the network is
    // lost (unat_clear), and every DNS_RETRY_MS while there is no network to send it on
    if (dns)
        unat_dns_forget(t, f);
    if (dns && datalen <= DNS_QUERY_MAX) {
        f->dns_query = ng_malloc(datalen, "dns query");
        memcpy(f->dns_query, data, datalen);
        f->dns_qlen = (uint16_t) datalen;
        f->dns_resends = 0;
        f->dns_unsent = (err != 0);
        if (err == 0)
            unat_dns_schedule(t, f, get_ms() + DNS_RESEND_MS);
        else if (unat_no_network(err) || err == EAGAIN || err == EINTR)
            unat_dns_schedule(t, f, get_ms() + DNS_RETRY_MS);
        else
            unat_dns_forget(t, f);
    }
}

// A QUIC Initial to port 443, with SNI_QUIC: refused when the server name of its ClientHello is blocked, checked like a
// TLS one over TCP, whatever address the app got from where (a server's address serves many names). Without a name to
// be had (another QUIC version, a ClientHello too large) it is refused when no recent DNS answer explains the address,
// so the app is sent to TCP. The parts of a ClientHello before its last one go through: the server cannot answer them.
// With SNI_ADDRESSES the name is the tiebreaker for an address of a blocked name (ipblock.c), also without SNI_QUIC, as
// the TLS server name is over TCP: a blocked name teaches the address, an allowed one marks it shared. *named says that
// the flow has a usable name, or a ClientHello still coming: then the address of a blocked name does not block it.
// Returns 1 if it is refused; *icmp says whether it gets an ICMP error, at most SNI_QUIC_ICMP a second.
static int unat_quic_refused(const struct arguments *args, int version, const void *daddr, __be16 source, __be16 dest,
                             const uint8_t *data, size_t datalen, int *icmp, int *named) {
    *named = 0;
    int mode = __atomic_load_n(&args->ctx->server_names, __ATOMIC_ACQUIRE);
    if (ntohs(dest) != 443 || !(mode & (SNI_QUIC | SNI_ADDRESSES)))
        return 0;
    struct nat_table *t = args->ctx->nat;
    if (!quic_initial(data, datalen)) {
        // A later packet of a flow whose name was allowed
        *named = (quic_verdict(t, version, daddr, source) == QUIC_ALLOWED);
        return 0;
    }
    // With SNI_ADDRESSES alone, only a flow to an address of a blocked name needs its name
    if (!(mode & SNI_QUIC) && ipb_check(args, version, daddr, 443) == NULL)
        return 0;
    char d[INET6_ADDRSTRLEN];
    char name[256];
    int r = quic_server_name(t, version, daddr, source, data, datalen, name, sizeof(name));
    if (r == SNI_NAME) {
        // The uid of a UDP flow is not known here; TunnelManager needs it only to let Athena's own traffic through
        jboolean blocked = check_host_name(args, 0, name, -1, version, daddr, 443, ntohs(source));
        quic_decided(t, version, daddr, source, blocked ? QUIC_BLOCKED : QUIC_ALLOWED);
        if (blocked)
            ipb_learn(args->ctx, version, daddr, name);
        else
            ipb_allowed(args->ctx, version, daddr);
        inet_ntop(version == 4 ? AF_INET : AF_INET6, daddr, d, sizeof(d));
        log_android(blocked ? ANDROID_LOG_INFO : ANDROID_LOG_DEBUG, "UDP relay: QUIC server name %s of %s from :%u %s",
                    name, d, ntohs(source), blocked ? "blocked" : "allowed");
        r = (blocked ? QUIC_BLOCKED : QUIC_ALLOWED);
    }
    if (r == SNI_MORE || r == QUIC_ALLOWED) {
        *named = 1;
        return 0;
    }
    if (r != QUIC_BLOCKED && (!(mode & SNI_QUIC) || sni_explained(args->ctx, version, daddr) != NULL))
        return 0;
    time_t now = time(NULL);
    if (t->quic_sec != now) {
        t->quic_sec = now;
        t->quic_icmp = 0;
    }
    *icmp = (t->quic_icmp++ < SNI_QUIC_ICMP);
    inet_ntop(version == 4 ? AF_INET : AF_INET6, daddr, d, sizeof(d));
    log_android(ANDROID_LOG_DEBUG, "UDP relay: QUIC Initial to %s %s, refused", d,
                r == QUIC_BLOCKED ? "with a blocked server name" : "without a server name, not explained by DNS");
    return 1;
}

// Event thread only: an IPv4 UDP datagram from an app (header validated, reassembled)
void unat_handle_udp(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *payload, int epoll_fd, int full) {
    struct nat_table *t = args->ctx->nat;
    struct iphdr *ip = (struct iphdr *) pkt;
    struct udphdr *udp = (struct udphdr *) payload;
    size_t l4 = length - (payload - pkt);
    if (l4 < sizeof(struct udphdr))
        return;
    uint16_t ulen = ntohs(udp->len);
    if (ulen < sizeof(struct udphdr) || ulen > l4) {
        log_android(ANDROID_LOG_DEBUG, "UDP relay: length %u outside 8..%zu, dropped", ulen, l4);
        return;
    }
    if (udp->check != 0 && csum_fold((uint32_t) pseudo4(ip->saddr, ip->daddr, IPPROTO_UDP, ulen) +
                                     calc_checksum(0, payload, ulen)) != 0xFFFF) {
        log_android(ANDROID_LOG_DEBUG, "UDP relay: bad checksum, dropped");
        return;
    }
    // Bytes after the UDP length are padding: the filter sees exactly the datagram that is forwarded
    if (ulen < l4) {
        length = (payload - pkt) + ulen;
        ip->tot_len = htons(length);
        ip->check = 0;
        ip->check = ~calc_checksum(0, (uint8_t *) ip, ip->ihl * 4);
    }
    const uint8_t *data = payload + sizeof(struct udphdr);
    size_t datalen = ulen - sizeof(struct udphdr);
    uint8_t dns = (ip->daddr == htonl(VPN_DNS4) && ntohs(udp->dest) == 53);

    int icmp = 0, named = 0;
    if (unat_quic_refused(args, 4, &ip->daddr, udp->source, udp->dest, data, datalen, &icmp, &named)) {
        if (icmp)
            write_icmp4_error(args, ip->daddr, ip->saddr, ICMP_UNREACH, ICMP_UNREACH_FILTER_PROHIB, 0,
                              ip->saddr, udp->source, ip->daddr, udp->dest, ulen);
        return;
    }

    jboolean allowed = filter_udp_packet(args, pkt, length, "TUN_IN");
    if (!allowed) {
        // A blocked name got its answer from the filter already. Other blocked datagrams: fail fast, at most one
        // ICMP error per second (RFC 1812 4.3.2.8)
        if (ntohs(udp->dest) != 53 && t->icmp_sent != time(NULL)) {
            t->icmp_sent = time(NULL);
            write_icmp4_error(args, ip->daddr, ip->saddr, ICMP_UNREACH, ICMP_UNREACH_FILTER_PROHIB, 0,
                              ip->saddr, udp->source, ip->daddr, udp->dest, ulen);
        }
        return;
    }

    // An address of a blocked name (ipblock.c), unless the datagram is QUIC with a usable name (unat_quic_refused)
    if (!dns && !named && ipb_udp_blocked(args, 4, &ip->saddr, udp->source, &ip->daddr, udp->dest, &icmp)) {
        if (icmp)
            write_icmp4_error(args, ip->daddr, ip->saddr, ICMP_UNREACH, ICMP_UNREACH_FILTER_PROHIB, 0,
                              ip->saddr, udp->source, ip->daddr, udp->dest, ulen);
        return;
    }

    union unat_addr saddr, dst;
    memset(&saddr, 0, sizeof(saddr));
    memset(&dst, 0, sizeof(dst));
    saddr.ip4 = ip->saddr;
    dst.ip4 = ip->daddr;
    union unat_sock to;
    memset(&to, 0, sizeof(to));
    to.in4.sin_family = AF_INET;
    to.in4.sin_addr.s_addr = ip->daddr;
    to.in4.sin_port = udp->dest;
    unat_forward(args, pkt, length, &saddr, udp->source, &dst, &to, dns, data, datalen, epoll_fd, full);
}

// Event thread only: an IPv6 UDP datagram from an app (header validated, reassembled)
void unat_handle_udp6(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd, int full) {
    struct ip6_hdr *ip = (struct ip6_hdr *) pkt;
    struct udphdr *udp = (struct udphdr *) l4;
    size_t l4len = length - (l4 - pkt);
    if (l4len < sizeof(struct udphdr))
        return;
    uint16_t ulen = ntohs(udp->len);
    if (ulen < sizeof(struct udphdr) || ulen > l4len) {
        log_android(ANDROID_LOG_DEBUG, "UDP relay: length %u outside 8..%zu, dropped", ulen, l4len);
        return;
    }
    if (udp->check == 0 || calc_checksum(unat_pseudo6(ip->ip6_src, ip->ip6_dst, IPPROTO_UDP, ulen), l4, ulen) != 0xFFFF) {
        log_android(ANDROID_LOG_DEBUG, "UDP relay: bad checksum, dropped");
        return;
    }
    if (ulen < l4len) {
        length = (l4 - pkt) + ulen;
        ip->ip6_plen = htons(length - sizeof(struct ip6_hdr));
    }

    int icmp = 0, named = 0;
    if (unat_quic_refused(args, 6, &ip->ip6_dst, udp->source, udp->dest, l4 + sizeof(struct udphdr), ulen - sizeof(struct udphdr), &icmp, &named)) {
        if (icmp)
            icmp6_error(args, pkt, length, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADMIN, 0);
        return;
    }

    if (!filter_udp_packet(args, pkt, length, "TUN_IN")) {
        if (ntohs(udp->dest) != 53)
            icmp6_error(args, pkt, length, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADMIN, 0);
        return;
    }

    if (!named && ipb_udp_blocked(args, 6, &ip->ip6_src, udp->source, &ip->ip6_dst, udp->dest, &icmp)) {
        if (icmp)
            icmp6_error(args, pkt, length, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_ADMIN, 0);
        return;
    }

    union unat_addr saddr, dst;
    saddr.ip6 = ip->ip6_src;
    dst.ip6 = ip->ip6_dst;
    union unat_sock to;
    memset(&to, 0, sizeof(to));
    to.in6.sin6_family = AF_INET6;
    to.in6.sin6_addr = ip->ip6_dst;
    to.in6.sin6_port = udp->dest;
    unat_forward(args, pkt, length, &saddr, udp->source, &dst, &to, 0, l4 + sizeof(struct udphdr), ulen - sizeof(struct udphdr), epoll_fd, full);
}

// Event thread only: an upstream socket of a UDP mapping is readable or has errors
void unat_event(const struct arguments *args, const struct epoll_event *ev) {
    struct nat_table *t = args->ctx->nat;
    struct unat_flow *f = (struct unat_flow *) ev->data.ptr;
    if (t == NULL || f->fd < 0)
        return;
    if (ev->events & EPOLLERR)
        unat_errors(args, f);
    if (!(ev->events & EPOLLIN))
        return;
    for (int n = 0; n < UDP_YIELD; n++) {
        union unat_sock from;
        socklen_t flen = sizeof(from);
        ssize_t r = recvfrom(f->fd, t->buf, NAT_BUF_SIZE, MSG_DONTWAIT, &from.sa, &flen);
        if (r < 0) {
            if (errno == EAGAIN || errno == EINTR)
                return;
            // An ICMP error reported as the socket error: read the queue
            unat_errors(args, f);
            return;
        }
        int p = unat_peer(f, &from);
        if (p < 0 && !(f->group && unat_lan(from.in4.sin_addr.s_addr))) {
            // Not from anyone the app sent to (RFC 4787 address and port-dependent filtering): never attributed
            // to another source
            log_android(ANDROID_LOG_DEBUG, "UDP relay: datagram for :%u from an unknown peer :%u, dropped", ntohs(f->source), ntohs(unat_port(&from)));
            continue;
        }
        f->time = time(NULL);
        f->received += (uint64_t) r;
        if (f->dns) {
            f->dns_sent = 0;
            args->ctx->dns_answered_at = get_ms();
            if (f->dns_query != NULL && r >= 2 && memcmp(t->buf, f->dns_query, 2) == 0)
                unat_dns_forget(t, f);
            if (args->ctx->dns_unanswered > 0) {
                log_android(ANDROID_LOG_INFO, "Forwarded DNS answered again after %d unanswered queries", args->ctx->dns_unanswered);
                args->ctx->dns_unanswered = 0;
                report_upstream_dns(args, JNI_TRUE, 0);
            }
        }
        // A DNS answer that points at a blocked name gets the blocked answer instead (CNAME uncloaking), others lose
        // their ECH keys
        if (r >= 12 && (f->dns || unat_port(&from) == htons(53))) {
            const union unat_addr *asked = (p >= 0 ? &f->peers[p].dst : NULL);
            r = (ssize_t) dns_check_answer(args, t->buf, (size_t) r, NAT_BUF_SIZE, -1, IPPROTO_UDP,
                                           f->version == 6 ? AF_INET6 : AF_INET, asked, ntohs(f->source));
            if (r == 0)
                continue;
            r = (ssize_t) dns_strip_ech(t->buf, (size_t) r);
        }
        // An answer of a captive network's DNS server must not outlive the sign-in in the apps' caches
        if (f->dns && f->clamp) {
            int clamped = dns_clamp_ttl(t->buf, (size_t) r, CAPTIVE_DNS_TTL);
            if (clamped > 0)
                log_android(ANDROID_LOG_DEBUG, "UDP relay: captive DNS answer for :%u, %d TTLs lowered to %d s", ntohs(f->source), clamped, CAPTIVE_DNS_TTL);
        } else if (f->dns && r >= 12 && ((t->buf[3] & 0x0F) == 3 || (t->buf[6] == 0 && t->buf[7] == 0))) {
            // A negative answer (NXDOMAIN, or no records) stays in the VPN network's DNS cache across network changes,
            // which an app cannot flush: one from the previous network (a sign-in page's name looked up on mobile data)
            // must not hide the name on the next one for hours
            int clamped = dns_clamp_ttl(t->buf, (size_t) r, NEGATIVE_DNS_TTL);
            if (clamped > 0)
                log_android(ANDROID_LOG_DEBUG, "UDP relay: negative DNS answer for :%u, %d TTLs lowered to %d s", ntohs(f->source), clamped, NEGATIVE_DNS_TTL);
        }
        // The addresses of the answer the app gets explain its connections to them (sni.c): an answer of the VPN's DNS
        // or of another DNS server on port 53, whose query was decided by name too and whose answer was checked above
        if (r >= 12 && (f->dns || unat_port(&from) == htons(53)))
            sni_dns_answer(args->ctx, t->buf, (size_t) r);
        if (f->version == 6)
            write_udp6(args, from.in6.sin6_addr, unat_port(&from), f->saddr.ip6, f->source, t->buf, (size_t) r);
        else
            write_udp4(args, f->dns ? htonl(VPN_DNS4) : from.in4.sin_addr.s_addr, f->dns ? htons(53) : unat_port(&from),
                       f->saddr.ip4, f->source, t->buf, (size_t) r);
    }
}

// Periodic check: idle mappings and unanswered DNS. Returns the seconds until the next timeout, 0 = none.
int unat_check(const struct arguments *args, int sessions, int maxsessions) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL)
        return 0;
    unat_reap(t);
    time_t now = time(NULL);
    int next = reasm6_check(args);
    struct unat_flow *f = t->uall;
    while (f != NULL) {
        struct unat_flow *n = f->next;
        if (f->dns_sent > 0 && get_ms() - f->dns_sent >= DNS_ANSWER_TIMEOUT * 1000) {
            if (args->ctx->dns_answered_at > f->dns_sent) {
                // An answer came after this query was sent: the query or its answer was lost, the network passes
                // traffic. Queries lost together in a short gap would otherwise count as a stall seconds after it ended.
                log_android(ANDROID_LOG_DEBUG, "Forwarded DNS query got no answer in %lld ms, the server answered %lld ms after it was sent",
                            get_ms() - f->dns_sent, args->ctx->dns_answered_at - f->dns_sent);
            } else {
                args->ctx->dns_unanswered++;
                log_android(ANDROID_LOG_INFO, "Forwarded DNS query got no answer in %lld ms, %d in a row", get_ms() - f->dns_sent, args->ctx->dns_unanswered);
                report_upstream_dns(args, JNI_FALSE, f->dns_sent);
            }
            f->dns_sent = 0;
            // The resolver has sent the query again itself by now
            unat_dns_forget(t, f);
        }
        // The mappings count against maxsessions, and new TCP connections and UDP flows are dropped while it is reached.
        // An app that opens a new UDP socket per query or per second fills it within minutes at a fixed 300 s, so the
        // lifetime shrinks with the load, as in the NetGuard engine (get_udp_timeout). When all are in use the flow idle
        // longest makes room for a new one (nat_evict).
        int timeout = (f->dns ? UNAT_DNS_TIMEOUT : UNAT_TIMEOUT);
        if (maxsessions > 0 && sessions > 0) {
            int scale = 100 - sessions * 100 / maxsessions;
            if (scale < 0)
                scale = 0;
            timeout = timeout * scale / 100;
            if (timeout < (f->dns ? EVICT_IDLE : UNAT_TIMEOUT_MIN))
                timeout = (f->dns ? EVICT_IDLE : UNAT_TIMEOUT_MIN);
        }
        if (f->time + timeout < now)
            unat_free(t, f);
        else {
            int left = (int) (f->time + timeout - now) + 1;
            if (f->dns_sent > 0 && DNS_ANSWER_TIMEOUT < left)
                left = DNS_ANSWER_TIMEOUT;
            if (next == 0 || left < next)
                next = left;
        }
        f = n;
    }
    return next;
}

// Closes all UDP mappings (a clear: the network is gone or all rules changed, or the engine stops). With keep_dns,
// the DNS flows with a query not answered yet stay and send it again at once: it went out on the network that is
// gone, so its answer will never come, and the resolver would wait 5 s before it asks again. Their sockets are not
// connected, so the query goes out on the new default network.
int unat_clear(const struct arguments *args, int keep_dns) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL)
        return 0;
    int n = 0, resent = 0;
    t->nlive6 = 0;
    t->cleared = time(NULL);
    struct unat_flow *f = t->uall;
    while (f != NULL) {
        struct unat_flow *next = f->next;
        if (f->version == 6 && f->alive && t->nlive6 < SESSION_MAX)
            t->live6[t->nlive6++] = f->source;
        if (keep_dns && f->dns && f->dns_query != NULL && f->dns_sent > 0) {
            f->dns_resends = 0;
            unat_dns_resend(args, t, f, "network lost");
            resent++;
        } else {
            unat_free(t, f);
            n++;
        }
        f = next;
    }
    if (resent > 0)
        log_android(ANDROID_LOG_INFO, "UDP relay: %d unanswered DNS queries sent again after the clear", resent);
    return n;
}

// Closes the UDP mappings of IPv6 apps: IPv6 was switched off
int unat_clear6(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL)
        return 0;
    int n = 0;
    t->nlive6 = 0;
    struct unat_flow *f = t->uall;
    while (f != NULL) {
        struct unat_flow *next = f->next;
        if (f->version == 6) {
            unat_free(t, f);
            n++;
        }
        f = next;
    }
    return n;
}

// Event thread only: the DNS server changed (jni_set_network_dns). A DNS flow made for the other server whose query is not
// answered yet gets a socket for the current one and sends the query there at once, instead of the resolver waiting 5 s
// to ask again; the other DNS flows made for the other server are closed. The unanswered count starts again.
void unat_dns_reroute(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL)
        return;
    t->dns_gen = __atomic_load_n(&args->ctx->network_dns_gen, __ATOMIC_ACQUIRE);
    if (pthread_mutex_lock(&args->ctx->reset_lock) == 0) {
        t->dns6 = args->ctx->network_dns6;
        pthread_mutex_unlock(&args->ctx->reset_lock);
    }
    uint64_t net = unat_dns_net(args);
    uint8_t clamp = (uint8_t) __atomic_load_n(&args->ctx->network_dns_clamp, __ATOMIC_ACQUIRE);
    union unat_sock to;
    unat_dns_server(args, &to);
    int moved = 0, closed = 0;
    struct unat_flow *f = t->uall;
    while (f != NULL) {
        struct unat_flow *next = f->next;
        if (f->dns)
            f->clamp = clamp;
        if (f->dns && (f->net != net || unat_peer(f, &to) < 0)) {
            int sock = (f->dns_query != NULL && f->dns_sent > 0 ? unat_socket(args, to.sa.sa_family, net) : -1);
            struct epoll_event ev;
            memset(&ev, 0, sizeof(ev));
            ev.events = EPOLLIN | EPOLLERR;
            ev.data.ptr = f;
            if (sock >= 0 && epoll_ctl(t->epoll_fd, EPOLL_CTL_ADD, sock, &ev)) {
                log_android(ANDROID_LOG_ERROR, "UDP relay: epoll add error %d: %s", errno, strerror(errno));
                close(sock);
                sock = -1;
            }
            if (sock < 0) {
                unat_free(t, f);
                closed++;
            } else {
                epoll_ctl(t->epoll_fd, EPOLL_CTL_DEL, f->fd, NULL);
                close(f->fd);
                f->fd = sock;
                f->family = (uint8_t) to.sa.sa_family;
                f->net = net;
                f->npeers = 1;
                f->peers[0].to = to;
                f->peers[0].dst.ip4 = htonl(VPN_DNS4);
                f->peers[0].time = time(NULL);
                f->dns_resends = 0;
                unat_dns_resend(args, t, f, "DNS server changed");
                moved++;
            }
        }
        f = next;
    }
    args->ctx->dns_unanswered = 0;
    log_android(ANDROID_LOG_INFO, "UDP relay: DNS server changed, %d unanswered queries sent again to it, %d DNS flows closed", moved, closed);
}

// Event thread only: sends the kept DNS queries that are due (unat_handle_udp). Returns the ms until the next one
// is due, -1 = none.
int unat_resend(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    if (t == NULL || t->dns_pending == 0)
        return -1;
    long long now = get_ms();
    long long next = -1;
    struct unat_flow *f = t->uall;
    while (f != NULL) {
        if (f->dns_resend_at > 0 && f->dns_resend_at <= now)
            unat_dns_resend(args, t, f, f->dns_unsent ? "no network before" : "no answer yet");
        if (f->dns_resend_at > 0 && (next < 0 || f->dns_resend_at - now < next))
            next = f->dns_resend_at - now;
        f = f->next;
    }
    return (int) (next < 0 ? -1 : next);
}

// IPv4 reassembly (RFC 791 3.2, RFC 1122 3.3.2, RFC 815 hole tracking by merged ranges). Returns a complete
// datagram (ng_malloc, the caller frees) when pkt completes one, else NULL.
uint8_t *nat_reassemble(const struct arguments *args, const uint8_t *pkt, size_t length, size_t *outlen) {
    struct nat_table *t = args->ctx->nat;
    const struct iphdr *ip = (const struct iphdr *) pkt;
    size_t hl = ip->ihl * 4;
    uint16_t fo = ntohs(ip->frag_off);
    size_t off = (size_t) (fo & IP_OFFMASK) * 8;
    size_t n = length - hl;
    int more = (fo & IP_MF) != 0;
    time_t now = time(NULL);
    if (off + n > 65535 - hl || (more && (n & 7)))
        return NULL;

    struct nat_reasm *r = NULL, *freeslot = NULL;
    for (int i = 0; i < NAT_REASM_MAX; i++) {
        struct nat_reasm *x = &t->reasm[i];
        if (x->buf != NULL && x->time + NAT_REASM_TIMEOUT < now) {
            ng_free(x->buf, __FILE__, __LINE__);
            x->buf = NULL;
        }
        if (x->buf == NULL) {
            if (freeslot == NULL)
                freeslot = x;
        } else if (x->saddr == ip->saddr && x->daddr == ip->daddr && x->id == ip->id && x->proto == ip->protocol)
            r = x;
    }
    if (r == NULL) {
        if (freeslot == NULL)
            return NULL;
        r = freeslot;
        memset(r, 0, sizeof(*r));
        r->buf = ng_malloc(65535, "reassembly");
        r->saddr = ip->saddr;
        r->daddr = ip->daddr;
        r->id = ip->id;
        r->proto = ip->protocol;
        r->time = now;
    }
    if (off == 0) {
        memcpy(r->hdr, pkt, hl);
        r->hl = (uint8_t) hl;
    }
    if (!more)
        r->total = off + n;
    memcpy(r->buf + off, pkt + hl, n);

    // Add [off, off+n) to the received ranges, then sort and merge them
    if (r->nranges >= NAT_REASM_RANGES) {
        ng_free(r->buf, __FILE__, __LINE__);
        r->buf = NULL;
        return NULL;
    }
    r->rs[r->nranges] = (uint32_t) off;
    r->re[r->nranges] = (uint32_t) (off + n);
    r->nranges++;
    for (int i = 1; i < r->nranges; i++)
        for (int j = i; j > 0 && r->rs[j - 1] > r->rs[j]; j--) {
            uint32_t ts = r->rs[j], te = r->re[j];
            r->rs[j] = r->rs[j - 1];
            r->re[j] = r->re[j - 1];
            r->rs[j - 1] = ts;
            r->re[j - 1] = te;
        }
    int k = 0;
    for (int i = 1; i < r->nranges; i++) {
        if (r->rs[i] <= r->re[k]) {
            if (r->re[i] > r->re[k])
                r->re[k] = r->re[i];
        } else {
            k++;
            r->rs[k] = r->rs[i];
            r->re[k] = r->re[i];
        }
    }
    r->nranges = k + 1;

    if (r->total == 0 || r->hl == 0 || r->nranges != 1 || r->rs[0] != 0 || r->re[0] != r->total)
        return NULL;

    *outlen = r->hl + r->total;
    uint8_t *out = ng_malloc(*outlen, "reassembled");
    memcpy(out, r->hdr, r->hl);
    memcpy(out + r->hl, r->buf, r->total);
    struct iphdr *oip = (struct iphdr *) out;
    oip->tot_len = htons(*outlen);
    oip->frag_off = 0;
    oip->check = 0;
    oip->check = ~calc_checksum(0, out, r->hl);
    ng_free(r->buf, __FILE__, __LINE__);
    r->buf = NULL;
    log_android(ANDROID_LOG_DEBUG, "Reassembled a %zu-byte IPv4 datagram (protocol %u)", *outlen, oip->protocol);
    return out;
}

static void reasm6_free(struct nat_reasm6 *r) {
    if (r->buf != NULL)
        ng_free(r->buf, __FILE__, __LINE__);
    memset(r, 0, sizeof(*r));
}

// Gives up the IPv6 packets that miss fragments for too long (RFC 8200 4.5). Returns the seconds until the next one, 0 = none.
static int reasm6_check(const struct arguments *args) {
    struct nat_table *t = args->ctx->nat;
    time_t now = time(NULL);
    int next = 0;
    for (int i = 0; i < NAT_REASM_MAX; i++) {
        struct nat_reasm6 *r = &t->reasm6[i];
        if (r->time == 0)
            continue;
        int left = (int) (r->time + NAT_REASM6_TIMEOUT - now);
        if (left <= 0) {
            if (r->buf != NULL && r->first > 0) {
                uint8_t *pkt = ng_malloc(sizeof(r->hdr) + r->first, "reassembly time exceeded");
                memcpy(pkt, r->hdr, sizeof(r->hdr));
                memcpy(pkt + sizeof(r->hdr), r->buf, r->first);
                icmp6_error(args, pkt, sizeof(r->hdr) + r->first, ICMP6_TIME_EXCEEDED, ICMP6_TIME_EXCEED_REASSEMBLY, 0);
                ng_free(pkt, __FILE__, __LINE__);
            }
            reasm6_free(r);
        } else if (next == 0 || left < next)
            next = left;
    }
    return next;
}

// The packet of a fragment's headers and the whole payload, without the fragment header
static uint8_t *reasm6_packet(const uint8_t *hdr, const uint8_t *data, size_t datalen, size_t *outlen) {
    *outlen = sizeof(struct ip6_hdr) + datalen;
    uint8_t *out = ng_malloc(*outlen, "reassembled6");
    memcpy(out, hdr, sizeof(struct ip6_hdr));
    memcpy(out + sizeof(struct ip6_hdr), data, datalen);
    struct ip6_hdr *ip = (struct ip6_hdr *) out;
    ip->ip6_nxt = hdr[sizeof(struct ip6_hdr)];
    ip->ip6_plen = htons(datalen);
    return out;
}

// IPv6 reassembly (RFC 8200 4.5). Overlapping fragments discard the packet (RFC 5722), an atomic fragment is a packet of
// its own (RFC 6946).
uint8_t *nat_reassemble6(const struct arguments *args, const uint8_t *pkt, size_t length, size_t frag, size_t *outlen) {
    struct nat_table *t = args->ctx->nat;
    const size_t hl = sizeof(struct ip6_hdr) + sizeof(struct ip6_frag);
    if (frag != sizeof(struct ip6_hdr) || length < hl)
        return NULL;
    const struct ip6_hdr *ip = (const struct ip6_hdr *) pkt;
    const struct ip6_frag *fh = (const struct ip6_frag *) (pkt + frag);
    const uint8_t *data = pkt + hl;
    size_t n = length - hl;
    size_t off = ntohs(fh->ip6f_offlg) & 0xFFF8;
    int more = ntohs(fh->ip6f_offlg) & 1;
    uint32_t id = fh->ip6f_ident;

    if (off == 0 && !more)
        return reasm6_packet(pkt, data, n, outlen);
    if (more && (n & 7)) {
        icmp6_error(args, pkt, length, ICMP6_PARAM_PROB, ICMP6_PARAMPROB_HEADER, 4); // the payload length
        return NULL;
    }
    if (off + n > 65535) {
        icmp6_error(args, pkt, length, ICMP6_PARAM_PROB, ICMP6_PARAMPROB_HEADER, (uint32_t) frag + 2); // the fragment offset
        return NULL;
    }
    if (n == 0)
        return NULL;
    if (off == 0 && fh->ip6f_nxt == IPPROTO_TCP && n < sizeof(struct tcphdr)) {
        icmp6_error(args, pkt, length, ICMP6_PARAM_PROB, 3, 0); // the first fragment has not all headers (RFC 7112)
        return NULL;
    }

    reasm6_check(args);
    struct in6_addr saddr = ip->ip6_src, daddr = ip->ip6_dst;
    struct nat_reasm6 *r = NULL, *freeslot = NULL;
    for (int i = 0; i < NAT_REASM_MAX; i++) {
        struct nat_reasm6 *x = &t->reasm6[i];
        if (x->time == 0)
            freeslot = x;
        else if (x->id == id && memcmp(&x->saddr, &saddr, 16) == 0 && memcmp(&x->daddr, &daddr, 16) == 0)
            r = x;
    }
    if (r == NULL) {
        if (freeslot == NULL)
            return NULL;
        r = freeslot;
        r->buf = ng_malloc(65536 + 8192, "reassembly6");
        memset(r->buf + 65536, 0, 8192);
        r->saddr = saddr;
        r->daddr = daddr;
        r->id = id;
        r->time = time(NULL);
    }
    if (r->buf == NULL)
        return NULL;

    // The map has 2 for the unit that starts a fragment and 1 for its other ones
    uint8_t *map = r->buf + 65536;
    size_t from = off / 8, to = (off + n + 7) / 8;
    int same = (map[from] == 2 && (to == 8192 || map[to] != 1) && memcmp(r->buf + off, data, n) == 0);
    int overlap = 0;
    for (size_t i = from; i < to; i++) {
        overlap |= map[i];
        if (i > from && map[i] != 1)
            same = 0;
    }
    if (same && (more || r->total == off + n))
        return NULL; // a duplicate
    if (overlap || (r->total != 0 && (!more || off + n > r->total)) || (!more && r->end > off + n)) {
        log_android(ANDROID_LOG_DEBUG, "Overlapping IPv6 fragments, packet discarded");
        ng_free(r->buf, __FILE__, __LINE__);
        r->buf = NULL;
        return NULL;
    }

    memcpy(r->buf + off, data, n);
    memset(map + from, 1, to - from);
    map[from] = 2;
    r->received += n;
    if (off + n > r->end)
        r->end = off + n;
    if (off == 0) {
        memcpy(r->hdr, pkt, hl);
        r->first = n;
    }
    if (!more)
        r->total = off + n;
    if (r->received != r->total)
        return NULL;

    uint8_t *out = reasm6_packet(r->hdr, r->buf, r->total, outlen);
    reasm6_free(r);
    t->fragmented6 = out;
    log_android(ANDROID_LOG_DEBUG, "Reassembled a %zu-byte IPv6 packet", *outlen);
    return out;
}

void nat_reasm_free(struct nat_table *t) {
    for (int i = 0; i < NAT_REASM_MAX; i++)
        reasm6_free(&t->reasm6[i]);
    for (int i = 0; i < NAT_REASM_MAX; i++)
        if (t->reasm[i].buf != NULL) {
            ng_free(t->reasm[i].buf, __FILE__, __LINE__);
            t->reasm[i].buf = NULL;
        }
}
