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

// DNS over TCP to port 53 of any address, IPv4 and IPv6 (RFC 1035 4.2.2, RFC 7766): the kernel TCP relay of tcp_nat.c,
// but by message. Each query of the app (a 2-byte length, then the message) is decided by TunnelManager.onTcpDnsQuery
// with the rules of a query over UDP: it goes to the DNS server, gets the blocked answer from the filter, or is dropped.
// A query to the VPN's DNS address, 198.18.0.1, goes to Athena's DNS server (nat_open_upstream), any other to the server
// the app asked, as over UDP. Each answer of the server goes through nat_dns_answer. Only whole messages are queued for a
// socket, so an answer of the filter never lands inside one of the server; answers may come in any order (RFC 7766
// 6.2.1.1). A connection carries any number of queries, also pipelined; DNS_TCP_HIGH bytes at most wait for a socket,
// then the sources are not read and the kernel's socket buffers hold the rest back, as in nat_pump.
// Port 53 of another server can carry another protocol (a tunnel past a captive network's firewall). Such a connection
// is relayed byte for byte, as before it was checked here, once its first bytes are not a DNS query (dns_probe): the
// server speaks first, or the app's first message has no DNS header.

#include "../athena.h"

#define DNS_TCP_HDR 60 // bytes at most, the IPv4 (20) or IPv6 (40) and TCP header in front of a query for onTcpDnsQuery
#define DNS_TCP_PROBE 14 // bytes, the length and the DNS header of the app's first message, enough for dns_probe
#define VPN_DNS4 0xC6120001 // 198.18.0.1, host notation
#define DNS_TCP_PUMP_MAX 4 // reads per direction and wake-up, NAT_PUMP_MAX of tcp_nat.c

#define NAT_APP 0 // the sides of a nat_entry, as in tcp_nat.c
#define NAT_UP 1

// A connection to port 53 gets the DNS relay: 1 = it has it now, 0 = not such a connection, -1 = no memory (it must not
// be relayed unchecked)
int nat_dns_start(const struct arguments *args, struct nat_entry *e) {
    if (ntohs(e->dest) != 53)
        return 0;
    if (e->dns == NULL) {
        e->dns = ng_calloc(1, sizeof(struct nat_dns), "dns tcp");
        if (e->dns == NULL)
            return -1;
        e->dns->vpn = (e->version == 4 && e->daddr.ip4 == htonl(VPN_DNS4));
        // Only the VPN's DNS address carries nothing but DNS. The captive clamp is for the network's own DNS server, which
        // it goes to while the network is captive, as for UDP.
        e->dns->sure = e->dns->vpn;
        if (e->dns->vpn)
            e->dns->clamp = (uint8_t) __atomic_load_n(&args->ctx->network_dns_clamp, __ATOMIC_ACQUIRE);
    }
    return 1;
}

void nat_dns_free(struct nat_entry *e) {
    struct nat_dns *d = e->dns;
    if (d == NULL)
        return;
    if (d->queries > 0)
        log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: DNS over TCP, %u queries, %u answered by the filter, %u dropped",
                    e->port, e->uid, d->queries, d->answered, d->dropped);
    for (int i = 0; i < 2; i++) {
        if (d->in[i].data != NULL)
            ng_free(d->in[i].data, __FILE__, __LINE__);
        if (d->out[i].data != NULL)
            ng_free(d->out[i].data, __FILE__, __LINE__);
    }
    ng_free(d, __FILE__, __LINE__);
    e->dns = NULL;
}

// Bytes of whole messages still to send to fd[i]
uint32_t nat_dns_waiting(const struct nat_entry *e, int i) {
    return (e->dns == NULL ? 0 : e->dns->out[i].len - e->dns->out[i].start);
}

// Room for need bytes from the first unsent one on. -1 if there is no memory.
static int dns_reserve(struct nat_dns_buf *b, uint32_t need) {
    if (b->start > 0) {
        memmove(b->data, b->data + b->start, b->len - b->start);
        b->len -= b->start;
        b->start = 0;
    }
    if (b->cap >= need)
        return 0;
    uint32_t cap = (b->cap > 0 ? b->cap : DNS_TCP_INIT);
    while (cap < need)
        cap *= 2;
    uint8_t *data = ng_malloc(cap, "dns tcp buffer");
    if (data == NULL)
        return -1;
    if (b->len > 0)
        memcpy(data, b->data, b->len);
    if (b->data != NULL)
        ng_free(b->data, __FILE__, __LINE__);
    b->data = data;
    b->cap = cap;
    return 0;
}

// Queues a message with its length for a socket. -1 if there is no memory.
static int dns_queue(struct nat_dns_buf *b, const uint8_t *msg, size_t len) {
    if (b->start == b->len)
        b->start = b->len = 0;
    if (b->len + 2 + len > b->cap && dns_reserve(b, b->len - b->start + 2 + (uint32_t) len))
        return -1;
    b->data[b->len] = (uint8_t) (len >> 8);
    b->data[b->len + 1] = (uint8_t) len;
    memcpy(b->data + b->len + 2, msg, len);
    b->len += 2 + (uint32_t) len;
    return 0;
}

// The length of the whole message at the start of b, -1 while it is not complete
static int dns_whole(const struct nat_dns_buf *b) {
    if (b->len < 2)
        return -1;
    uint32_t len = ((uint32_t) b->data[0] << 8) | b->data[1];
    return (b->len >= 2 + len ? (int) len : -1);
}

// Every answer of the DNS server passes here before it is queued for the app, the place for checks of answers, as for
// UDP (udp_nat.c): an answer that points at a blocked name gets the blocked answer (CNAME uncloaking, dns.c), others
// lose the ECH keys of their HTTPS/SVCB records, which makes them shorter (dns_strip_ech), an answer of a captive
// network's DNS server must not outlive the sign-in, a negative one of the VPN's DNS must not hide a name on the next
// network, and the addresses of the final answer the app gets explain its connections to them (sni.c). The TTLs of
// other servers' answers stay, as for UDP: the app asked that server itself. The answer is copied to the relay buffer
// t->buf first, as the blocked answer can be longer than the server's. Returns the length of the answer in t->buf to
// pass on (dns_queue writes its 2-byte length from it), 0 to drop it.
static size_t nat_dns_answer(const struct arguments *args, struct nat_table *t, struct nat_entry *e, const uint8_t *msg, size_t len) {
    uint8_t *buf = t->buf;
    memcpy(buf, msg, len);
    if (len >= 12) {
        len = dns_check_answer(args, buf, len, 65535, e->uid, IPPROTO_TCP, e->version == 4 ? AF_INET : AF_INET6,
                               e->version == 4 ? (const void *) &e->daddr.ip4 : (const void *) &e->daddr.ip6, ntohs(e->source));
        if (len == 0)
            return 0;
        len = dns_strip_ech(buf, len);
    }
    if (e->dns->clamp) {
        int clamped = dns_clamp_ttl(buf, len, CAPTIVE_DNS_TTL);
        if (clamped > 0)
            log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u: captive DNS answer, %d TTLs lowered to %d s", e->port, clamped, CAPTIVE_DNS_TTL);
    } else if (e->dns->vpn && len >= 12 && ((buf[3] & 0x0F) == 3 || (buf[6] == 0 && buf[7] == 0))) {
        int clamped = dns_clamp_ttl(buf, len, NEGATIVE_DNS_TTL);
        if (clamped > 0)
            log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u: negative DNS answer, %d TTLs lowered to %d s", e->port, clamped, NEGATIVE_DNS_TTL);
    }
    sni_dns_answer(args->ctx, buf, len);
    return len;
}

// A query of the app, decided by the filter. -1 if there is no memory.
static int dns_query(const struct arguments *args, struct nat_table *t, struct nat_entry *e, const uint8_t *msg, size_t len) {
    struct nat_dns *d = e->dns;
    uint8_t hdr[DNS_TCP_HDR];
    memset(hdr, 0, sizeof(hdr));
    size_t hlen, flen = len;
    struct tcphdr *tcp;
    if (e->version == 4) {
        struct iphdr *ip = (struct iphdr *) hdr;
        hlen = sizeof(struct iphdr) + sizeof(struct tcphdr);
        tcp = (struct tcphdr *) (hdr + sizeof(struct iphdr));
        ip->version = 4;
        ip->ihl = 5;
        ip->ttl = 64;
        ip->protocol = IPPROTO_TCP;
        ip->tot_len = htons((uint16_t) (hlen + len > 65535 ? 65535 : hlen + len));
        ip->saddr = e->saddr.ip4;
        ip->daddr = e->daddr.ip4;
        ip->check = ~calc_checksum(0, hdr, sizeof(struct iphdr));
    } else {
        // The payload length must be exact (TunnelManager's IPv6 header check): the filter decides a query longer than
        // an IPv6 packet holds by its first part, which has the header and the question. The whole query is forwarded.
        struct ip6_hdr *ip6 = (struct ip6_hdr *) hdr;
        hlen = sizeof(struct ip6_hdr) + sizeof(struct tcphdr);
        tcp = (struct tcphdr *) (hdr + sizeof(struct ip6_hdr));
        if (sizeof(struct tcphdr) + flen > 65535)
            flen = 65535 - sizeof(struct tcphdr);
        ip6->ip6_flow = htonl(6u << 28);
        ip6->ip6_plen = htons((uint16_t) (sizeof(struct tcphdr) + flen));
        ip6->ip6_nxt = IPPROTO_TCP;
        ip6->ip6_hlim = 64;
        ip6->ip6_src = e->saddr.ip6;
        ip6->ip6_dst = e->daddr.ip6;
    }
    tcp->source = e->source;
    tcp->dest = e->dest;
    tcp->doff = 5;
    tcp->ack = 1;
    tcp->psh = 1;

    d->queries++;
    size_t alen = 0;
    int verdict = filter_tcp_dns(args, hdr, hlen, msg, flen, t->buf, 65535, &alen);
    if (verdict == DNS_TCP_FORWARD)
        return (e->shut[NAT_UP] ? 0 : dns_queue(&d->out[NAT_UP], msg, len));
    if (verdict == DNS_TCP_ANSWER) {
        d->answered++;
        return (e->shut[NAT_APP] ? 0 : dns_queue(&d->out[NAT_APP], t->buf, alen));
    }
    d->dropped++;
    return 0;
}

// Whether a connection to another server's port 53 carries DNS, from what was read before anything was passed on:
// 1 = DNS, 0 = not, -1 = not known yet. A DNS server never speaks first. The app's first message has a DNS header: at
// least 12 bytes, a query (QR 0) with at most one question (none: DSO, RFC 8490). A TLS record (0x16 0x03) is not DNS.
static int dns_probe(const struct nat_entry *e) {
    const struct nat_dns_buf *in = &e->dns->in[NAT_APP];
    if (e->dns->in[NAT_UP].len > 0)
        return 0;
    if (in->len < 2)
        return (!e->eof[NAT_APP] ? -1 : in->len == 0);
    uint32_t len = ((uint32_t) in->data[0] << 8) | in->data[1];
    if (len < 12 || (in->data[0] == 0x16 && in->data[1] == 0x03))
        return 0;
    if (in->len < DNS_TCP_PROBE)
        return (e->eof[NAT_APP] ? 0 : -1);
    const uint8_t *msg = in->data + 2;
    return ((msg[2] & 0x80) == 0 && msg[4] == 0 && msg[5] <= 1);
}

// Not DNS: what was read goes on as it came, and the rest of the connection is relayed byte for byte (nat_pump). -1 if
// there is no memory.
static int dns_unframe(struct nat_entry *e) {
    for (int src = 0; src < 2; src++) {
        struct nat_dns_buf *in = &e->dns->in[src];
        struct nat_pend *p = &e->pend[1 - src];
        if (in->len == 0)
            continue;
        // Read DNS_TCP_INIT bytes at most while not known (dns_read), less than a relay buffer
        if (p->data == NULL && (p->data = ng_malloc(NAT_BUF_SIZE, "nat pending")) == NULL)
            return -1;
        memcpy(p->data, in->data, in->len);
        p->start = 0;
        p->end = in->len;
    }
    char d[INET6_ADDRSTRLEN];
    if (inet_ntop(e->version == 4 ? AF_INET : AF_INET6, &e->daddr, d, sizeof(d)) == NULL)
        d[0] = 0;
    log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u uid %d: %s port 53 over TCP is not DNS (%s), relayed byte for byte",
                e->port, e->uid, d, e->dns->in[NAT_UP].len > 0 ? "the server spoke first" : "no DNS header");
    nat_dns_free(e);
    return 0;
}

// The whole messages read from fd[src], while the sockets they go to have room. -1 if there is no memory.
static int dns_process(const struct arguments *args, struct nat_table *t, struct nat_entry *e, int src) {
    struct nat_dns *d = e->dns;
    struct nat_dns_buf *in = &d->in[src];
    uint32_t off = 0;
    int err = 0;
    while (!err && in->len - off >= 2) {
        uint32_t len = ((uint32_t) in->data[off] << 8) | in->data[off + 1];
        if (in->len - off < 2 + len)
            break;
        // A query can get its answer from the filter, so it waits for room on both sides; an answer only for the app
        if (nat_dns_waiting(e, NAT_APP) >= DNS_TCP_HIGH || (src == NAT_APP && nat_dns_waiting(e, NAT_UP) >= DNS_TCP_HIGH))
            break;
        uint8_t *msg = in->data + off + 2;
        if (src == NAT_APP)
            err = dns_query(args, t, e, msg, len);
        else if (!e->shut[NAT_APP]) {
            size_t alen = nat_dns_answer(args, t, e, msg, len);
            if (alen > 0)
                err = dns_queue(&d->out[NAT_APP], t->buf, alen);
        }
        off += 2 + len;
    }
    if (off > 0) {
        memmove(in->data, in->data + off, in->len - off);
        in->len -= off;
    }
    return err;
}

// Reads from fd[src] what fits in its buffer, at least the rest of the message started. The number of bytes, 0 at the
// end of the stream, -1 with errno.
static ssize_t dns_read(struct nat_entry *e, int src) {
    struct nat_dns_buf *in = &e->dns->in[src];
    uint32_t need = DNS_TCP_INIT;
    if (in->len >= 2 && 2 + (((uint32_t) in->data[0] << 8) | in->data[1]) > need)
        need = 2 + (((uint32_t) in->data[0] << 8) | in->data[1]);
    if (dns_reserve(in, need)) {
        errno = ENOMEM;
        return -1;
    }
    // While it is not known to be DNS, no more than dns_unframe can pass on
    size_t room = in->cap - in->len;
    if (!e->dns->sure && room > DNS_TCP_INIT - in->len)
        room = DNS_TCP_INIT - in->len;
    return recv(e->fd[src], in->data + in->len, room, 0);
}

// Sends what waits for fd[dst]. -1 if the socket failed.
static int dns_send(struct nat_entry *e, int dst) {
    struct nat_dns_buf *b = &e->dns->out[dst];
    while (b->len > b->start) {
        ssize_t w = send(e->fd[dst], b->data + b->start, b->len - b->start, MSG_NOSIGNAL);
        if (w < 0)
            return (errno == EAGAIN || errno == EINTR ? 0 : -1);
        b->start += (uint32_t) w;
        e->bytes[dst] += (uint64_t) w;
    }
    b->start = b->len = 0;
    return 0;
}

// nat_pump for a connection with the DNS relay: reads, decides, queues and sends without blocking. Returns 1 when the
// connection turned out not to carry DNS: e->dns is gone and the caller relays it with nat_pump from now on.
int nat_dns_pump(const struct arguments *args, struct nat_table *t, struct nat_entry *e, int epoll_fd) {
    struct nat_dns *d = e->dns;
    const char *why = NULL;
    for (int n = 0; n < DNS_TCP_PUMP_MAX && why == NULL; n++) {
        int more = 0;
        for (int src = 0; src < 2 && why == NULL; src++) {
            if (dns_process(args, t, e, src)) {
                why = "no memory";
                break;
            }
            if (e->eof[src] || dns_whole(&d->in[src]) >= 0)
                continue;
            ssize_t r = dns_read(e, src);
            if (r > 0)
                d->in[src].len += (uint32_t) r;
            else if (r == 0)
                e->eof[src] = 1;
            if (r >= 0 && !d->sure) {
                int dns = dns_probe(e);
                if (dns == 0) {
                    if (dns_unframe(e)) {
                        nat_finish(t, e, 1, epoll_fd, "no memory");
                        return 0;
                    }
                    return 1;
                }
                d->sure = (uint8_t) (dns > 0);
            }
            if (r < 0) {
                if (errno != EAGAIN && errno != EINTR)
                    why = (errno == ENOMEM ? "no memory" : src == NAT_APP ? "app reset" : "server reset");
            } else if (r == 0) {
                // A message cut off by the end of the stream is not complete, so it is not passed on
                if (d->in[src].len > 0)
                    log_android(ANDROID_LOG_DEBUG, "Kernel TCP port %u: %u bytes of a DNS message before the %s's FIN, dropped",
                                e->port, d->in[src].len, src == NAT_APP ? "app" : "server");
                d->in[src].len = 0;
            } else {
                e->time = time(NULL);
                more = 1;
                if (dns_process(args, t, e, src))
                    why = "no memory";
            }
        }
        for (int dst = 0; dst < 2 && why == NULL; dst++)
            if (dns_send(e, dst))
                why = (dst == NAT_APP ? "send to app" : "send to server");
        if (!more)
            break;
    }
    if (why != NULL) {
        nat_finish(t, e, 1, epoll_fd, why);
        return 0;
    }

    // Half-close: the peer's FIN is passed on once every message before it is sent
    for (int src = 0; src < 2; src++) {
        int dst = 1 - src;
        if (e->eof[src] && dns_whole(&d->in[src]) < 0 && nat_dns_waiting(e, dst) == 0 && !e->shut[dst]) {
            shutdown(e->fd[dst], SHUT_WR);
            e->shut[dst] = 1;
        }
    }
    if (e->eof[NAT_APP] && e->eof[NAT_UP] && e->shut[NAT_APP] && e->shut[NAT_UP]) {
        nat_finish(t, e, 0, epoll_fd, "both closed");
        return 0;
    }
    for (int i = 0; i < 2; i++) {
        uint32_t events = EPOLLERR;
        if (!e->eof[i] && dns_whole(&d->in[i]) < 0)
            events |= EPOLLIN;
        if (nat_dns_waiting(e, i) > 0)
            events |= EPOLLOUT;
        if (nat_set_events(t, e, i, events, epoll_fd)) {
            nat_finish(t, e, 1, epoll_fd, "epoll");
            return 0;
        }
    }
    return 0;
}
