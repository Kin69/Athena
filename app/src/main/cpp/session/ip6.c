#include "../protocols/ip6.h"

#include <stddef.h>

#define IP6_EXT_MAX 8 // extension headers of a packet

// Addresses that never leave the device. ::ffff:0:0/96 would become an IPv4 connection that the IPv4 rules never saw
static int ip6_local(const struct in6_addr *a) {
    return (IN6_IS_ADDR_UNSPECIFIED(a) || IN6_IS_ADDR_LOOPBACK(a) || IN6_IS_ADDR_LINKLOCAL(a) || IN6_IS_ADDR_MULTICAST(a) ||
            IN6_IS_ADDR_V4MAPPED(a) || IN6_IS_ADDR_V4COMPAT(a));
}

// The options of a Hop-by-Hop or Destination Options header, from off to end. Padding and unknown options that say so are
// skipped (RFC 8200 4.2). 0 = the packet is discarded.
static int ip6_options(const struct arguments *args, const uint8_t *pkt, size_t length, size_t off, size_t end) {
    while (off < end) {
        uint8_t type = pkt[off];
        if (type == IP6OPT_PAD1) {
            off++;
            continue;
        }
        if (off + 2 > end || off + 2 + pkt[off + 1] > end)
            return 0;
        if (type & 0x80)
            icmp6_error(args, pkt, length, ICMP6_PARAM_PROB, ICMP6_PARAMPROB_OPTION, (uint32_t) off);
        if (type & 0xC0)
            return 0;
        off += 2 + (size_t) pkt[off + 1];
    }
    return 1;
}

// The offset of the Fragment, TCP, UDP or ICMPv6 header behind the extension headers (RFC 8200 4), next is what it is.
// 0 = the packet is discarded. A routing header with segments left would hide the real destination from the rules.
static size_t ip6_skip(const struct arguments *args, const uint8_t *pkt, size_t length, uint8_t *next) {
    size_t off = sizeof(struct ip6_hdr);
    size_t field = offsetof(struct ip6_hdr, ip6_nxt);
    for (int i = 0; i < IP6_EXT_MAX; i++) {
        *next = pkt[field];
        if (*next == IPPROTO_FRAGMENT || *next == IPPROTO_TCP || *next == IPPROTO_UDP || *next == IPPROTO_ICMPV6)
            return off;
        if (*next == IPPROTO_NONE)
            return 0;
        if (*next != IPPROTO_ROUTING && *next != IPPROTO_DSTOPTS && !(*next == IPPROTO_HOPOPTS && i == 0)) {
            icmp6_error(args, pkt, length, ICMP6_PARAM_PROB, ICMP6_PARAMPROB_NEXTHEADER, (uint32_t) field);
            return 0;
        }
        if (off + 8 > length)
            return 0;
        size_t end = off + ((size_t) pkt[off + 1] + 1) * 8;
        if (end > length)
            return 0;
        if (*next != IPPROTO_ROUTING) {
            if (!ip6_options(args, pkt, length, off + 2, end))
                return 0;
        } else if (pkt[off + 3] != 0) {
            icmp6_error(args, pkt, length, ICMP6_PARAM_PROB, ICMP6_PARAMPROB_HEADER, (uint32_t) off + 2);
            return 0;
        }
        field = off;
        off = end;
    }
    return 0;
}

// whole: reassembled, or nothing to reassemble in it anymore
static void ip6_packet(const struct arguments *args, uint8_t *pkt, size_t length, int epoll_fd, int sessions, int maxsessions, int whole) {
    struct ip6_hdr *ip = (struct ip6_hdr *) pkt;
    if (length < sizeof(struct ip6_hdr) || pkt[0] >> 4 != 6 || ntohs(ip->ip6_plen) > length - sizeof(struct ip6_hdr))
        return;
    length = sizeof(struct ip6_hdr) + ntohs(ip->ip6_plen); // the rest is padding
    struct in6_addr src = ip->ip6_src, dst = ip->ip6_dst;
    if (ip6_local(&src) || ip6_local(&dst))
        return;

    struct nat_table *t = args->ctx->nat;
    int full = (sessions >= maxsessions);
    int forward = (t != NULL && __atomic_load_n(&args->ctx->ipv6, __ATOMIC_ACQUIRE));
    if (forward) {
        nat_init6(args, epoll_fd);

        uint8_t next;
        size_t off = ip6_skip(args, pkt, length, &next);
        if (off == 0)
            return;
        // The rules and the relays get the packet without its extension headers
        if (off > sizeof(struct ip6_hdr)) {
            size_t cut = off - sizeof(struct ip6_hdr);
            memmove(pkt + cut, pkt, sizeof(struct ip6_hdr));
            if (t->fragmented6 == pkt)
                t->fragmented6 = pkt + cut;
            pkt += cut;
            length -= cut;
            ip = (struct ip6_hdr *) pkt;
            ip->ip6_nxt = next;
            ip->ip6_plen = htons(length - sizeof(struct ip6_hdr));
        }
    }

    uint8_t *l4 = pkt + sizeof(struct ip6_hdr);
    size_t l4len = length - sizeof(struct ip6_hdr);
    if (ip->ip6_nxt == IPPROTO_FRAGMENT) {
        if (!forward || whole || l4len < sizeof(struct ip6_frag))
            return;
        size_t len = 0;
        uint8_t *buf = nat_reassemble6(args, pkt, length, sizeof(struct ip6_hdr), &len);
        if (buf != NULL) {
            ip6_packet(args, buf, len, epoll_fd, sessions, maxsessions, 1);
            ng_free(buf, __FILE__, __LINE__);
            t->fragmented6 = NULL;
        }
    } else if (ip->ip6_nxt == IPPROTO_TCP && l4len >= sizeof(struct tcphdr)) {
        nat_handle_tcp6(args, pkt, length, l4, epoll_fd, full);
    } else if (ip->ip6_nxt == IPPROTO_UDP && l4len >= sizeof(struct udphdr)) {
        if (forward)
            unat_handle_udp6(args, pkt, length, l4, epoll_fd, full);
        else
            icmp6_error(args, pkt, length, ICMP6_DST_UNREACH, ICMP6_DST_UNREACH_NOPORT, 0);
    } else if (ip->ip6_nxt == IPPROTO_ICMPV6 && l4len >= sizeof(struct icmp6_hdr)) {
        if (forward && !full && l4[0] == ICMP6_ECHO_REQUEST)
            icmp6_handle(args, pkt, length, l4, epoll_fd);
    }
}

void handle_ip6(const struct arguments *args, uint8_t *pkt, size_t length, int epoll_fd, int sessions, int maxsessions) {
    ip6_packet(args, pkt, length, epoll_fd, sessions, maxsessions, 0);
}
