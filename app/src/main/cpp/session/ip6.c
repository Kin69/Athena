#include "../protocols/ip6.h"

// Addresses that never leave the device. ::ffff:0:0/96 would become an IPv4 connection that the IPv4 rules never saw
static int ip6_local(const struct in6_addr *a) {
    return (IN6_IS_ADDR_UNSPECIFIED(a) || IN6_IS_ADDR_LOOPBACK(a) || IN6_IS_ADDR_LINKLOCAL(a) || IN6_IS_ADDR_MULTICAST(a) ||
            IN6_IS_ADDR_V4MAPPED(a) || IN6_IS_ADDR_V4COMPAT(a));
}

void handle_ip6(const struct arguments *args, uint8_t *pkt, size_t length, int epoll_fd, int sessions, int maxsessions) {
    const struct ip6_hdr *ip = (const struct ip6_hdr *) pkt;
    if (length < sizeof(struct ip6_hdr) || pkt[0] >> 4 != 6 || ntohs(ip->ip6_plen) > length - sizeof(struct ip6_hdr))
        return;
    length = sizeof(struct ip6_hdr) + ntohs(ip->ip6_plen); // the rest is padding
    struct in6_addr src = ip->ip6_src, dst = ip->ip6_dst;
    if (ip6_local(&src) || ip6_local(&dst))
        return;

    uint8_t *l4 = pkt + sizeof(struct ip6_hdr);
    size_t l4len = length - sizeof(struct ip6_hdr);
    int full = (sessions >= maxsessions);
    int forward = (args->ctx->nat != NULL && __atomic_load_n(&args->ctx->ipv6, __ATOMIC_ACQUIRE));
    if (forward)
        nat_init6(args, epoll_fd);

    // Any other extension header is dropped: a routing header hides the real destination from the rules
    if (ip->ip6_nxt == IPPROTO_FRAGMENT) {
        if (!forward || l4len < sizeof(struct ip6_frag))
            return;
        size_t whole_len = 0;
        uint8_t *whole = nat_reassemble6(args, pkt, length, sizeof(struct ip6_hdr), &whole_len);
        if (whole != NULL) {
            if (((struct ip6_hdr *) whole)->ip6_nxt != IPPROTO_FRAGMENT)
                handle_ip6(args, whole, whole_len, epoll_fd, sessions, maxsessions);
            ng_free(whole, __FILE__, __LINE__);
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

// Stubs, replaced in udp_nat.c
void unat_handle_udp6(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd, int full) {
}

uint8_t *nat_reassemble6(const struct arguments *args, const uint8_t *pkt, size_t length, size_t frag, size_t *outlen) {
    return NULL;
}
