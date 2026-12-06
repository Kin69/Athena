#include "ip6.h"

#define ICMP6_ERROR_MAX 1280 // bytes, an error and what it quotes fit the minimum MTU (RFC 4443 2.4)
#define ICMP6_ERROR_BURST 50 // errors at once, then one every ICMP6_ERROR_MS (RFC 4443 2.4)
#define ICMP6_ERROR_MS 10

static int icmp6_forwardable(struct in6_addr addr) {
    return !(IN6_IS_ADDR_MULTICAST(&addr) || IN6_IS_ADDR_LINKLOCAL(&addr) || IN6_IS_ADDR_UNSPECIFIED(&addr) ||
             IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_V4MAPPED(&addr));
}

// Event thread only: an ICMPv6 message from an app. Echo requests are answered from a datagram socket (icmp.c),
// everything else stays here: router and neighbour discovery, MLD and errors are the link's business, not the server's.
void icmp6_handle(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd) {
    const struct ip6_hdr *ip = (const struct ip6_hdr *) pkt;
    const struct icmp6_hdr *icmp = (const struct icmp6_hdr *) l4;
    size_t len = length - (l4 - pkt);
    if (len < sizeof(struct icmp6_hdr) || icmp->icmp6_type != ICMP6_ECHO_REQUEST || icmp->icmp6_code != 0 || !icmp6_forwardable(ip->ip6_dst))
        return;
    if (calc_checksum(unat_pseudo6(ip->ip6_src, ip->ip6_dst, IPPROTO_ICMPV6, len), l4, len) != 0xFFFF)
        return;
    if (filter_icmp_packet(args, pkt, length, "TUN_IN"))
        handle_icmp(args, pkt, length, l4, -1, epoll_fd);
}

// RFC 4443 2.4: no error about an error or a redirect, to or about a multicast address, or to no address
static int icmp6_answerable(const uint8_t *pkt, size_t length) {
    const struct ip6_hdr *ip = (const struct ip6_hdr *) pkt;
    if (length < sizeof(struct ip6_hdr))
        return 0;
    struct in6_addr src = ip->ip6_src, dst = ip->ip6_dst;
    if (IN6_IS_ADDR_MULTICAST(&dst) || IN6_IS_ADDR_MULTICAST(&src) || IN6_IS_ADDR_UNSPECIFIED(&src))
        return 0;
    uint8_t next = ip->ip6_nxt;
    size_t off = sizeof(struct ip6_hdr);
    while (next == IPPROTO_HOPOPTS || next == IPPROTO_ROUTING || next == IPPROTO_FRAGMENT || next == IPPROTO_DSTOPTS) {
        if (off + 8 > length)
            return 0;
        // Not the first fragment: what it belongs to is unknown unless the header says so
        if (next == IPPROTO_FRAGMENT && (((pkt[off + 2] << 8) | pkt[off + 3]) & 0xFFF8))
            return pkt[off] == IPPROTO_UDP || pkt[off] == IPPROTO_TCP;
        size_t size = (next == IPPROTO_FRAGMENT ? 8 : ((size_t) pkt[off + 1] + 1) * 8);
        next = pkt[off];
        off += size;
    }
    return next != IPPROTO_ICMPV6 || (off < length && (pkt[off] & ICMP6_INFOMSG_MASK) && pkt[off] != ND_REDIRECT);
}

static int icmp6_error_due(void) {
    static long long full_at = 0; // get_ms() when the whole burst is available again
    long long now = get_ms();
    if (full_at < now)
        full_at = now;
    if (full_at - now > (ICMP6_ERROR_BURST - 1) * ICMP6_ERROR_MS)
        return 0;
    full_at += ICMP6_ERROR_MS;
    return 1;
}

void icmp6_error_from(const struct arguments *args, struct in6_addr from, const uint8_t *pkt, size_t length, uint8_t type, uint8_t code, uint32_t data) {
    if (!icmp6_answerable(pkt, length) || !icmp6_error_due())
        return;
    const struct ip6_hdr *ip = (const struct ip6_hdr *) pkt;
    uint32_t error[(ICMP6_ERROR_MAX - sizeof(struct ip6_hdr)) / 4];
    struct icmp6_hdr *icmp = (struct icmp6_hdr *) error;
    size_t quoted = sizeof(error) - sizeof(struct icmp6_hdr);
    if (length < quoted)
        quoted = length;
    size_t len = sizeof(struct icmp6_hdr) + quoted;
    icmp->icmp6_type = type;
    icmp->icmp6_code = code;
    icmp->icmp6_cksum = 0;
    icmp->icmp6_dataun.icmp6_un_data32[0] = htonl(data);
    memcpy(icmp + 1, pkt, quoted);
    icmp->icmp6_cksum = ~calc_checksum(unat_pseudo6(from, ip->ip6_src, IPPROTO_ICMPV6, len), (uint8_t *) error, len);
    unat_write6(args, from, ip->ip6_src, IPPROTO_ICMPV6, (uint8_t *) error, len);
}

void icmp6_error(const struct arguments *args, const uint8_t *pkt, size_t length, uint8_t type, uint8_t code, uint32_t data) {
    if (length >= sizeof(struct ip6_hdr))
        icmp6_error_from(args, ((const struct ip6_hdr *) pkt)->ip6_dst, pkt, length, type, code, data);
}
