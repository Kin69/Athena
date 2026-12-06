#ifndef ATHENA_IP6_H
#define ATHENA_IP6_H

#include "../athena.h"

// IPv6 into the tun. pkt is always a whole, validated packet and l4 points at its TCP, UDP or ICMPv6 header inside it.

// session/ip6.c: validates the packet, reassembles fragments and hands it on, or refuses it while ctx->ipv6 is 0
void handle_ip6(const struct arguments *args, uint8_t *pkt, size_t length, int epoll_fd, int sessions, int maxsessions);

// protocols/tcp_nat.c
void nat_handle_tcp6(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd, int full);

// protocols/udp_nat.c. nat_reassemble6: frag is the offset of the fragment header; returns a whole packet (ng_free it) or NULL
void unat_handle_udp6(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd, int full);
uint8_t *nat_reassemble6(const struct arguments *args, const uint8_t *pkt, size_t length, size_t frag, size_t *outlen);

// protocols/udp_nat.c: the sum of the pseudo header, for calc_checksum's start, and an IPv6 packet to the app
uint16_t unat_pseudo6(struct in6_addr saddr, struct in6_addr daddr, uint8_t proto, size_t len);
void unat_write6(const struct arguments *args, struct in6_addr saddr, struct in6_addr daddr, uint8_t proto, const uint8_t *l4, size_t l4len);

// protocols/icmp6.c. icmp6_error answers pkt (from the app) with an ICMPv6 error to the tun; data is the MTU of a Packet Too Big.
// It comes from pkt's destination, icmp6_error_from's from from.
void icmp6_handle(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd);
void icmp6_error(const struct arguments *args, const uint8_t *pkt, size_t length, uint8_t type, uint8_t code, uint32_t data);
void icmp6_error_from(const struct arguments *args, struct in6_addr from, const uint8_t *pkt, size_t length, uint8_t type, uint8_t code, uint32_t data);

#endif
