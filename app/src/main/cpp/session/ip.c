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

#include "../protocols/ip6.h"

static uint16_t get_mtu(void) {
    return 10000;
}

uint16_t get_default_mss(int version) {
    if (version == 4)
        return (uint16_t) (get_mtu() - sizeof(struct iphdr) - sizeof(struct tcphdr));
    else
        return (uint16_t) (get_mtu() - sizeof(struct ip6_hdr) - sizeof(struct tcphdr));
}

int check_tun(const struct arguments *args, const struct epoll_event *ev, const int epoll_fd, int sessions, int maxsessions) {
    if (ev->events & EPOLLERR) {
        return -1;
    }

    if (ev->events & EPOLLIN) {
        uint8_t *buffer = ng_malloc(get_mtu(), "tun read");
        ssize_t length = read(args->tun, buffer, get_mtu());

        if (length < 0) {
            ng_free(buffer, __FILE__, __LINE__);
            if (errno == EINTR || errno == EAGAIN)
                return 0;
            else
                return -1;
        } else if (length > 0) {
            handle_ip(args, buffer, (size_t) length, epoll_fd, sessions, maxsessions);
            ng_free(buffer, __FILE__, __LINE__);
        } else {
            ng_free(buffer, __FILE__, __LINE__);
            return -1;
        }
    }

    return 0;
}

void handle_ip(const struct arguments *args, const uint8_t *pkt, const size_t length, const int epoll_fd, int sessions, int maxsessions) {
    uint8_t protocol;
    uint8_t *payload;

    uint8_t version = (*pkt) >> 4;
    if (version == 4) {
        if (length < sizeof(struct iphdr)) {
            return;
        }

        struct iphdr *ip4hdr = (struct iphdr *) pkt;
        protocol = ip4hdr->protocol;

        // IPv4 goes through the kernel TCP NAT and the UDP relay, which handle_events sets up (nat_init)
        if (args->ctx->nat == NULL)
            return;

        // The header is validated (RFC 791 3.1, RFC 1122 3.2.1), fragments are reassembled, then TCP goes to the NAT
        // and UDP to the relay. ICMP continues below, anything else is dropped.
        size_t hl = ip4hdr->ihl * 4;
        if (ip4hdr->ihl < 5 || hl > length || ntohs(ip4hdr->tot_len) != length ||
            calc_checksum(0, (uint8_t *) ip4hdr, hl) != 0xFFFF)
            return;
        uint8_t first = *((uint8_t *) &ip4hdr->saddr);
        if (first >= 224 || first == 0) // multicast, reserved, broadcast or "this network" source (RFC 1122 3.2.1.3)
            return;
        if (ntohs(ip4hdr->frag_off) & (IP_MF | IP_OFFMASK)) {
            size_t whole_len = 0;
            uint8_t *whole = nat_reassemble(args, pkt, length, &whole_len);
            if (whole != NULL) {
                handle_ip(args, whole, whole_len, epoll_fd, sessions, maxsessions);
                ng_free(whole, __FILE__, __LINE__);
            }
            return;
        }
        payload = (uint8_t *) pkt + hl;
        if (protocol == IPPROTO_TCP) {
            nat_handle_tcp(args, (uint8_t *) pkt, length, payload, epoll_fd, sessions >= maxsessions);
            return;
        }
        if (protocol == IPPROTO_UDP) {
            unat_handle_udp(args, (uint8_t *) pkt, length, payload, epoll_fd, sessions >= maxsessions);
            return;
        }
        if (protocol != IPPROTO_ICMP)
            return;
    } else if (version == 6) {
        handle_ip6(args, (uint8_t *) pkt, length, epoll_fd, sessions, maxsessions);
        return;
    } else {
        return;
    }

    // ICMP echo requests are answered from a datagram socket per echo identifier (icmp.c)
    if (length - (payload - pkt) < ICMP_MINLEN || sessions >= maxsessions)
        return;
    if (filter_icmp_packet(args, pkt, length, "TUN_IN"))
        handle_icmp(args, pkt, length, payload, -1, epoll_fd);
}
