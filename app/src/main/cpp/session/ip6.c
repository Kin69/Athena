#include "../protocols/ip6.h"

void handle_ip6(const struct arguments *args, uint8_t *pkt, size_t length, int epoll_fd, int sessions, int maxsessions) {
}

// Stubs, replaced in tcp_nat.c and udp_nat.c
void nat_handle_tcp6(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd, int full) {
}

void unat_handle_udp6(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd, int full) {
}

uint8_t *nat_reassemble6(const struct arguments *args, const uint8_t *pkt, size_t length, size_t frag, size_t *outlen) {
    return NULL;
}
