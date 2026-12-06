#include "ip6.h"

void icmp6_handle(const struct arguments *args, uint8_t *pkt, size_t length, uint8_t *l4, int epoll_fd) {
}

void icmp6_error(const struct arguments *args, const uint8_t *pkt, size_t length, uint8_t type, uint8_t code, uint32_t data) {
}
