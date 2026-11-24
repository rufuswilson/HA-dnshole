#pragma once
#include "core.h"

namespace esphome { namespace esp_hole {
constexpr size_t MAX_TCP_DNS_RESPONSE = 16384;
constexpr unsigned MAX_TCP_QUERIES = 16;

enum class TcpAction { DROP, RESPOND, FORWARD };
using TcpQueryHandler = TcpAction (*)(void *, uint8_t *, size_t &, DnsQuery &);

// client and upstream addresses use network byte order. Buffers belong to the caller.
void serve_tcp_client(int client, const uint32_t *upstreams, size_t count, uint16_t upstream_port,
                      uint8_t *query, uint8_t *response, TcpQueryHandler handler, void *context);
}}  // namespace esphome::esp_hole
