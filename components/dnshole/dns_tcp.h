#pragma once
#include "core.h"

namespace esphome { namespace DNShole {
constexpr size_t MAX_TCP_DNS_RESPONSE = 16384;
constexpr unsigned MAX_TCP_QUERIES = 16;

enum class TcpAction { DROP, RESPOND, FORWARD };
using TcpQueryHandler = TcpAction (*)(void *, uint8_t *, size_t &, DnsQuery &);

struct TcpCacheHooks {
  bool (*lookup)(void *, const uint8_t *, size_t, const DnsQuery &, uint8_t *, size_t &);
  void (*insert)(void *, const uint8_t *, size_t, const DnsQuery &, const uint8_t *, size_t);
};

// Upstream IPv4 addresses use host byte order. Buffers belong to the caller.
void serve_tcp_client(int client, const uint32_t *upstreams, size_t count, uint16_t upstream_port,
                      uint8_t *query, uint8_t *response, TcpQueryHandler handler, void *context, const TcpCacheHooks *cache = nullptr);
}}  // namespace esphome::DNShole
