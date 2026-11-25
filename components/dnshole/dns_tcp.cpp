#include "dns_tcp.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#ifdef ESP_PLATFORM
#include "lwip/sockets.h"
#include "lwip/inet.h"
#include "esphome/core/log.h"
#else
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#endif

namespace esphome { namespace DNShole {
namespace {
constexpr int64_t DEADLINE_MS = 3000;
int64_t now_ms() {
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
  return int64_t(ts.tv_sec) * 1000 + ts.tv_nsec / 1000000;
}
bool nonblocking(int fd) { return fcntl(fd, F_SETFL, O_NONBLOCK) == 0; }
bool ready(int fd, bool write, int64_t deadline) {
  for (;;) {
    int64_t now = now_ms();
    if (now < 0 || now >= deadline) return false;
    int64_t remaining = deadline - now;
    timeval tv{static_cast<long>(remaining / 1000), static_cast<long>((remaining % 1000) * 1000)};
    fd_set fds; FD_ZERO(&fds); FD_SET(fd, &fds);
    int n = select(fd + 1, write ? nullptr : &fds, write ? &fds : nullptr, nullptr, &tv);
    if (n > 0) return true;
    if (n == 0 || errno != EINTR) return false;
  }
}
bool transfer(int fd, uint8_t *data, size_t size, bool write, int64_t deadline) {
  while (size) {
    if (!ready(fd, write, deadline)) return false;
#if defined(MSG_NOSIGNAL) && !defined(ESP_PLATFORM)
    constexpr int send_flags = MSG_NOSIGNAL;
#else
    constexpr int send_flags = 0;
#endif
    int n = write ? send(fd, data, size, send_flags) : recv(fd, data, size, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) continue;
    if (n <= 0) return false;
    data += n; size -= static_cast<size_t>(n);
  }
  return true;
}
bool send_frame(int fd, uint8_t *data, size_t size, int64_t deadline) {
  uint8_t header[2] = {uint8_t(size >> 8), uint8_t(size)};
  return transfer(fd, header, 2, true, deadline) && transfer(fd, data, size, true, deadline);
}
bool read_frame(int fd, uint8_t *data, size_t capacity, size_t &size, int64_t deadline) {
  uint8_t header[2];
  if (!transfer(fd, header, 2, false, deadline)) return false;
  size = size_t(header[0]) * 256 + header[1];
  return size >= 12 && size <= capacity && transfer(fd, data, size, false, deadline);
}
bool upstream_query(uint32_t address, uint16_t port, const DnsQuery &parsed,
                    uint8_t *query, size_t query_len, uint8_t *response, size_t &response_len) {
  int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (fd < 0) return false;
  int64_t now = now_ms();
  int64_t deadline = now + DEADLINE_MS;
  bool ok = now >= 0 && nonblocking(fd);
  sockaddr_in remote{}; remote.sin_family = AF_INET; remote.sin_port = htons(port); remote.sin_addr.s_addr = htonl(address);
  if (ok && connect(fd, reinterpret_cast<sockaddr *>(&remote), sizeof(remote)) < 0) {
    if (errno != EINPROGRESS || !ready(fd, true, deadline)) ok = false;
    else {
      int error = 0; socklen_t length = sizeof(error);
      ok = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &length) == 0 && error == 0;
    }
  }
#ifdef ESP_PLATFORM
  if (!ok) ESP_LOGW("dnshole_tcp", "Upstream connection failed or timed out (errno %d)", errno);
#endif
  if (ok) {
    bool sent = send_frame(fd, query, query_len, deadline);
    bool received = sent && read_frame(fd, response, MAX_TCP_DNS_RESPONSE, response_len, deadline);
    ok = received && matches_response(response, response_len, query, parsed, MAX_TCP_DNS_RESPONSE) &&
         !(response[2] & 0x02);
#ifdef ESP_PLATFORM
    if (!ok) ESP_LOGW("dnshole_tcp", "Upstream TCP response failed (sent=%d received=%d errno=%d)", sent, received, errno);
#endif
  }
  close(fd);
  return ok;
}
}  // namespace

void serve_tcp_client(int client, const uint32_t *upstreams, size_t count, uint16_t upstream_port,
                      uint8_t *query, uint8_t *response, TcpQueryHandler handler, void *context, const TcpCacheHooks *cache) {
  if (!nonblocking(client)) return;
  for (unsigned i = 0; i < MAX_TCP_QUERIES; ++i) {
    int64_t now = now_ms();
    if (now < 0) return;
    size_t query_len = 0;
    if (!read_frame(client, query, MAX_DNS_PACKET, query_len, now + DEADLINE_MS)) return;
    DnsQuery parsed;
    TcpAction action = handler(context, query, query_len, parsed);
    if (action == TcpAction::DROP) return;
    uint8_t *answer = query;
    size_t answer_len = query_len;
    if (action == TcpAction::FORWARD) {
      bool ok = cache && cache->lookup(context, query, query_len, parsed, response, answer_len);
      bool hit = ok;
      for (size_t j = 0; j < count && !ok; ++j)
        ok = upstream_query(upstreams[j], upstream_port, parsed, query, query_len, response, answer_len);
      if (ok && !hit && cache) cache->insert(context, query, query_len, parsed, response, answer_len);
      if (ok) answer = response;
      else answer_len = local_response(query, parsed, 2);
    }
    now = now_ms();
    if (now < 0 || !send_frame(client, answer, answer_len, now + DEADLINE_MS)) return;
  }
}
}}  // namespace esphome::DNShole
