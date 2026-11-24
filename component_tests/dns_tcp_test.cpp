#include "../components/esp_hole/dns_tcp.h"
#include <arpa/inet.h>
#include <cassert>
#include <cstring>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>
using namespace esphome::esp_hole;

static const uint8_t query[] = {0x12,0x34,1,0,0,1,0,0,0,0,0,0,7,'e','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
static bool exact(int fd, void *data, size_t size, bool write) {
  auto *p = static_cast<uint8_t *>(data);
  while (size) {
    int n = write ? send(fd, p, size, 0) : recv(fd, p, size, 0);
    if (n <= 0) return false;
    p += n; size -= n;
  }
  return true;
}
static TcpAction handler(void *, uint8_t *data, size_t &length, DnsQuery &parsed) {
  char domain[254];
  if (!parse_query(data, length, domain, sizeof(domain), parsed)) return TcpAction::DROP;
  if (data[1] == 0x35) { length = local_response(data, parsed, 3); return TcpAction::RESPOND; }
  return TcpAction::FORWARD;
}
static int listener(uint16_t &port) {
  int fd = socket(AF_INET, SOCK_STREAM, 0); assert(fd >= 0);
  sockaddr_in addr{}; addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0);
  socklen_t size = sizeof(addr); assert(getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &size) == 0);
  port = ntohs(addr.sin_port); assert(listen(fd, 2) == 0); return fd;
}
static void send_query(int fd, const uint8_t *data, size_t size) {
  uint8_t header[] = {uint8_t(size >> 8), uint8_t(size)};
  // Split the prefix and payload to exercise stream framing.
  assert(exact(fd, header, 1, true)); assert(exact(fd, header + 1, 1, true));
  assert(exact(fd, const_cast<uint8_t *>(data), 3, true));
  assert(exact(fd, const_cast<uint8_t *>(data + 3), size - 3, true));
}
static std::vector<uint8_t> receive(int fd) {
  uint8_t h[2]; assert(exact(fd, h, 2, false));
  std::vector<uint8_t> data(size_t(h[0]) * 256 + h[1]);
  assert(exact(fd, data.data(), data.size(), false)); return data;
}
int main() {
  // The UDP response is valid but truncated; a client must retry over TCP.
  char domain[254]; DnsQuery parsed;
  assert(parse_query(query, sizeof(query), domain, sizeof(domain), parsed));
  std::vector<uint8_t> truncated(query, query + sizeof(query)); truncated[2] = 0x83; truncated[3] = 0x80;
  assert(matches_response(truncated.data(), truncated.size(), query, parsed));
  assert(truncated[2] & 0x02);

  uint16_t port; int upstream = listener(port);
  int udp = socket(AF_INET, SOCK_DGRAM, 0); assert(udp >= 0);
  sockaddr_in udp_addr{}; udp_addr.sin_family = AF_INET; udp_addr.sin_port = htons(port);
  udp_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(bind(udp, reinterpret_cast<sockaddr *>(&udp_addr), sizeof(udp_addr)) == 0);
  std::thread udp_resolver([&] {
    uint8_t request[512]; sockaddr_in peer{}; socklen_t peer_len = sizeof(peer);
    int n = recvfrom(udp, request, sizeof(request), 0, reinterpret_cast<sockaddr *>(&peer), &peer_len);
    assert(n == sizeof(query) && !memcmp(request, query, sizeof(query)));
    assert(sendto(udp, truncated.data(), truncated.size(), 0,
                  reinterpret_cast<sockaddr *>(&peer), peer_len) == int(truncated.size()));
    close(udp);
  });
  int udp_client = socket(AF_INET, SOCK_DGRAM, 0); assert(udp_client >= 0);
  assert(connect(udp_client, reinterpret_cast<sockaddr *>(&udp_addr), sizeof(udp_addr)) == 0);
  assert(send(udp_client, query, sizeof(query), 0) == sizeof(query));
  uint8_t udp_reply[512]; int udp_length = recv(udp_client, udp_reply, sizeof(udp_reply), 0);
  assert(udp_length > 0 && matches_response(udp_reply, udp_length, query, parsed) && (udp_reply[2] & 2));
  close(udp_client); udp_resolver.join();
  std::thread resolver([&] {
    int fd = accept(upstream, nullptr, nullptr); assert(fd >= 0);
    auto request = receive(fd); assert(request.size() == sizeof(query));
    assert(!memcmp(request.data(), query, sizeof(query)));
    // A full TCP response larger than the client's 512-byte UDP limit.
    request[2] = 0x81; request[3] = 0x80; request[7] = 50;
    const uint8_t answer[] = {0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1};
    for (unsigned i = 0; i < 50; ++i) request.insert(request.end(), answer, answer + sizeof(answer));
    send_query(fd, request.data(), request.size());
    close(fd); close(upstream);
  });
  int pair[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  uint32_t addr = htonl(INADDR_LOOPBACK);
  uint8_t qbuf[MAX_DNS_PACKET], rbuf[MAX_TCP_DNS_RESPONSE];
  std::thread server([&] { serve_tcp_client(pair[1], &addr, 1, port, qbuf, rbuf, handler, nullptr); close(pair[1]); });
  send_query(pair[0], query, sizeof(query));
  auto response = receive(pair[0]);
  assert(response.size() == sizeof(query) + 800 && !(response[2] & 0x02));
  assert(matches_response(response.data(), response.size(), query, parsed, MAX_TCP_DNS_RESPONSE));
  // Reuse the same connection for a locally blocked query.
  std::vector<uint8_t> blocked(query, query + sizeof(query)); blocked[1] = 0x35;
  send_query(pair[0], blocked.data(), blocked.size());
  response = receive(pair[0]); assert(response[1] == 0x35 && (response[3] & 15) == 3);
  // An oversized frame must close the connection without processing it.
  uint8_t bad[] = {0xff, 0xff}; assert(exact(pair[0], bad, sizeof(bad), true));
  uint8_t b; assert(recv(pair[0], &b, 1, 0) == 0);
  close(pair[0]); server.join(); resolver.join();

  // Ignore a truncated TCP answer and retry the next resolver.
  upstream = listener(port);
  std::thread retry_resolver([&] {
    for (int attempt = 0; attempt < 2; ++attempt) {
      int fd = accept(upstream, nullptr, nullptr); assert(fd >= 0);
      auto request = receive(fd);
      request[2] = attempt == 0 ? 0x83 : 0x81; request[3] = 0x80;
      send_query(fd, request.data(), request.size());
      close(fd);
    }
    close(upstream);
  });
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  uint32_t addresses[] = {addr, addr};
  std::thread retry([&] { serve_tcp_client(pair[1], addresses, 2, port, qbuf, rbuf, handler, nullptr); close(pair[1]); });
  send_query(pair[0], query, sizeof(query)); response = receive(pair[0]);
  assert((response[3] & 15) == 0 && !(response[2] & 2));
  close(pair[0]); retry.join(); retry_resolver.join();

  // A refused upstream produces SERVFAIL over TCP.
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
  std::thread failed([&] { serve_tcp_client(pair[1], &addr, 1, port, qbuf, rbuf, handler, nullptr); close(pair[1]); });
  send_query(pair[0], query, sizeof(query)); response = receive(pair[0]);
  assert((response[3] & 15) == 2); close(pair[0]); failed.join();
}
