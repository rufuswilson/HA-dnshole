#include "../components/dnshole/udp_wait.h"
#include <cassert>
#include <chrono>
#include <cstdio>

#if defined(_WIN32)
using Socket = SOCKET;
static void close_socket(Socket socket) { closesocket(socket); }
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
using Socket = int;
static void close_socket(Socket socket) { close(socket); }
#endif

using esphome::DNShole::wait_for_udp;

static Socket bind_udp(sockaddr_in &address) {
  Socket fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
#if defined(_WIN32)
  assert(fd != INVALID_SOCKET);
#else
  assert(fd >= 0);
#endif
  address = {};
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  assert(bind(fd, reinterpret_cast<sockaddr *>(&address), sizeof(address)) == 0);
#if defined(_WIN32)
  int len = sizeof(address);
#else
  socklen_t len = sizeof(address);
#endif
  assert(getsockname(fd, reinterpret_cast<sockaddr *>(&address), &len) == 0);
  return fd;
}

static void send_byte(Socket sender, const sockaddr_in &address) {
  const char byte = 'x';
  assert(sendto(sender, &byte, 1, 0, reinterpret_cast<const sockaddr *>(&address), sizeof(address)) == 1);
}

int main() {
#if defined(_WIN32)
  WSADATA data;
  assert(WSAStartup(MAKEWORD(2, 2), &data) == 0);
#endif
  sockaddr_in listener_address{}, upstream_address{}, sender_address{};
  Socket listener = bind_udp(listener_address);
  Socket upstream = bind_udp(upstream_address);
  Socket sender = bind_udp(sender_address);
  Socket upstreams[] = {upstream};

  auto start = std::chrono::steady_clock::now();
  assert(wait_for_udp(listener, upstreams, 1, 25) == 0);
  auto elapsed = std::chrono::steady_clock::now() - start;
  assert(elapsed >= std::chrono::milliseconds(15));

  send_byte(sender, upstream_address);
  // An inactive upstream is deliberately omitted from the set.
  assert(wait_for_udp(listener, upstreams, 0, 10) == 0);
  assert(wait_for_udp(listener, upstreams, 1, 1000) > 0);
  char byte;
  assert(recv(upstream, &byte, 1, 0) == 1);

  send_byte(sender, listener_address);
  assert(wait_for_udp(listener, upstreams, 1, 1000) > 0);
  assert(recv(listener, &byte, 1, 0) == 1);
  assert(wait_for_udp(listener, upstreams, 1, 10) == 0);

  // A queued burst must stay readable without waiting for a polling interval.
  for (int i = 0; i < 32; ++i) send_byte(sender, listener_address);
  for (int i = 0; i < 32; ++i) {
    assert(wait_for_udp(listener, upstreams, 1, 0) > 0);
    assert(recv(listener, &byte, 1, 0) == 1);
  }
  assert(wait_for_udp(listener, upstreams, 1, 0) == 0);

  close_socket(sender); close_socket(upstream); close_socket(listener);
#if defined(_WIN32)
  WSACleanup();
#endif
  std::puts("UDP wait tests passed");
}
