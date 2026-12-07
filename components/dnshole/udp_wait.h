#pragma once

#include <cstddef>

#if defined(_WIN32)
#include <winsock2.h>
#elif defined(ESP_PLATFORM)
#include "lwip/sockets.h"
#else
#include <sys/select.h>
#endif

namespace esphome { namespace DNShole {

// Wait for the listener or any currently active upstream socket. The caller
// retains ownership of every descriptor and handles timeouts and socket errors.
template<typename Socket>
int wait_for_udp(Socket listener, const Socket *upstreams, size_t count, long timeout_ms) {
  fd_set readers;
  FD_ZERO(&readers);
  FD_SET(listener, &readers);
  Socket highest = listener;
  for (size_t i = 0; i < count; ++i) {
    FD_SET(upstreams[i], &readers);
    if (upstreams[i] > highest) highest = upstreams[i];
  }
  timeval timeout{};
  timeout.tv_sec = timeout_ms / 1000;
  timeout.tv_usec = (timeout_ms % 1000) * 1000;
#if defined(_WIN32)
  (void) highest;
  return select(0, &readers, nullptr, nullptr, &timeout);
#else
  return select(highest + 1, &readers, nullptr, nullptr, &timeout);
#endif
}
} }
