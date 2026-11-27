# eBPFbnkm

A lightweight, event-driven network and socket monitor for Linux. The
BCC/eBPF kernel component observes socket creation and closure, `accept` calls,
`read`/`write`/`sendto`/`recvfrom` on known sockets, and DNS queries over UDP
port 53. The terminal UI associates these events with PIDs and process names,
and displays active connections, recent DNS names, traffic counters, and
5-second average rates.

The tool does not poll `/proc`. Process and socket data comes from kernel
tracepoints; payload data is neither stored nor displayed.

## Requirements and startup

Designed for Linux with BCC, Python 3, and an interactive terminal. On
Debian/Ubuntu, install the dependencies, for example, with:

```sh
sudo apt install python3-bpfcc bpfcc-tools linux-headers-$(uname -r)
sudo /usr/bin/python3 ./ebpfmon.py
```

Root privileges or appropriate BPF capabilities are required to load the eBPF
programs. The shell must provide a terminal supported by curses; press `q` to
quit.

## MVP scope and limitations

- Tracks outgoing `connect` connections and incoming `accept` sockets
  (IPv4/IPv6) until an observed `close`. Sockets that were already open when
  the program started are not reconstructed.
- Traffic counters cover `read`/`write` and `sendto`/`recvfrom` on tracked
  socket FDs. Other I/O paths such as `sendmsg`, `splice`, and `io_uring` are
  not currently covered.
- Duplicated or inherited file descriptors and implicit closes on process exit
  are not fully tracked; socket entries may therefore be missing or stale.
- DNS names are read from UDP `sendto` calls to port 53. DNS over TCP, DoT/DoH,
  and queries without a visible `sendto` destination are not decoded.
- Displayed byte counts are payload lengths reported by syscalls; they do not
  measure actual interface or wire bytes.

## Tests

```sh
python3 -m unittest discover -s tests
```
### ts readme is ai generated bc I hate to write readme's
