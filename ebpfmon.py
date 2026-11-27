#!/usr/bin/env python3
"""Event-driven process/socket monitor backed by BCC tracepoints."""

import curses
import ctypes
import ipaddress
import socket
import time
from collections import defaultdict, deque
from dataclasses import dataclass


BPF_PROGRAM = r"""
#include <uapi/linux/ptrace.h>
#include <linux/in.h>
#include <linux/in6.h>

#if __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
#define network_to_host16(value) __builtin_bswap16(value)
#else
#define network_to_host16(value) (value)
#endif

#define EVENT_OPEN 1
#define EVENT_CLOSE 2
#define EVENT_DNS 3
#define EVENT_TRAFFIC 4
#define EVENT_ACCEPT 5

struct event_t {
    u32 type;
    u32 pid;
    s32 fd;
    s32 family;
    u16 port;
    u16 pad;
    u64 bytes;
    char comm[16];
    unsigned char addr[16];
    unsigned char payload[128];
};

struct socket_key {
    u32 pid;
    s32 fd;
};

struct socket_info {
    s32 family;
    u16 port;
    unsigned char addr[16];
};

struct io_info {
    s32 fd;
};

struct pending_connect_info {
    s32 fd;
    struct socket_info socket;
};

struct pending_accept_info {
    u64 addr;
};

BPF_HASH(sockets, struct socket_key, struct socket_info);
BPF_HASH(pending_connect, u64, struct pending_connect_info);
BPF_HASH(pending_accept, u64, struct pending_accept_info);
BPF_HASH(pending_io, u64, struct io_info);
BPF_PERF_OUTPUT(events);

static inline void read_sockaddr(u64 address, struct socket_info *info)
{
    u16 family = 0;
    if (!address || bpf_probe_read_user(&family, sizeof(family),
                                        (void *)address))
        return;

    info->family = family;
    if (family == AF_INET) {
        struct sockaddr_in sa = {};
        if (!bpf_probe_read_user(&sa, sizeof(sa), (void *)address)) {
            info->port = network_to_host16(sa.sin_port);
            __builtin_memcpy(info->addr, &sa.sin_addr.s_addr, 4);
        }
    } else if (family == AF_INET6) {
        struct sockaddr_in6 sa6 = {};
        if (!bpf_probe_read_user(&sa6, sizeof(sa6), (void *)address)) {
            info->port = network_to_host16(sa6.sin6_port);
            __builtin_memcpy(info->addr, &sa6.sin6_addr, 16);
        }
    }
}

static inline void emit_socket(void *ctx, u32 type, u32 pid, s32 fd,
                               struct socket_info *info)
{
    struct event_t event = {};
    event.type = type;
    event.pid = pid;
    event.fd = fd;
    event.family = info->family;
    event.port = info->port;
    __builtin_memcpy(event.addr, info->addr, sizeof(event.addr));
    bpf_get_current_comm(&event.comm, sizeof(event.comm));
    events.perf_submit(ctx, &event, sizeof(event));
}

static inline void begin_io(u64 id, s32 fd)
{
    struct io_info info = {.fd = fd};
    pending_io.update(&id, &info);
}

static inline int finish_io(void *ctx, u64 id, s64 result, int sent)
{
    struct io_info *io = pending_io.lookup(&id);
    if (!io)
        return 0;

    struct socket_key key = {
        .pid = id >> 32,
        .fd = io->fd,
    };
    struct socket_info *sock = sockets.lookup(&key);
    if (sock && result > 0) {
        struct event_t event = {};
        event.type = EVENT_TRAFFIC;
        event.pid = key.pid;
        event.fd = key.fd;
        event.family = sock->family;
        event.port = sock->port;
        event.bytes = result;
        __builtin_memcpy(event.addr, sock->addr, sizeof(event.addr));
        bpf_get_current_comm(&event.comm, sizeof(event.comm));
        /* sent is encoded in the high bit of type for traffic events. */
        if (sent)
            event.type |= 0x80000000;
        events.perf_submit(ctx, &event, sizeof(event));
    }
    pending_io.delete(&id);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_connect)
{
    u64 id = bpf_get_current_pid_tgid();
    struct pending_connect_info info = {.fd = args->args[0]};
    read_sockaddr(args->args[1], &info.socket);
    pending_connect.update(&id, &info);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_connect)
{
    u64 id = bpf_get_current_pid_tgid();
    struct pending_connect_info *pending = pending_connect.lookup(&id);
    if (pending && (args->ret == 0 || args->ret == -115)) {
        struct socket_key key = {.pid = id >> 32, .fd = pending->fd};
        sockets.update(&key, &pending->socket);
        emit_socket(args, EVENT_OPEN, key.pid, key.fd, &pending->socket);
    }
    pending_connect.delete(&id);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_close)
{
    u32 pid = bpf_get_current_pid_tgid() >> 32;
    struct socket_key key = {.pid = pid, .fd = (s32)args->args[0]};
    struct socket_info *info = sockets.lookup(&key);
    if (info) {
        emit_socket(args, EVENT_CLOSE, pid, key.fd, info);
        sockets.delete(&key);
    }
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_accept)
{
    u64 id = bpf_get_current_pid_tgid();
    struct pending_accept_info info = {.addr = args->args[1]};
    pending_accept.update(&id, &info);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_accept)
{
    u64 id = bpf_get_current_pid_tgid();
    struct pending_accept_info *pending = pending_accept.lookup(&id);
    if (pending && args->ret >= 0) {
        struct socket_info info = {};
        read_sockaddr(pending->addr, &info);
        struct socket_key key = {.pid = id >> 32, .fd = args->ret};
        sockets.update(&key, &info);
        emit_socket(args, EVENT_ACCEPT, key.pid, key.fd, &info);
    }
    pending_accept.delete(&id);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_accept4)
{
    u64 id = bpf_get_current_pid_tgid();
    struct pending_accept_info info = {.addr = args->args[1]};
    pending_accept.update(&id, &info);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_exit_accept4)
{
    u64 id = bpf_get_current_pid_tgid();
    struct pending_accept_info *pending = pending_accept.lookup(&id);
    if (pending && args->ret >= 0) {
        struct socket_info info = {};
        read_sockaddr(pending->addr, &info);
        struct socket_key key = {.pid = id >> 32, .fd = args->ret};
        sockets.update(&key, &info);
        emit_socket(args, EVENT_ACCEPT, key.pid, key.fd, &info);
    }
    pending_accept.delete(&id);
    return 0;
}

TRACEPOINT_PROBE(syscalls, sys_enter_write)
{
    begin_io(bpf_get_current_pid_tgid(), args->args[0]);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_write)
{
    return finish_io(args, bpf_get_current_pid_tgid(), args->ret, 1);
}
TRACEPOINT_PROBE(syscalls, sys_enter_sendto)
{
    u64 id = bpf_get_current_pid_tgid();
    begin_io(id, args->args[0]);
    u64 address = args->args[4];
    if (address) {
        struct socket_info destination = {};
        read_sockaddr(address, &destination);
        if (destination.port == 53) {
            struct event_t event = {};
            event.type = EVENT_DNS;
            event.pid = id >> 32;
            event.fd = args->args[0];
            event.family = destination.family;
            event.port = destination.port;
            __builtin_memcpy(event.addr, destination.addr, sizeof(event.addr));
            bpf_get_current_comm(&event.comm, sizeof(event.comm));
            u64 length = args->args[2];
            if (length > sizeof(event.payload))
                length = sizeof(event.payload);
            if (length)
                bpf_probe_read_user(event.payload, length, (void *)args->args[1]);
            events.perf_submit(args, &event, sizeof(event));
        }
    }
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_sendto)
{
    return finish_io(args, bpf_get_current_pid_tgid(), args->ret, 1);
}
TRACEPOINT_PROBE(syscalls, sys_enter_read)
{
    begin_io(bpf_get_current_pid_tgid(), args->args[0]);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_read)
{
    return finish_io(args, bpf_get_current_pid_tgid(), args->ret, 0);
}
TRACEPOINT_PROBE(syscalls, sys_enter_recvfrom)
{
    begin_io(bpf_get_current_pid_tgid(), args->args[0]);
    return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_recvfrom)
{
    return finish_io(args, bpf_get_current_pid_tgid(), args->ret, 0);
}
"""


class Event(ctypes.Structure):
    _fields_ = [
        ("type", ctypes.c_uint32),
        ("pid", ctypes.c_uint32),
        ("fd", ctypes.c_int32),
        ("family", ctypes.c_int32),
        ("port", ctypes.c_uint16),
        ("pad", ctypes.c_uint16),
        ("bytes", ctypes.c_uint64),
        ("comm", ctypes.c_char * 16),
        ("addr", ctypes.c_ubyte * 16),
        ("payload", ctypes.c_ubyte * 128),
    ]


@dataclass
class SocketRecord:
    pid: int
    comm: str
    fd: int
    peer: str
    accepted: bool = False


def parse_dns_query(packet: bytes) -> str | None:
    """Return the first question name from a DNS query packet."""
    if len(packet) < 17 or packet[2] & 0x80 or int.from_bytes(packet[4:6], "big") == 0:
        return None

    labels = []
    offset = 12
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if size == 0:
            return ".".join(labels) if labels else None
        if size & 0xC0 or size > 63 or offset + size > len(packet):
            return None
        label = packet[offset:offset + size]
        if any(byte < 0x21 or byte > 0x7e for byte in label):
            return None
        labels.append(label.decode("ascii"))
        offset += size
    return None


def _peer(event: Event) -> str:
    if event.family == socket.AF_INET:
        address = ipaddress.ip_address(bytes(event.addr[:4]))
    elif event.family == socket.AF_INET6:
        address = ipaddress.ip_address(bytes(event.addr))
    else:
        return "unknown"
    return f"{address}:{event.port}"


class Monitor:
    def __init__(self):
        from bcc import BPF

        self.bpf = BPF(text=BPF_PROGRAM)
        self.sockets: dict[tuple[int, int], SocketRecord] = {}
        self.totals = defaultdict(lambda: [0, 0])
        self.recent = defaultdict(deque)
        self.dns = deque(maxlen=8)
        self.started_at = time.monotonic()
        self.bpf["events"].open_perf_buffer(self._on_event, page_cnt=64)

    def _on_event(self, _cpu, data, _size):
        event = ctypes.cast(data, ctypes.POINTER(Event)).contents
        comm = event.comm.decode("utf-8", "replace")
        key = (event.pid, event.fd)
        event_type = event.type & 0x7fffffff

        if event_type in (1, 5):
            self.sockets[key] = SocketRecord(
                event.pid, comm, event.fd, _peer(event), accepted=event_type == 5
            )
        elif event_type == 2:
            self.sockets.pop(key, None)
        elif event_type == 3:
            packet = bytes(event.payload)
            query = parse_dns_query(packet)
            if query:
                self.dns.appendleft((time.time(), event.pid, comm, query, _peer(event)))
        elif event_type == 4:
            direction = 0 if event.type & 0x80000000 else 1
            now = time.monotonic()
            self.totals[event.pid][direction] += event.bytes
            self.recent[event.pid].append((now, event.bytes))

    def rate(self, pid: int) -> float:
        now = time.monotonic()
        samples = self.recent[pid]
        while samples and now - samples[0][0] > 5:
            samples.popleft()
        interval = max(1.0, min(5.0, now - self.started_at))
        return sum(size for _, size in samples) / interval

    def draw(self, screen):
        screen.erase()
        height, width = screen.getmaxyx()
        screen.addnstr(0, 0, " eBPF Network & Socket Monitor  |  q: quit", width - 1)
        screen.addnstr(1, 0, " Active sockets", width - 1, curses.A_BOLD)
        screen.addnstr(2, 0, f"{'PID':>7} {'PROCESS':<16} {'FD':>5} {'DIR':<4} PEER", width - 1)

        rows = sorted(self.sockets.values(), key=lambda item: (item.pid, item.fd))
        row_limit = max(0, height - 14)
        for index, record in enumerate(rows[:row_limit]):
            direction = "IN" if record.accepted else "OUT"
            line = f"{record.pid:>7} {record.comm:<16.16} {record.fd:>5} {direction:<4} {record.peer}"
            screen.addnstr(3 + index, 0, line, width - 1)

        traffic_y = min(height - 9, 4 + row_limit)
        if traffic_y < 0:
            screen.refresh()
            return
        screen.addnstr(traffic_y, 0, " Traffic (5s average, top processes)", width - 1, curses.A_BOLD)
        leaders = sorted(self.totals, key=self.rate, reverse=True)[:3]
        for index, pid in enumerate(leaders):
            sent, received = self.totals[pid]
            line = f"PID {pid:<7} {self.rate(pid):>9.0f} B/s  sent {sent} B  recv {received} B"
            screen.addnstr(traffic_y + 1 + index, 0, line, width - 1)

        dns_y = min(height - 5, traffic_y + 5)
        if dns_y >= 0:
            screen.addnstr(dns_y, 0, " Recent DNS queries", width - 1, curses.A_BOLD)
            for index, (_, pid, comm, query, peer) in enumerate(list(self.dns)[:3]):
                screen.addnstr(dns_y + 1 + index, 0, f"{pid} {comm}: {query} -> {peer}", width - 1)
        screen.refresh()

    def run(self):
        def ui(screen):
            curses.curs_set(0)
            screen.nodelay(True)
            while True:
                self.bpf.perf_buffer_poll(timeout=100)
                self.draw(screen)
                if screen.getch() in (ord("q"), ord("Q")):
                    return

        curses.wrapper(ui)


def main():
    try:
        Monitor().run()
    except ImportError as exc:
        raise SystemExit(
            "BCC's Python module is required; see the installation instructions in README.md."
        ) from exc
    except PermissionError as exc:
        raise SystemExit("Run with root privileges to load eBPF programs.") from exc


if __name__ == "__main__":
    main()
