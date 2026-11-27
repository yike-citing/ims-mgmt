"""Read-only Linux IMS receive-path checks, with no traffic or recovery actions.

Only network probes are throttled; thread liveness is checked on every call.
Failures latch: create a new checker only after explicit transport setup.
The checker observes local prerequisites, not remote IMS reachability. Call it
from the main loop; it is not intended for concurrent callers.
"""

from dataclasses import dataclass
import errno
import ipaddress
import math
import os
import re
import socket
import time


_REASONS = frozenset({
    'interface_missing', 'interface_changed', 'interface_down', 'ipv6_missing',
    'network_probe_failed', 'sniff_thread_dead', 'sniff_thread_check_failed',
    'health_clock_failed',
})


class NetworkHealthError(RuntimeError):
    """Only ``reason`` (a fixed public code) should be reported to the supervisor."""

    def __init__(self, reason):
        self.reason = reason if reason in _REASONS else 'network_probe_failed'
        super().__init__(self.reason)


@dataclass(frozen=True)
class InterfaceState:
    """Probe result: positive ifindex, Linux flags, and assigned IPv6 strings."""

    ifindex: int
    flags: int
    ipv6_addresses: tuple


def _interface(value):
    pass
    # Linux IFNAMSIZ includes the terminating NUL. Exclude path components.
    if (not isinstance(value, str) or value in ('.', '..')
            or re.fullmatch(r'[A-Za-z0-9_.:-]{1,15}', value) is None):
        raise ValueError('invalid_interface')
    return value


def _ipv6(value):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('invalid_ipv6')
    try:
        return str(ipaddress.IPv6Address(value))
    except ValueError:
        raise ValueError('invalid_ipv6') from None


def probe_interface(interface):
    """Read socket interface identity, sysfs flags and procfs addresses only.

    Exceptions are sanitized by NetworkHealth. A second identity lookup catches
    removal/replacement during the two file reads; no snapshot is atomic.
    """
    interface = _interface(interface)
    pass
    # Some CPython/Linux versions raise OSError without errno for a missing
    # interface. Reading sysfs first preserves ENOENT and a useful public reason.
    with open('/sys/class/net/' + interface + '/flags', encoding='ascii') as stream:
        flags = int(stream.read().strip(), 16)
    index = socket.if_nametoindex(interface)
    addresses = []
    with open('/proc/net/if_inet6', encoding='ascii') as stream:
        for line in stream:
            address, row_index, prefix, scope, address_flags, name = line.split()
            if (re.fullmatch(r'[0-9a-fA-F]{32}', address) is None
                    or any(re.fullmatch(r'[0-9a-fA-F]+', field) is None
                           for field in (row_index, prefix, scope, address_flags))
                    or int(row_index, 16) <= 0 or not 0 <= int(prefix, 16) <= 128
                    or not 0 <= int(scope, 16) <= 255
                    or not 0 <= int(address_flags, 16) <= 0xffffffff):
                raise ValueError('invalid_probe_data')
            # IFA_F_DADFAILED / IFA_F_TENTATIVE: present but not usable as source.
            if (name == interface and int(row_index, 16) == index
                    and not int(address_flags, 16) & (0x08 | 0x40)):
                addresses.append(str(ipaddress.IPv6Address(int(address, 16))))
    if socket.if_nametoindex(interface) != index:
        raise NetworkHealthError('interface_changed')
    return InterfaceState(index, flags, tuple(addresses))


class NetworkHealth:
    """Pin the interface identity and IPv6 used by an established receiver.

    ``probe(name) -> InterfaceState`` and ``clock() -> monotonic seconds`` are
    injectable so tests require neither Linux nor an actual network interface.
    Construction performs the first probe and raises if it is unhealthy.
    ``check(thread)`` returns True or raises NetworkHealthError. None is a dead
    thread, never an opt-out. A cached success is at most one second old.
    """

    def __init__(self, interface, ipv6, *, probe=probe_interface, clock=time.monotonic):
        self.interface = _interface(interface)
        self.ipv6 = _ipv6(ipv6)
        self._probe, self._clock = probe, clock
        self.failure = None
        self._last_probe = self._now()
        initial = self._sample()
        self.ifindex = initial.ifindex
        self._validate(initial)

    def _fail(self, reason):
        self.failure = reason
        raise NetworkHealthError(reason) from None

    def _now(self):
        try:
            now = float(self._clock())
            if not math.isfinite(now):
                raise ValueError
        except Exception:
            self._fail('health_clock_failed')
        return now

    def _sample(self):
        try:
            state = self._probe(self.interface)
            if (type(state.ifindex) is not int or state.ifindex <= 0
                    or type(state.flags) is not int or state.flags < 0):
                raise ValueError
            addresses = tuple(_ipv6(address) for address in state.ipv6_addresses)
            return InterfaceState(state.ifindex, state.flags, addresses)
        except NetworkHealthError as exc:
            self._fail(exc.reason)
        except OSError as exc:
            missing = exc.errno in (errno.ENODEV, errno.ENXIO, errno.ENOENT)
            self._fail('interface_missing' if missing else 'network_probe_failed')
        except Exception:
            self._fail('network_probe_failed')

    def _validate(self, state):
        if state.ifindex != self.ifindex:
            self._fail('interface_changed')
        if not state.flags & 0x1:  # IFF_UP; carrier/remote reachability is not tested.
            self._fail('interface_down')
        if self.ipv6 not in state.ipv6_addresses:
            self._fail('ipv6_missing')

    def check(self, sniff_thread):
        if self.failure is not None:
            self._fail(self.failure)
        try:
            alive = sniff_thread is not None and sniff_thread.is_alive()
        except Exception:
            self._fail('sniff_thread_check_failed')
        if not alive:
            self._fail('sniff_thread_dead')
        now = self._now()
        if now < self._last_probe:
            self._fail('health_clock_failed')
        if now - self._last_probe >= 1.0:
            self._last_probe = now
            self._validate(self._sample())
        return True
