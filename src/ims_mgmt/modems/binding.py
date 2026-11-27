"""Pair the configured NIC and TTY with the same physical USB device."""
from dataclasses import dataclass
from pathlib import Path
import re

from .nt26 import matches_pin


def parent(device):
    node = device.resolve()
    return next((p for p in (node,*node.parents) if (p/'idVendor').is_file() and (p/'idProduct').is_file()), None)


@dataclass(frozen=True)
class Binding:
    interface: str
    port: str
    profile: str
    sysfs: Path = Path('/sys')

    def verify(self):
        if not re.fullmatch(r'[a-zA-Z0-9_-][a-zA-Z0-9_.:-]{0,14}', self.interface):
            raise ValueError('invalid_interface')
        if not re.fullmatch(r'/dev/(?:serial/by-(?:id|path)/[a-zA-Z0-9_.:+-]+|tty(?:USB|ACM)\d+)', self.port):
            raise ValueError('invalid_tty')
        name = Path(self.port).resolve().name
        tty = (self.sysfs/'class/tty'/name/'device').resolve()
        net = parent(self.sysfs/'class/net'/self.interface/'device')
        if not net or parent(tty) != net:
            raise RuntimeError('network_tty_mismatch')
        usb = ':'.join((net/k).read_text().strip().lower() for k in ('idVendor','idProduct'))
        iface = next(((p/'bInterfaceNumber').read_text().strip().lower() for p in (tty,*tty.parents) if (p/'bInterfaceNumber').is_file()), '')
        if self.profile == 'nt26':
            if (usb, iface) != ('3505:0003','03') or not matches_pin(self.port, str(net), str(net), self.sysfs/'bus/usb/devices'):
                raise RuntimeError('nt26_identity_mismatch')
        elif self.profile == 'ml307x':
            if usb != '2c91:0002' or iface not in ('03','07'):
                raise RuntimeError('ml307x_identity_mismatch')
        else:
            raise ValueError('unsupported_modem')
        return usb
