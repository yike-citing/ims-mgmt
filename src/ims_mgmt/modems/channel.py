"""One configured binding per worker. Command data never enters logs."""
import ipaddress
import json
import os
import re
import select
import stat
import subprocess
import time
from typing import Protocol

from .binding import Binding
from .locks import at_transaction
from . import ml307x, nt26


class Adapter(Protocol):
    def prepare(self, command, env): ...


class NT26:
    def prepare(self, command, env):
        nt26.repair(command, env.get('IMS_IMSI', ''))


class ML307X:
    def prepare(self, command, env):
        if not ml307x.ML307X(command).status()['ims_pdn_bound']:
            raise RuntimeError('provision_ml307x_ims_bearer')


ADAPTERS: dict[str, Adapter] = {'nt26': NT26(), 'ml307x': ML307X()}


def current():
    profile = os.environ.get('IMS_MGMT_MODEM')
    if profile is None:
        profile = os.environ.get('CELLCALL_MODEM')  # Existing host configurations.
    if profile is None:
        raise KeyError('IMS_MGMT_MODEM')
    return Binding(os.environ['IMS_INTERFACE'], os.environ['IMS_AT_PORT'], profile)


def atcmd(command, timeout=4):
    import termios
    import tty
    if not command.startswith('AT') or not command.isascii() or not command.isprintable() or len(command)>1024:
        raise ValueError('invalid_at_command')
    with at_transaction():
        binding = current(); binding.verify()
        fd = os.open(binding.port, os.O_RDWR|os.O_NONBLOCK|os.O_NOCTTY|os.O_CLOEXEC)
        try:
            if not stat.S_ISCHR(os.fstat(fd).st_mode) or os.fstat(fd).st_rdev != os.stat(binding.port).st_rdev:
                raise RuntimeError('tty_changed')
            binding.verify()
            saved = termios.tcgetattr(fd)
            try:
                tty.setraw(fd, termios.TCSANOW)
                attrs=termios.tcgetattr(fd); attrs[4]=attrs[5]=termios.B115200
                termios.tcsetattr(fd,termios.TCSANOW,attrs)
                request=(command+'\r').encode();deadline=time.monotonic()+timeout; reply=bytearray()
                while request:
                    if not select.select([], [fd], [], max(0,deadline-time.monotonic()))[1]:raise TimeoutError('at_write_timeout')
                    count=os.write(fd,request)
                    if not count:raise OSError('tty_disconnected')
                    request=request[count:]
                while time.monotonic()<deadline and len(reply)<32768:
                    if not select.select([fd],[],[],max(0,deadline-time.monotonic()))[0]:break
                    chunk=os.read(fd,4096)
                    if not chunk:raise OSError('tty_disconnected')
                    reply.extend(chunk)
                    if re.search(rb'(?:^|[\r\n])(?:OK|ERROR|\+CM[ES] ERROR:[^\r\n]*)[\r\n]',reply):
                        return reply.decode(errors='replace')
                raise RuntimeError('at_reply_incomplete')
            finally:
                termios.tcsetattr(fd,termios.TCSANOW,saved)
        finally:
            os.close(fd)


def detect_local():
    rows=json.loads(subprocess.check_output(['ip','-j','-6','addr','show','dev',current().interface], timeout=4))
    addresses=[a for row in rows for a in row.get('addr_info',[]) if a.get('scope')=='global' and not any(a.get(k) or k in a.get('flags',[]) for k in ('tentative','dadfailed','deprecated'))]
    explicit=os.environ.get('IMS_LOCAL_ADDRESS')
    if explicit:
        explicit=str(ipaddress.IPv6Address(explicit));return explicit if any(a['local']==explicit for a in addresses) else None
    addresses.sort(key=lambda a: bool(a.get('temporary') or 'temporary' in a.get('flags',[])))
    return addresses[0]['local'] if addresses else None


def prepare():
    with at_transaction():
        binding=current();binding.verify();ADAPTERS[binding.profile].prepare(atcmd,os.environ)
    for _ in range(16):
        if detect_local():return
        time.sleep(.5)
    raise RuntimeError('ims_ipv6_not_ready')
