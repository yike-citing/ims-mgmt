"""Prepare the configured NT26 IMS bearer after verifying the SIM identity."""
from pathlib import Path
import re


def _serial(port):
    match = re.fullmatch(r'/dev/serial/by-id/usb-LierdaComm_LierdaComm_Compo_([A-Za-z0-9]+)-if03-port0', port or '')
    return match[1] if match else None


def _identity(path):
    try:
        return tuple((path / k).read_text().strip() for k in ('idVendor', 'idProduct', 'serial'))
    except OSError:
        return None


def matches_pin(port, actual, expected, devices=Path('/sys/bus/usb/devices')):
    serial = _serial(port)
    if not serial:
        return not expected or actual == expected
    identity = ('3505', '0003', serial)
    return (bool(actual) and _identity(Path(actual)) == identity and
            sum(_identity(p) == identity for p in devices.glob('*') if ':' not in p.name) == 1)


def repair(cmd, imsi):
    def query(c, timeout=4):
        lines = [v.strip() for v in cmd(c, timeout).splitlines() if v.strip()]
        if 'OK' not in lines or any('ERROR' in v for v in lines):
            raise RuntimeError('nt26_command_incomplete')
        return lines

    if not imsi or not re.fullmatch(r'[0-9]{14,15}', imsi) or imsi not in query('AT+CIMI'):
        raise RuntimeError('nt26_sim_identity_unconfirmed')
    if not any(re.match(r'^\+CGDCONT:\s*2,"(?:IPV4V6|IPV6)","ims"(?:,|$)', v, re.I) for v in query('AT+CGDCONT?')):
        raise RuntimeError('nt26_ims_context_unconfirmed')
    active = query('AT+CGACT?')
    binding = query('AT+QNETDEVCTL?')
    if '+QNETDEVCTL: 1,2,1,1' not in binding and '+QNETDEVCTL: 0,0,0,0' not in binding:
        raise RuntimeError('nt26_unexpected_binding')
    if '+CGACT: 2,0' in active:
        query('AT+CGACT=1,2', 12)
    elif '+CGACT: 2,1' not in active:
        raise RuntimeError('nt26_unknown_context_state')
    if '+QNETDEVCTL: 0,0,0,0' in binding:
        query('AT+QNETDEVCTL=1,2,1', 12)


