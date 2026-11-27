"""Observed USB layouts and OneMO packet data context state parsing.

2c91:0002 alone is a USB-layout hint, not proof of an ML307X model. Confirm
CGMM before issuing model-specific commands. Never infer IMS from an AT OK.
"""
import csv
import ipaddress
from pathlib import Path
import re
import time


def require_ok(response):
    lines = [s.strip() for s in response.splitlines() if s.strip()]
    if 'OK' not in lines or any(s == 'ERROR' or s.startswith(('+CME ERROR', '+CMS ERROR')) for s in lines):
        raise RuntimeError('modem_command_failed')
    return response


def parse_dial_state(response):
    require_ok(response)
    rows = []
    for line in response.splitlines():
        if not line.strip().startswith('+MDIALUP:'):
            continue
        fields = next(csv.reader([line.split(':', 1)[1]], skipinitialspace=True))
        if len(fields) < 2:
            raise ValueError('invalid_mdialup_response')
        cid, connected = int(fields[0]), int(fields[1])
        if not 1 <= cid <= 15 or connected not in (0, 1):
            raise ValueError('invalid_mdialup_response')
        address = fields[2] if len(fields) > 2 else ''
        if address:
            address = str(ipaddress.ip_address(address))
        rows.append(dict(cid=cid, connected=bool(connected), address=address))
    return rows


class ML307X:
    """Uses only commands confirmed on ML307X-DC-MBRH1S00.

    Context configuration, radio resets and mode changes remain explicit
    maintenance operations. This adapter does not silently switch existing PDNs.
    """
    def __init__(self, command):
        self.command = command

    def identify(self):
        response = require_ok(self.command('AT+CGMM', 3))
        if 'ML307X' not in [line.strip() for line in response.splitlines()]:
            raise RuntimeError('modem_model_mismatch')
        return 'ML307X'

    def status(self):
        self.identify()
        dial = parse_dial_state(self.command('AT+MDIALUP?', 3))
        contexts = require_ok(self.command('AT+CGDCONT?', 3))
        apns = {}
        for line in contexts.splitlines():
            if line.strip().startswith('+CGDCONT:'):
                fields = next(csv.reader([line.split(':', 1)[1]], skipinitialspace=True))
                if len(fields) >= 3:
                    apns[int(fields[0])] = fields[2]
        ims = [r for r in dial if r['connected'] and apns.get(r['cid'], '').lower().split('.')[0] == 'ims']
        return dict(model='ML307X', dial=dial, apns=apns,
                    ims_pdn_bound=bool(ims), ims_registration_verified=False)

