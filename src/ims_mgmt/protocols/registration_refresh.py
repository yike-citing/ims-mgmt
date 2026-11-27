"""Bounded REGISTER refresh transactions on an existing authenticated connection."""
import hashlib
import math
import re
import secrets
import time

from ims_mgmt.protocols.sip_utils import parse_sip, branch, registration_lifetime


class RegistrationRefresh:
    def __init__(self, headers, ha1, nonce, domain, username, local, port, lifetime,
                 send, *, clock=time.monotonic, interval=0):
        self.headers = list(headers)
        self.ha1, self.nonce, self.domain = ha1, nonce, domain
        self.username, self.local, self.port = username, local, port
        self.send, self.clock = send, clock
        self.interval = float(interval)
        if not math.isfinite(self.interval) or self.interval < 0 or 0 < self.interval < 10:
            raise ValueError('refresh interval must be zero or at least 10 seconds')
        initial = parse_sip(('\r\n'.join(headers)+'\r\n\r\n').encode())
        self.call_id = initial['hdrs']['call-id']
        self.cseq = int(initial['hdrs']['cseq'].split()[0])
        self.nc = 1
        self.pending = None
        self.failure = None
        self.generation = 0
        self._schedule(lifetime)

    def _schedule(self, lifetime):
        delay = max(1, lifetime-min(30, lifetime*.2))
        if self.interval:
            delay = min(delay, self.interval)
        self.refresh_at = self.clock()+delay
        self.expires_at = self.clock()+lifetime

    def tick(self):
        now = self.clock()
        if self.failure:
            return
        if self.pending:
            if now >= self.pending['deadline']:
                self.failure = 'refresh_timeout'
            return
        if now < self.refresh_at:
            return
        self.cseq += 1
        self.nc += 1
        if self.cseq >= 2**31 or self.nc > 0xffffffff:
            self.failure = 'refresh_counter_exhausted'
            return
        cnonce, nc = secrets.token_hex(8), '%08x'%self.nc
        ha2 = hashlib.md5(('REGISTER:sip:'+self.domain).encode()).hexdigest()
        digest = hashlib.md5((':'.join((self.ha1, self.nonce, nc, cnonce, 'auth', ha2))).encode()).hexdigest()
        lines = []
        for line in self.headers:
            key = line.split(':', 1)[0].lower()
            if key == 'via':
                line = re.sub(r'branch=[^;\s]+', 'branch=z9hG4bK'+secrets.token_hex(12), line)
            elif key == 'cseq':
                line = 'CSeq: %d REGISTER'%self.cseq
            elif key == 'authorization':
                line = re.sub(r'\bresponse="[^"]*"', 'response="'+digest+'"', line)
                line = re.sub(r'\bcnonce="[^"]*"', 'cnonce="'+cnonce+'"', line)
                line = re.sub(r'\bnc=[0-9a-fA-F]+', 'nc='+nc, line)
            lines.append(line)
        wire = ('\r\n'.join(lines)+'\r\n\r\n').encode()
        self.pending = {'cseq': '%d REGISTER'%self.cseq,
                        'branch': branch(parse_sip(wire)),
                        'deadline': min(now+10, self.expires_at)}
        try:
            self.send(wire)
        except OSError:
            self.failure = 'refresh_transport_failed'

    def receive(self, message):
        try:
            response = parse_sip(message)
        except ValueError:
            return False
        if not response['first'].startswith('SIP/2.0 ') or not self.pending:
            return False
        h = response['hdrs']
        if (h.get('call-id') != self.call_id or h.get('cseq') != self.pending['cseq']
                or branch(response) != self.pending['branch']):
            return False
        status = response['first'].split(' ')
        if len(status) < 2 or not re.fullmatch(r'[1-6][0-9]{2}', status[1]):
            return False
        code = int(status[1])
        if code < 200:
            return True
        if code == 200:
            try:
                lifetime = registration_lifetime(message, self.username, self.local, self.port)
            except ValueError:
                self.failure = 'refresh_invalid_contact'
            else:
                self._schedule(lifetime)
                self.generation += 1
        else:
            # A fresh AKA challenge starts a new authentication transaction.
            self.failure = 'refresh_reauthentication' if code == 401 else 'refresh_rejected'
        self.pending = None
        return True
