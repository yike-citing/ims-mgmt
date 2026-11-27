"""Optional, bounded reg-event diagnostics on an already authenticated transport.

No sockets, threads, credentials, logging, refresh loops or IMS-completion claim.
The owner calls start/receive/tick/close and supplies byte-oriented send callbacks.
summary() is the only diagnostic output and contains fixed integer fields only.

A valid NOTIFY may establish the dialog before the SUBSCRIBE final response;
that response must then use the same remote tag. The response deadline still
applies, and close can clean up an early-established subscription after timeout.
Exact cached NOTIFY retransmissions replay their reply without applying state
twice. Other reuse of a remote CSeq, including an older evicted request, gets 400.
Full reginfo replaces the snapshot; partial requires an initial full document
and consecutive versions. Older/equal versions are acknowledged but ignored.
"""
import hashlib
import ipaddress
import re
import secrets
import time
import xml.etree.ElementTree as ET

from .outgoing_sip import parsed, response_to_request, top_branch, transaction_response
from .sip_utils import identity_uri, split_routes, tag, uri, validate_request


MAX_BODY = 64 * 1024
MAX_REGISTRATIONS = 64
MAX_CONTACTS = 256
MAX_NODES = 2048
MAX_DEPTH = 8
MAX_CACHE = 32
EXPIRES = 300
MAX_EXPIRES = 86400
RESPONSE_TIMEOUT = 10
NS = '{urn:ietf:params:xml:ns:reginfo}'
EVENTS = {'registered', 'created', 'refreshed', 'shortened', 'expired',
          'deactivated', 'probation', 'unregistered', 'rejected'}

# Public numeric diagnostic vocabulary; no peer-supplied reason text escapes.
IDLE, WAITING, SUBSCRIBED, TERMINATED, FAILED, EXPIRED, CLOSED = range(7)
NONE, SEND_FAILED, TIMEOUT, REJECTED, INVALID, EXPIRY = range(6)


def _header(value):
    if (not isinstance(value, str) or not value or len(value) > 2048
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError('invalid subscription configuration')
    return value


def _number(value, maximum):
    if not re.fullmatch(r'[0-9]{1,10}', value or ''):
        raise ValueError('invalid subscription number')
    result = int(value)
    if result > maximum:
        raise ValueError('invalid subscription number')
    return result


def _reginfo(body):
    # Only UTF-8 XML is supported. Reject NULs to also block UTF-16/32 tricks
    # around the declaration scan, before ElementTree can expand any entity.
    if (not body or len(body) > MAX_BODY or b'\x00' in body
            or re.search(br'<!\s*(?:DOCTYPE|ENTITY)\b', body, re.I)):
        raise ValueError('invalid reginfo')
    text = body.decode('utf-8-sig', 'strict')
    declaration = re.match(r'\s*<\?xml\b([^?]*)\?>', text)
    if declaration:
        encoding = re.search(r'\bencoding\s*=\s*[\'"]([^\'"]+)', declaration[1], re.I)
        if encoding and encoding[1].lower() not in ('utf-8', 'utf8'):
            raise ValueError('invalid reginfo encoding')
    root = ET.fromstring(text)
    count, stack = 0, [(root, 1)]
    while stack:
        element, depth = stack.pop()
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH or len(element.attrib) > 16:
            raise ValueError('reginfo structure limit')
        stack.extend((child, depth + 1) for child in element)
    if root.tag != NS + 'reginfo' or root.get('state') not in ('full', 'partial'):
        raise ValueError('invalid reginfo root')
    version = _number(root.get('version'), 2**32 - 1)
    registrations, contacts = {}, 0
    for registration in root:
        if registration.tag != NS + 'registration':
            raise ValueError('invalid reginfo registration')
        rid, state = registration.get('id'), registration.get('state')
        if (not rid or len(rid) > 256 or rid in registrations
                or not registration.get('aor') or state not in ('active', 'terminated')
                or len(registrations) >= MAX_REGISTRATIONS):
            raise ValueError('invalid reginfo registration')
        bindings = {}
        for contact in registration:
            cid, active = contact.get('id'), contact.get('state')
            if (contact.tag != NS + 'contact' or not cid or len(cid) > 256
                    or cid in bindings or active not in ('active', 'terminated')
                    or contact.get('event') not in EVENTS):
                raise ValueError('invalid reginfo contact')
            locations = [child for child in contact if child.tag == NS + 'uri']
            if len(locations) != 1 or not (locations[0].text or '').strip():
                raise ValueError('invalid reginfo contact URI')
            contacts += 1
            if contacts > MAX_CONTACTS:
                raise ValueError('reginfo contact limit')
            bindings[cid] = int(active == 'active')
        # Retain opaque IDs and numeric states only, never XML, AOR or URI text.
        registrations[rid] = (int(state == 'active'), bindings)
    return version, root.get('state'), registrations


class RegistrationEvents:
    """Single optional subscription; all construction is inert.

    identity and contact are the registered From identity and Contact header
    values (preserved verbatim, adding a From tag only when absent). route_set
    is the ordered loose Service-Route list. No authentication is attempted.
    start and close are idempotent; close never waits. receive accepts bytes or
    str and returns True only for this subscription's responses or NOTIFYs.
    """

    def __init__(self, identity, contact, local, port, route_set, send,
                 clock=time.monotonic) -> None:
        self.identity, self.contact = _header(identity), _header(contact)
        self._identity_uri = identity_uri(identity)
        uri(contact)
        self.local = str(ipaddress.ip_address(local))
        if type(port) is not int or not 0 < port <= 65535:
            raise ValueError('invalid subscription port')
        self.port = port
        routes = split_routes(route_set) if isinstance(route_set, str) else route_set
        self.route_set = []
        for route in routes:
            target = uri(_header(route))
            if len(self.route_set) >= 16 or not re.search(r';lr(?:[;?]|$)', target, re.I):
                raise ValueError('invalid loose subscription route')
            self.route_set.append(route)
        if not callable(send) or not callable(clock):
            raise ValueError('invalid subscription callback')
        self.send, self.clock = send, clock
        self.call_id = self.local_tag = self.remote_tag = ''
        self._from = self._to = self._target = ''
        self._started = self._closed = self._subscribed = False
        self._pending = None
        self._cseq, self._remote_cseq = 0, -1
        self._expires_at = None
        self._cache, self._registrations = {}, {}
        self._status, self._sip_status, self._failure = IDLE, 0, NONE
        self._notify_count, self._version = 0, -1
        self._interval = EXPIRES
        self._interval_retried = False

    def summary(self) -> dict[str, int]:
        """Return a fresh, privacy-safe dictionary; every value is an integer.

        status: 0 idle, 1 waiting, 2 subscribed, 3 terminated, 4 failed,
        5 expired, 6 closed. failure_code: 0 none, 1 send failed, 2 timeout,
        3 rejected, 4 invalid protocol/content, 5 expired. sip_status is the
        latest matched SUBSCRIBE response code; version=-1 means no snapshot.
        Registration/contact counts describe the last accepted snapshot, not
        proof of current registration or inbound call reachability.
        """
        return dict(status=self._status, sip_status=self._sip_status,
                    notify_count=self._notify_count, version=self._version,
                    registration_active=sum(v[0] for v in self._registrations.values()),
                    registration_terminated=sum(1-v[0] for v in self._registrations.values()),
                    contact_active_count=sum(sum(v[1].values()) for v in self._registrations.values()),
                    failure_code=self._failure)

    def _fail(self, failure):
        self._failure = failure
        if not self._closed:
            self._status = FAILED

    def _request(self, expires):
        self._cseq += 1
        host = '[' + self.local + ']' if ':' in self.local else self.local
        lines = [f'SUBSCRIBE {self._target} SIP/2.0',
                 f'Via: SIP/2.0/TCP {host}:{self.port};branch=z9hG4bK{secrets.token_hex(12)};rport',
                 'Max-Forwards: 70', 'From: ' + self._from, 'To: ' + self._to,
                 'Call-ID: ' + self.call_id, f'CSeq: {self._cseq} SUBSCRIBE',
                 'Contact: ' + self.contact]
        lines.extend('Route: ' + route for route in self.route_set)
        lines.extend(['Event: reg', f'Expires: {expires}',
                      'Accept: application/reginfo+xml', 'Content-Length: 0'])
        return ('\r\n'.join(lines) + '\r\n\r\n').encode()

    def _send_request(self, expires):
        wire = self._request(expires)
        self._pending = (wire, self.clock() + RESPONSE_TIMEOUT, expires == 0)
        try:
            self.send(wire)
        except OSError:
            self._pending = None
            self._fail(SEND_FAILED)

    def start(self) -> None:
        if self._started or self._closed:
            return
        self._started = True
        self.call_id = secrets.token_hex(16) + '@registration-events'
        self.local_tag = tag(self.identity) or secrets.token_hex(12)
        self._from = self.identity
        if not tag(self._from):
            self._from = (self.identity if '<' in self.identity else '<' + self.identity + '>')
            self._from += ';tag=' + self.local_tag
        self._to = '<' + self._identity_uri + '>'
        self._target = self._identity_uri
        self._status = WAITING
        self._expires_at = self.clock() + EXPIRES
        self._send_request(self._interval)

    def _response(self, wire, sip):
        if not self._pending or not transaction_response(wire, self._pending[0], dialog=False):
            return False
        h = sip['hdrs']
        code = int(sip['first'].split()[1])
        peer = tag(h.get('to', ''))
        if self.remote_tag and peer != self.remote_tag and not (code == 100 and not peer):
            return False
        self._sip_status = code
        if code < 200:
            return True
        if code == 423 and not self._pending[2] and not self._interval_retried:
            try:
                minimum = _number(h.get('min-expires'), MAX_EXPIRES)
                if minimum <= self._interval:
                    raise ValueError('invalid minimum interval')
            except ValueError:
                pass
            else:
                self._interval_retried = True
                self._interval = minimum
                self._expires_at = self.clock() + minimum
                self._send_request(minimum)
                return True
        cleanup = self._pending[2]
        self._pending = None
        if cleanup:
            return True
        if code >= 300:
            self._fail(REJECTED)
            return True
        try:
            lifetime = _number(h.get('expires', str(self._interval)), self._interval)
            contacts = split_routes(h.get('contact', ''))
            if len(contacts) != 1:
                raise ValueError('invalid subscription Contact')
            target = uri(_header(contacts[0]))
        except ValueError:
            self._fail(INVALID)
            return True
        if not self.remote_tag:
            self.remote_tag, self._to, self._target = peer, h['to'], target
        self._expires_at = min(self._expires_at, self.clock() + lifetime)
        # A NOTIFY termination, close or expiry cannot be undone by a late 2xx.
        if self._status in (WAITING, SUBSCRIBED):
            self._subscribed = lifetime > 0
            self._status = SUBSCRIBED if lifetime else TERMINATED
        return True

    def _snapshot(self, body):
        version, state, incoming = _reginfo(body)
        if self._version >= 0 and version <= self._version:
            return self._version, self._registrations
        if state == 'partial' and (self._version < 0 or version != self._version + 1):
            raise ValueError('reginfo version gap')
        snapshot = {} if state == 'full' else {
            rid: (active, dict(contacts)) for rid, (active, contacts) in self._registrations.items()}
        for rid, (active, contacts) in incoming.items():
            bindings = {} if state == 'full' or rid not in snapshot else snapshot[rid][1]
            for cid, present in contacts.items():
                if present:
                    bindings[cid] = 1
                else:
                    bindings.pop(cid, None)
            snapshot[rid] = (active, bindings if active else {})
        if (len(snapshot) > MAX_REGISTRATIONS
                or sum(len(v[1]) for v in snapshot.values()) > MAX_CONTACTS):
            raise ValueError('reginfo snapshot limit')
        return version, snapshot

    def _notify(self, wire, sip, send_response):
        h = sip['hdrs']
        peer = tag(h.get('from', ''))
        if (h.get('call-id') != self.call_id or tag(h.get('to', '')) != self.local_tag
                or not peer or (self.remote_tag and peer != self.remote_tag)):
            return False
        sequence = None
        key = None
        digest = hashlib.sha256(wire).digest()
        try:
            sequence = validate_request(sip)
            if not top_branch(sip):
                raise ValueError('missing top Via branch')
            key = (peer, sequence, top_branch(sip))
            if key in self._cache:
                previous, response = self._cache[key]
                if digest == previous:
                    self._reply(send_response, response)
                    return True
                raise ValueError('changed NOTIFY retransmission')
            if self.remote_tag and sequence <= self._remote_cseq:
                raise ValueError('stale NOTIFY CSeq')
            code = 489
            event = h.get('event', '').split(';')
            if event[0].strip().lower() != 'reg' or any(
                    p.split('=', 1)[0].strip().lower() == 'id' for p in event[1:]):
                raise LookupError('unsupported subscription event')
            code = 400
            parts = h.get('subscription-state', '').split(';')
            state, parameters = parts[0].strip().lower(), {}
            if state not in ('active', 'pending', 'terminated'):
                raise ValueError('invalid subscription state')
            for part in parts[1:]:
                name, sep, value = part.strip().partition('=')
                name = name.lower()
                if (not sep or not name or name in parameters
                        or not re.fullmatch(r'[A-Za-z0-9.!%*_+`\'~-]+', name)
                        or not re.fullmatch(r'[A-Za-z0-9.!%*_+`\'~-]+', value)):
                    raise ValueError('invalid subscription parameter')
                parameters[name] = value
            lifetime = _number(parameters.get('expires', str(self._interval)), self._interval)
            contacts = split_routes(h.get('contact', ''))
            if len(contacts) != 1:
                raise ValueError('invalid NOTIFY Contact')
            target = uri(_header(contacts[0]))
            body = wire.partition(b'\r\n\r\n')[2]
            if not body and state == 'terminated':
                version, snapshot = self._version, self._registrations
            else:
                if h.get('content-type', '').split(';')[0].strip().lower() != 'application/reginfo+xml':
                    raise ValueError('invalid NOTIFY content type')
                version, snapshot = self._snapshot(body)
        except LookupError:
            code = 489
        except (ValueError, UnicodeError, ET.ParseError):
            code = 400
        else:
            code = 200
            self.remote_tag, self._to, self._target = peer, h['from'], target
            self._version, self._registrations = version, snapshot
            self._notify_count = min(2**31 - 1, self._notify_count + 1)
            if state == 'terminated' or lifetime == 0:
                self._subscribed = False
            if not self._closed and self._status not in (EXPIRED, TERMINATED):
                self._subscribed = state != 'terminated' and lifetime > 0
                self._expires_at = min(self._expires_at, self.clock() + lifetime)
                if self._status != FAILED:
                    self._status = SUBSCRIBED if self._subscribed else TERMINATED
        response = response_to_request(wire, code, {200: 'OK', 400: 'Bad Request', 489: 'Bad Event'}[code])
        if key is not None and key not in self._cache:
            self._cache[key] = (digest, response)
            if len(self._cache) > MAX_CACHE:
                del self._cache[next(iter(self._cache))]
        if self.remote_tag == peer and sequence is not None:
            self._remote_cseq = max(self._remote_cseq, sequence)
        if code != 200 and not self._closed:
            self._failure = INVALID
        self._reply(send_response, response)
        return True

    def _reply(self, send_response, response):
        try:
            send_response(response)
        except OSError:
            self._fail(SEND_FAILED)

    def receive(self, message, send_response) -> bool:
        if not self._started:
            return False
        self.tick()
        try:
            wire = message.encode() if isinstance(message, str) else message
        except UnicodeError:
            return False
        if not isinstance(wire, bytes):
            return False
        # Bound parsing too, while allowing a maximum-size XML plus SIP headers.
        end = wire.find(b'\r\n\r\n')
        if end < 0 or end > MAX_BODY or len(wire) > 2 * MAX_BODY + 4:
            return False
        sip = parsed(wire)
        if not sip:
            return False
        if sip['method'] == 'SIP/2.0':
            return self._response(wire, sip)
        if sip['method'] == 'NOTIFY':
            return self._notify(wire, sip, send_response)
        return False

    def tick(self) -> None:
        if not self._started or self._closed:
            return
        now = self.clock()
        if self._pending and now >= self._pending[1]:
            self._pending = None
            self._fail(TIMEOUT)
        if self._expires_at is not None and now >= self._expires_at:
            self._subscribed = False
            if self._status in (WAITING, SUBSCRIBED):
                self._status, self._failure = EXPIRED, EXPIRY

    def close(self) -> None:
        if self._closed:
            return
        self.tick()
        self._closed = True
        self._status = CLOSED
        self._pending = None
        if self._subscribed:
            self._subscribed = False
            self._send_request(0)
