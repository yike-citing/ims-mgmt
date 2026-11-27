"""Offline-testable SIP/SDP and receive-side transport validation helpers."""
import hashlib
import hmac
import ipaddress
import re
import struct

# SIP feature parameters belong outside the Contact URI.
MMTEL_CONTACT_PARAMS = ';audio;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"'


def tag(value):
    m = re.search(r'(?:^|;)[ \t]*tag[ \t]*=[ \t]*([^;\s>]+)', value, re.I)
    return m.group(1) if m else None


def uri(value, *, allow_tel=False, allow_contextless_tel=False):
    m = re.search(r'<([^>]+)>', value)
    result = m.group(1) if m else re.split(
        r';[ \t]*tag[ \t]*=', value.strip(), maxsplit=1, flags=re.I)[0].rstrip(' \t')
    if re.fullmatch(r'sips?:[^\s,<>]+', result, re.I):
        return result
    # From/To and Request-URI may identify a telephone number (RFC 3966).
    # Keep routing Contact/Route callers SIP-only unless explicitly requested.
    if allow_tel and result.lower().startswith('tel:'):
        number, *params = result[4:].split(';')
        if (re.fullmatch(r'\+[0-9().-]*[0-9][0-9().-]*', number)
                or re.fullmatch(r'[0-9A-Fa-f*#().-]*[0-9A-Fa-f*#][0-9A-Fa-f*#().-]*', number)):
            values = {}
            for param in params:
                match = re.fullmatch(r'([A-Za-z0-9-]+)(?:=([A-Za-z0-9_.!~*\x27():&+$%/-]+))?', param)
                if not match or match[1].lower() in values:
                    raise ValueError('invalid telephone URI')
                values[match[1].lower()] = match[2]
            # Some IMS peers send a national telephone identity without a
            # phone-context. Accept that only as an opaque From/To identity;
            # never infer a country code or use it as a routing destination.
            if (not number.startswith('+') and not values.get('phone-context')
                    and not allow_contextless_tel):
                raise ValueError('telephone context required')
            if 'ext' in values and 'isub' in values:
                raise ValueError('conflicting telephone parameters')
            return result
    raise ValueError('invalid SIP URI')


def identity_uri(value):
    """Parse a dialog identity, including legacy contextless IMS tel values."""
    return uri(value, allow_tel=True, allow_contextless_tel=True)


def _sip_header_lines(head):
    """Unfold RFC 3261 LWS identically for framing and header parsing."""
    first, sep, headers = head.partition(b'\r\n')
    if b'\r' in first or b'\n' in first or first.startswith((b' ', b'\t')):
        raise ValueError('malformed start line')
    if not sep:
        return [first.decode('utf-8', 'replace')]
    lines = []
    for line in headers.split(b'\r\n'):
        if line.startswith((b' ', b'\t')):
            if not lines:
                raise ValueError('orphan header continuation')
            lines[-1] = lines[-1].rstrip(b' \t') + b' ' + line.lstrip(b' \t')
        else:
            lines.append(line)
    for line in lines:
        if not re.fullmatch(rb"[A-Za-z0-9.!%*_+`'~-]+[ \t]*:[^\r\n]*", line):
            raise ValueError('malformed header')
    return [first.decode('utf-8', 'replace')] + [line.decode('utf-8', 'replace') for line in lines]


def split_msg(buf):
    end = buf.find(b'\r\n\r\n')
    if end < 0:
        if len(buf) > 65536:
            raise ValueError('SIP header too large')
        return None
    if end > 65536:
        raise ValueError('SIP header too large')
    lines = _sip_header_lines(buf[:end])
    lengths = [value.strip(' \t') for key, value in
               (line.split(':', 1) for line in lines[1:])
               if key.rstrip(' \t').lower() in ('content-length', 'l')]
    if len(lengths) > 1 or (lengths and not re.fullmatch(r'[0-9]+', lengths[0])):
        raise ValueError('invalid Content-Length')
    length = int(lengths[0]) if lengths else 0
    if length > 262144:
        raise ValueError('SIP body too large')
    total = end+4+length
    return (buf[:total], buf[total:]) if len(buf) >= total else None


def parse_sip(msg):
    head, sep, body = msg.partition(b'\r\n\r\n')
    if not sep:
        raise ValueError('missing header terminator')
    lines = _sip_header_lines(head)
    hdrs, routes, vias = {}, [], []
    aliases = {'v': 'via', 'f': 'from', 't': 'to', 'i': 'call-id',
               'm': 'contact', 'c': 'content-type', 'l': 'content-length',
               'k': 'supported', 'e': 'content-encoding', 's': 'subject'}
    for line in lines[1:]:
        if ':' not in line:
            raise ValueError('malformed header')
        key, value = line.split(':', 1)
        key = aliases.get(key.lower().strip(), key.lower().strip())
        value = value.strip(' \t')
        if key == 'record-route':
            routes.extend(split_routes(value))
        elif key == 'via':
            vias.append(value)
            hdrs.setdefault(key, value)
        elif key in hdrs and key in ('contact', 'allow', 'supported', 'require',
                                     'p-associated-uri', 'service-route', 'path', 'route',
                                     'p-asserted-identity', 'p-preferred-identity',
                                     'accept', 'accept-encoding', 'accept-language',
                                     'allow-events', 'proxy-require', 'unsupported',
                                     'alert-info', 'call-info', 'error-info', 'in-reply-to',
                                     'content-encoding', 'content-language', 'warning',
                                     'authentication-info'):
            hdrs[key] += ', '+value
        elif key in hdrs:
            raise ValueError('duplicate header')
        else:
            hdrs[key] = value
    if 'content-length' in hdrs and (not re.fullmatch(r'[0-9]+', hdrs['content-length']) or int(hdrs['content-length']) != len(body)):
        raise ValueError('body length mismatch')
    return dict(first=lines[0], method=lines[0].split(' ')[0], hdrs=hdrs,
                body=body.decode('utf-8', 'replace'), record_routes=routes, vias=vias)


def split_routes(value):
    return [s.strip() for s in re.split(r',(?=(?:[^\"]*\"[^\"]*\")*[^\"]*$)(?![^<]*>)', value) if s.strip()]


def validate_request(r):
    h = r['hdrs']
    request_line = re.fullmatch(r'[A-Z]+ ([^\s]+) SIP/2\.0', r['first'])
    if not request_line:
        raise ValueError('invalid request line')
    uri(request_line[1], allow_tel=True)
    if any(not h.get(k) for k in ('via', 'from', 'to', 'call-id', 'cseq')):
        raise ValueError('missing dialog headers')
    match = re.fullmatch(r'(\d+)[ \t]+([A-Z]+)', h['cseq'])
    if not match or match[2] != r['method'] or int(match[1]) >= 2**31:
        raise ValueError('invalid CSeq')
    if not tag(h['from']) or not branch(r):
        raise ValueError('missing tag or branch')
    identity_uri(h['from']); identity_uri(h['to'])
    return int(match[1])


def branch(r):
    m = re.search(r'(?:^|;)[ \t]*branch[ \t]*=[ \t]*([^;\s,]+)', r['hdrs'].get('via', ''), re.I)
    return m.group(1) if m else None


def transaction(r):
    return (r['hdrs'].get('call-id'), r['hdrs'].get('cseq', '').split()[0],
            branch(r), tag(r['hdrs'].get('from', '')), identity_uri(r['hdrs']['to']),
            r['first'].split(' ')[1], r['hdrs'].get('via', ''))


def matches_dialog(r, dialog):
    h = r['hdrs']
    return (h.get('call-id') == dialog['callid'] and tag(h.get('from', '')) == dialog['remote_tag']
            and tag(h.get('to', '')) == dialog['to_tag'])


def negotiate_sdp(body, content_type=None):
    if content_type and content_type.split(';')[0].strip().lower() != 'application/sdp':
        raise ValueError('unsupported content type')
    lines = [s.strip() for s in body.splitlines() if s.strip()]
    if not lines or lines[0] != 'v=0':
        raise ValueError('missing SDP offer')
    session_address, sections, current = None, [], None
    for line in lines:
        if line.startswith('m='):
            current = [line, None, []]
            sections.append(current)
        elif line.startswith('c='):
            address = line.split()
            if len(address) != 3 or address[:2] != ['c=IN', 'IP6']:
                raise ValueError('IPv6 connection required')
            ip = ipaddress.IPv6Address(address[2])
            if ip.is_multicast or ip.is_unspecified:
                raise ValueError('invalid RTP destination')
            if current is None:
                session_address = str(ip)
            else:
                current[1] = str(ip)
        elif current is not None:
            current[2].append(line)
    # Validate the single active SDP section accepted by this parser.
    audio = [s for s in sections if s[0].startswith('m=audio ') and s[0].split()[1] != '0']
    if len(audio) != 1 or len(sections) != 1:
        raise ValueError('one audio stream required')
    media, address, attrs = audio[0]
    fields = media.split()
    if len(fields) < 4 or fields[2] != 'RTP/AVP' or not fields[1].isdigit() or not 0 < int(fields[1]) < 65536:
        raise ValueError('unsupported media transport')
    address = address or session_address
    if not address:
        raise ValueError('missing RTP address')
    for payload in fields[3:]:
        if not payload.isdigit() or not 96 <= int(payload) <= 127:
            continue
        maps = [a for a in attrs if a.startswith('a=rtpmap:'+payload+' ')]
        if len(maps) != 1 or not re.fullmatch(r'a=rtpmap:'+payload+r' AMR-WB/16000(?:/1)?', maps[0], re.I):
            continue
        fmtps = [a.split(' ', 1)[1] for a in attrs if a.startswith('a=fmtp:'+payload+' ')]
        if len(fmtps) > 1:
            continue
        params = {}
        for part in (fmtps[0] if fmtps else '').split(';'):
            if '=' in part:
                k, v = part.split('=', 1)
                params[k.strip().lower()] = v.strip()
        if params.get('octet-align', '0') not in ('0', '1'):
            continue
        if any(params.get(k, '0') != '0' for k in ('crc', 'robust-sorting', 'interleaving')):
            continue
        # Require mode 2 when the peer supplies an explicit mode set.
        modes = params.get('mode-set', '0,1,2,3,4,5,6,7,8').split(',')
        if '2' not in [s.strip() for s in modes] or any(not s.strip().isdigit() or not 0 <= int(s) <= 8 for s in modes):
            continue
        return dict(rip=address, rport=int(fields[1]), pt=int(payload), octet=params.get('octet-align', '0') == '1')
    raise ValueError('no compatible AMR-WB payload')


def bye_request(dialog, local, seq=1, local_port=5062):
    r = dialog['req']
    target = uri(r['hdrs']['contact'])
    routes = list(r['record_routes'])  # UAS preserves received order.
    if routes and not re.search(r';lr(?:[;=>]|$)', uri(routes[0]), re.I):
        target, routes = uri(routes[0]), routes[1:]+['<'+target+'>']
    local_from = r['hdrs']['to']
    if not tag(local_from):
        local_from += ';tag='+dialog['to_tag']
    lines = [f'BYE {target} SIP/2.0',
             f'Via: SIP/2.0/TCP [{local}]:{local_port};branch=z9hG4bKbye{dialog["to_tag"]}{seq};rport',
             'Max-Forwards: 70', 'From: '+local_from, 'To: '+r['hdrs']['from'],
             'Call-ID: '+dialog['callid'], f'CSeq: {seq} BYE']
    lines += ['Route: '+route for route in routes]
    return ('\r\n'.join(lines)+'\r\nContent-Length: 0\r\n\r\n').encode()


class ReplayWindow:
    def __init__(self):
        self.high, self.bits = 0, 0

    def accept(self, seq):
        if not 0 < seq <= 0xffffffff:
            return False
        delta = seq-self.high
        if delta > 0:
            self.bits = ((self.bits << delta) | 1) & ((1 << 64)-1) if delta < 64 else 1
            self.high = seq
            return True
        age = -delta
        if age >= 64 or self.bits & (1 << age):
            return False
        self.bits |= 1 << age
        return True


def checked_esp(data, key, allowed_spis, windows):
    if len(data) < 24 or (len(data)-12) % 4:
        return None
    spi, seq = struct.unpack('!II', data[:8])
    if spi not in allowed_spis or not hmac.compare_digest(hmac.new(key, data[:-12], hashlib.md5).digest()[:12], data[-12:]):
        return None
    body = data[8:-12]
    padlen, nh = body[-2:]
    if padlen > len(body)-2 or body[len(body)-2-padlen:-2] != bytes(range(1, padlen+1)) or nh not in (6, 17):
        return None
    if not windows.setdefault(spi, ReplayWindow()).accept(seq):
        return None
    return dict(spi=spi, seq=seq, icv_ok=True, nh=nh, payload=body[:len(body)-2-padlen])


def receive_tcp(expected, seq, data, fin=False):
    """Trim retransmitted overlap; ACK gaps without buffering them (peer retries).

    Bounded receive-side hardening only, not a complete TCP implementation.
    """
    delta = ((seq-expected+2**31) % 2**32)-2**31
    if delta > 0:
        return expected, b'', False
    skip = -delta
    fresh = data[skip:] if skip < len(data) else b''
    next_seq = (expected+len(fresh)) & 0xffffffff
    consume_fin = fin and ((seq+len(data)) & 0xffffffff) == next_seq
    return (next_seq+int(consume_fin)) & 0xffffffff, fresh, consume_fin


def security_profile(params):
    """Validate the supported algorithms and negotiated server SA selectors."""
    expected = dict(alg='hmac-md5-96', prot='esp', mod='trans', ealg='null')
    if any(params.get(k) != v for k, v in expected.items()):
        raise ValueError('requires ESP transport null/hmac-md5-96')
    for key in ('port-c', 'port-s'):
        if not re.fullmatch(r'[0-9]{1,5}', params.get(key, '')) or not 0 < int(params[key]) <= 65535:
            raise ValueError('invalid negotiated port')
    if int(params['port-c']) == int(params['port-s']):
        raise ValueError('distinct server ports required')
    for key in ('spi-c', 'spi-s'):
        if not params.get(key, '').isdigit() or not 0 < int(params[key]) <= 0xffffffff:
            raise ValueError('invalid SPI')
    if int(params['spi-c']) == int(params['spi-s']):
        raise ValueError('distinct server SPIs required')


def registration_lifetime(response, username, local, port=5062):
    r = parse_sip(response)
    for contact in split_routes(r['hdrs'].get('contact', '')):
        if uri(contact).split(';')[0].lower() == f'sip:{username}@[{local}]:{port}'.lower():
            m = re.search(r'(?:>|;)\s*;?\s*expires\s*=\s*(\d+)', contact, re.I)
            expires = m.group(1) if m else r['hdrs'].get('expires', '')
            if not expires.isdigit() or int(expires) <= 1:
                raise ValueError('missing/expired registration lifetime')
            return int(expires)
    raise ValueError('our Contact absent from REGISTER 200')
