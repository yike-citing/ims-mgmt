"""Pure SIP transaction helpers (RFC 3261 sections 9, 12 and 17)."""
import re
import time
from ims_mgmt.protocols.sip_utils import parse_sip, tag, branch, validate_request, split_routes, transaction


def parsed(message):
    try:
        return parse_sip(message.encode() if isinstance(message, str) else message)
    except (ValueError, TypeError, AttributeError):
        return None


def header(message, name):
    sip = parsed(message)
    return sip['hdrs'].get(name.lower(), '') if sip else ''


def top_branch(sip):
    # A comma-separated Via list is still ordered: only its first hop matches.
    top = dict(sip, hdrs=dict(sip['hdrs']))
    top['hdrs']['via'] = sip['hdrs'].get('via', '').split(',', 1)[0]
    return branch(top)


def transaction_response(message, request, *, dialog=True):
    """Match the top Via transaction and the UAC's dialog orientation."""
    response, original = parsed(message), parsed(request)
    if not response or not original:
        return False
    h, q = response['hdrs'], original['hdrs']
    status = re.fullmatch(r'SIP/2\.0 ([1-6][0-9]{2}) .+', response['first'])
    try:
        validate_request(original)
    except ValueError:
        return False
    seq = re.fullmatch(r'([0-9]+)[ \t]+([A-Z]+)', h.get('cseq', ''))
    expected = q['cseq'].split()
    local_tag, remote_tag = tag(q['from']), tag(q['to'])
    return bool(status and seq and seq[1].lstrip('0') == expected[0].lstrip('0') and seq[2] == expected[1]
                and top_branch(response) and top_branch(response) == top_branch(original)
                and h.get('call-id') == q['call-id']
                and local_tag and tag(h.get('from', '')) == local_tag
                and (tag(h.get('to', '')) == remote_tag if dialog else
                     (int(status[1]) == 100 or bool(tag(h.get('to', '')))))
                and (not dialog or remote_tag))


def handle_dialog_request(conn, message):
    """Validate a request against the established SIP dialog.

    Responses are deterministic so retransmissions receive the same answer.
    """
    request = parsed(message)
    if not request or request['method'] == 'SIP/2.0':
        return False
    if request['method'] == 'ACK':
        return False
    try:
        sequence = validate_request(request)
        if not top_branch(request):
            raise ValueError('missing top Via branch')
    except ValueError:
        conn.send(response_to_request(message, 400, 'Bad Request'))
        return False
    h = request['hdrs']
    if request['method'] == 'OPTIONS' and not tag(h['to']):
        conn.send(response_to_request(message))
        return False  # An out-of-dialog capability probe never ends this call.
    peer_tag = tag(header(getattr(conn, 'last_resp', '') or '', 'To'))
    peer_tag = getattr(conn, 'peer_tag', '') or peer_tag
    valid = (bool(conn.ftag) and bool(peer_tag) and h['call-id'] == conn.callid
             and tag(h['to']) == conn.ftag and tag(h['from']) == peer_tag)
    method = request['method']
    if valid:
        cache = getattr(conn, '_remote_responses', None)
        if cache is None:
            cache = conn._remote_responses = {}
        key = (method, transaction(request))
        if key in cache:
            response, ends_dialog = cache[key]
            conn.send(response)
            return ends_dialog
        if sequence <= getattr(conn, '_remote_cseq', -1):
            conn.send(response_to_request(message, 500, 'CSeq Out of Order'))
            return False
        conn._remote_cseq = sequence
    code, reason = ((481, 'Call/Transaction Does Not Exist') if not valid else
                    ((200, 'OK') if method in ('BYE', 'OPTIONS') else
                     (405, 'Method Not Allowed')))
    response = response_to_request(message, code, reason)
    ends_dialog = valid and method == 'BYE'
    if valid:
        cache[key] = (response, ends_dialog)
        while len(cache) > 32:
            del cache[next(iter(cache))]
    conn.send(response)
    return ends_dialog


def is_response(message, call_id, method, sequence=None):
    return (message.startswith('SIP/2.0 ') and header(message, 'Call-ID') == call_id
            and bool(re.fullmatch((str(sequence) if sequence is not None else r'\d+') + r'\s+' + method, header(message, 'CSeq'), re.I)))


def transaction_request(invite, method, response=''):
    """CANCEL/non-2xx ACK retain the INVITE branch, URI, CSeq and route set."""
    if method not in ('CANCEL', 'ACK'):
        raise ValueError('Unsupported transaction method')
    first = invite.split('\r\n', 1)[0].split(' ', 2)
    seq = header(invite, 'CSeq').split()[0]
    lines = [method + ' ' + first[1] + ' SIP/2.0']
    for name in ('Via', 'Max-Forwards', 'From', 'To', 'Call-ID'):
        value = header(response, 'To') if name == 'To' and method == 'ACK' else ''
        value = value or header(invite, name)
        if value:
            lines.append(name + ': ' + value)
    lines.append('CSeq: ' + seq + ' ' + method)
    lines.extend('Route: ' + v for v in split_routes(header(invite, 'Route')))
    lines.append('Content-Length: 0')
    return ('\r\n'.join(lines) + '\r\n\r\n').encode()


def response_to_request(request, code=200, reason='OK'):
    lines = ['SIP/2.0 %d %s' % (code, reason)]
    sip = parsed(request)
    lines.extend('Via: ' + v for v in sip['vias'])
    for name in ('From', 'To', 'Call-ID', 'CSeq'):
        lines.append(name + ': ' + header(request, name))
    lines.append('Content-Length: 0')
    return ('\r\n'.join(lines) + '\r\n\r\n').encode()


def remote_target(response, fallback):
    value = header(response, 'Contact')
    match = re.search(r'<([^>]+)>', value)
    target = match.group(1) if match else value.split(';', 1)[0].strip()
    return target if target.startswith(('sip:', 'sips:')) else fallback


def uac_routes(response):
    sip = parsed(response)
    return list(reversed(sip['record_routes'])) if sip else []


def cancel_pending(conn, invite, timeout=4):
    """Settle CANCEL/200 races. False means final response is still unknown."""
    previous = getattr(conn, 'last_resp', '') or ''
    sent = False
    if transaction_response(previous, invite, dialog=False) and previous.startswith('SIP/2.0 1'):
        conn.send(transaction_request(invite, 'CANCEL'))
        sent = True
    deadline = time.monotonic()+timeout
    while time.monotonic()<deadline:
        message = conn.read_msg(min(0.2, max(0, deadline-time.monotonic())))
        if not message:
            continue
        text = message.decode(errors='replace')
        if not transaction_response(text, invite, dialog=False):
            continue
        status = int(text.split(' ', 2)[1])
        if status<200:
            if not sent:
                conn.send(transaction_request(invite, 'CANCEL'))
                sent = True
            continue
        if status<300:
            conn.last_resp = text
            conn.req_uri = remote_target(text, conn.req_uri)
            conn.record_routes = uac_routes(text)
            conn.send_ack()
            conn.send_bye()
        else:
            conn.send(transaction_request(invite, 'ACK', text))
        return True
    return False
