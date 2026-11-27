"""Synthetic SIP compatibility/framing regressions; no external I/O."""
import pytest

import ims_mgmt.protocols.sip_utils as u


def message(headers, body=b'', first='REGISTER sip:example.invalid SIP/2.0'):
    return (first + '\r\n' + '\r\n'.join(headers) + '\r\n\r\n').encode() + body


def register(extra=(), body=b''):
    return message([
        'Via: SIP/2.0/TCP proxy.example.invalid;\r\n\tBRANCH \t=\t z9hG4bKtest',
        'From: tel:+12025550100;\r\n TAG \t=\t subscriber',
        'To: <sip:user@example.invalid>', 'Call-ID: synthetic-registration',
        'CSeq: 7\r\n\tREGISTER', 'Contact: <sip:user@example.invalid>',
        *extra, f'Content-Length:\r\n\t{len(body)}'], body)


def test_folded_register_passes_request_validation():
    wire = register(['Supported: outbound,\r\n gruu', 'k: path'])
    assert u.split_msg(wire) == (wire, b'')
    parsed = u.parse_sip(wire)
    assert u.validate_request(parsed) == 7
    assert u.tag(parsed['hdrs']['from']) == 'subscriber'
    assert u.uri(parsed['hdrs']['from'], allow_tel=True) == 'tel:+12025550100'
    assert u.branch(parsed) == 'z9hG4bKtest'
    assert parsed['hdrs']['supported'] == 'outbound, gruu, path'
    assert parsed['hdrs']['cseq'] == '7 REGISTER'


@pytest.mark.parametrize('name', ['Content-Length', 'l', 'L'])
def test_folded_length_keeps_fragmented_and_pipelined_boundaries(name):
    wire = message([f'{name} \t:\r\n \t4'], b'abcd')
    following = message(['Content-Length: 0'])
    assert u.split_msg(wire[:-1]) is None
    first, rest = u.split_msg(wire + following)
    assert (first, rest) == (wire, following)
    assert u.parse_sip(first)['body'] == 'abcd'
    assert u.split_msg(rest) == (following, b'')


def test_unfolding_preserves_colons_quotes_and_body():
    body = b'one\r\n two\r\nContent-Length: 999'
    wire = message(['Subject: "hello  \t\r\n\t there: subscriber"',
                    f'Content-Length: {len(body)}'], body)
    assert u.parse_sip(wire)['hdrs']['subject'] == '"hello there: subscriber"'
    assert u.parse_sip(wire)['body'].encode() == body


@pytest.mark.parametrize('name,first,second', [
    ('Alert-Info', '<sip:ring1@example.invalid>', '<sip:ring2@example.invalid>'),
    ('Call-Info', '<sip:info1@example.invalid>', '<sip:info2@example.invalid>'),
    ('Error-Info', '<sip:error1@example.invalid>', '<sip:error2@example.invalid>'),
    ('In-Reply-To', 'call1', 'call2'),
    ('Content-Encoding', 'gzip', 'identity'), ('Content-Language', 'en', 'zh'),
    ('Warning', '399 proxy "one, two"', '399 proxy "three"'),
    ('Authentication-Info', 'nextnonce="synthetic"', 'qop=auth'),
    ('Allow', 'REGISTER, SUBSCRIBE', 'NOTIFY'), ('Supported', 'timer', '100rel'),
    ('Require', 'timer', '100rel'), ('Accept', 'application/sdp', 'application/test'),
    ('Accept-Encoding', 'gzip', 'identity'), ('Accept-Language', 'en', 'zh'),
    ('Proxy-Require', 'foo', 'bar'), ('Unsupported', 'foo', 'bar'),
    ('Contact', '<sip:a@example.invalid>', '<sip:b@example.invalid>'),
    ('Route', '<sip:a@example.invalid;lr>', '<sip:b@example.invalid;lr>'),
    ('P-Associated-URI', '<sip:a@example.invalid>', '<sip:b@example.invalid>'),
    ('P-Asserted-Identity', '<sip:a@example.invalid>', '<tel:+12025550100>'),
    ('P-Preferred-Identity', '<sip:a@example.invalid>', '<tel:+12025550100>'),
    ('Service-Route', '<sip:a@example.invalid;lr>', '<sip:b@example.invalid;lr>'),
    ('Path', '<sip:a@example.invalid;lr>', '<sip:b@example.invalid;lr>'),
    ('Allow-Events', 'presence', 'refer'),
])
def test_repeated_list_headers_match_combined_form(name, first, second):
    repeated = u.parse_sip(message([f'{name}: {first}', f'{name.lower()}:\r\n\t{second}']))
    combined = u.parse_sip(message([f'{name}: {first}, {second}']))
    assert repeated == combined
    assert repeated['hdrs'][name.lower()] == first + ', ' + second


def test_record_routes_and_vias_preserve_order():
    wire = register(['Record-Route: "one, proxy" <sip:p1@example.invalid;lr>,\r\n'
                   '\t<sip:p2@example.invalid;lr>',
                   'Record-Route: <sip:p3@example.invalid;lr>',
                   'v: SIP/2.0/TCP second;branch=z9hG4bKsecond'])
    parsed = u.parse_sip(wire)
    assert parsed['record_routes'] == ['"one, proxy" <sip:p1@example.invalid;lr>',
                                      '<sip:p2@example.invalid;lr>', '<sip:p3@example.invalid;lr>']
    assert len(parsed['vias']) == 2
    assert parsed['hdrs']['via'] == parsed['vias'][0]
    assert 'second' in parsed['vias'][1]
    assert u.branch(parsed) == 'z9hG4bKtest'


@pytest.mark.parametrize('full,compact', [('Supported', 'k'), ('Content-Encoding', 'e')])
def test_compact_list_aliases(full, compact):
    parsed = u.parse_sip(message([f'{full}: one', f'{compact.upper()}: two']))
    assert parsed['hdrs'][full.lower()] == 'one, two'


@pytest.mark.parametrize('headers', [
    ['Content-Length: 0', 'l: 0'], ['l:\r\n 0', 'Content-Length: 0'],
    ['Content-Length:'], ['Content-Length: 1\r\n 0'], ['Content-Length: +0'],
    ['Content-Length: ０'], ['Content-Length: \u00a00'], ['Content-Length: 0\nX: injected'],
    ['Content-Length: 0\rX: injected'], [' Content-Length: 0'],
    ['Content-Length: 0', 'missing-colon'], ['Bad Name: value'],
])
def test_ambiguous_or_malformed_framing_rejected_by_both(headers):
    wire = message(headers)
    for parse in (u.split_msg, u.parse_sip):
        with pytest.raises(ValueError):
            parse(wire)


@pytest.mark.parametrize('first,second', [
    ('From', 'f'), ('To', 't'), ('Call-ID', 'i'), ('CSeq', 'CSeq'),
    ('Content-Type', 'c'), ('Subject', 's'), ('Max-Forwards', 'Max-Forwards'),
])
def test_singleton_duplicates_still_rejected(first, second):
    with pytest.raises(ValueError, match='duplicate header'):
        u.parse_sip(message([f'{first}: one', f'{second}: two']))


def test_header_shaped_continuation_never_becomes_a_framing_header():
    wire = message(['X-Note: note\r\n Content-Length: 999', 'l: 0'])
    assert u.split_msg(wire) == (wire, b'')
    assert u.parse_sip(wire)['hdrs']['x-note'] == 'note Content-Length: 999'


@pytest.mark.parametrize('parameter', ['tag', 'TAG \t= ', 'tag=', 'branch', 'BRANCH \t= ', 'branch='])
def test_missing_or_empty_tag_and_branch_still_rejected(parameter):
    wire = register()
    if parameter.lower().startswith('tag'):
        wire = wire.replace(b'TAG \t=\t subscriber', parameter.encode())
    else:
        wire = wire.replace(b'BRANCH \t=\t z9hG4bKtest', parameter.encode())
    with pytest.raises(ValueError):
        u.validate_request(u.parse_sip(wire))


@pytest.mark.parametrize('identity,expected', [
    ('tel:+12025550100;TAG = subscriber', 'tel:+12025550100'),
    ('tel:5550100;phone-context=example.invalid;TaG\t=\tsubscriber',
     'tel:5550100;phone-context=example.invalid'),
])
def test_bare_tel_tag_is_header_parameter_and_routing_remains_sip_only(identity, expected):
    assert u.tag(identity) == 'subscriber'
    assert u.uri(identity, allow_tel=True) == expected
    with pytest.raises(ValueError):
        u.uri(identity)


def test_existing_size_and_body_mismatch_checks_remain():
    with pytest.raises(ValueError, match='header too large'):
        u.split_msg(b'x' * 65537)
    with pytest.raises(ValueError, match='header too large'):
        u.split_msg(b'x' * 65537 + b'\r\n\r\n')
    with pytest.raises(ValueError, match='body too large'):
        u.split_msg(message(['Content-Length:\r\n 262145']))
    with pytest.raises(ValueError, match='body length mismatch'):
        u.parse_sip(message(['Content-Length:\r\n 1']))


@pytest.mark.parametrize('name', ['via', 'from', 'to', 'call-id', 'cseq'])
def test_required_identity_headers_remain_required(name):
    parsed = u.parse_sip(register())
    del parsed['hdrs'][name]
    with pytest.raises(ValueError, match='missing dialog headers'):
        u.validate_request(parsed)
