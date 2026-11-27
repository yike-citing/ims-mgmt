import hashlib
from unittest.mock import Mock

import pytest

from ims_mgmt.protocols.registration_refresh import RegistrationRefresh
from ims_mgmt.protocols.sip_utils import parse_sip


def create(lifetime=120, **kwargs):
    now, sent = [100.0], []
    headers = ['REGISTER sip:example.invalid SIP/2.0',
        'Via: SIP/2.0/TCP [2001:db8::1]:45123;branch=z9hG4bKfirst;rport',
        'From: <sip:user@example.invalid>;tag=local', 'To: <sip:user@example.invalid>',
        'Call-ID: refresh-test', 'CSeq: 3 REGISTER',
        'Contact: <sip:user@[2001:db8::1]:45123;transport=tcp>;expires=600',
        'Authorization: Digest username="user@example.invalid", realm="example.invalid", '
        'nonce="nonce", uri="sip:example.invalid", response="old", algorithm=AKAv1-MD5, '
        'cnonce="old", qop=auth, nc=00000001', 'Content-Length: 0']
    refresh = RegistrationRefresh(headers, 'synthetic-ha1', 'nonce', 'example.invalid',
        'user', '2001:db8::1', 45123, lifetime, sent.append, clock=lambda: now[0], **kwargs)
    return refresh, now, sent


def response(wire, status=200):
    parsed = parse_sip(wire)
    lines = ['SIP/2.0 %d Test'%status]
    lines += [key+': '+parsed['hdrs'][key] for key in ('via','from','to','call-id','cseq')]
    lines += ['Contact: <sip:user@[2001:db8::1]:45123;transport=tcp>;expires=120', 'Content-Length: 0']
    return ('\r\n'.join(lines)+'\r\n\r\n').encode()


def test_refresh_uses_same_connection_and_monotonic_transaction_numbers():
    refresh, now, sent = create()
    refresh.tick()
    assert not sent
    now[0] = refresh.refresh_at
    refresh.tick()
    assert len(sent) == 1
    request = parse_sip(sent[0])
    assert request['hdrs']['cseq'] == '4 REGISTER'
    assert 'nc=00000002' in request['hdrs']['authorization']
    assert ':45123;' in request['hdrs']['via']
    refresh.tick()
    assert len(sent) == 1
    assert refresh.receive(response(sent[0]))
    assert refresh.generation == 1 and refresh.pending is None and refresh.failure is None
    now[0] = refresh.refresh_at
    refresh.tick()
    assert parse_sip(sent[1])['hdrs']['cseq'] == '5 REGISTER'
    assert 'nc=00000003' in parse_sip(sent[1])['hdrs']['authorization']


def test_digest_changes_with_nonce_count_and_cnonce(monkeypatch):
    monkeypatch.setattr('ims_mgmt.protocols.registration_refresh.secrets.token_hex', lambda size: 'a'*(size*2))
    refresh, now, sent = create(interval=10)
    now[0] += 10
    refresh.tick()
    ha2 = hashlib.md5(b'REGISTER:sip:example.invalid').hexdigest()
    expected = hashlib.md5(('synthetic-ha1:nonce:00000002:'+'a'*16+':auth:'+ha2).encode()).hexdigest()
    assert ('response="'+expected+'"').encode() in sent[0]


def test_foreign_response_cannot_extend_registration_or_finish_transaction():
    refresh, now, sent = create()
    now[0] = refresh.refresh_at
    refresh.tick()
    for old, new in ((b'4 REGISTER',b'3 REGISTER'), (b'refresh-test',b'other'), (b'z9hG4bK',b'foreign')):
        assert not refresh.receive(response(sent[0]).replace(old,new))
    assert refresh.pending and refresh.generation == 0


def test_provisional_does_not_extend_deadline_and_timeout_fails_closed():
    refresh, now, sent = create()
    now[0] = refresh.refresh_at
    refresh.tick()
    deadline = refresh.pending['deadline']
    assert refresh.receive(response(sent[0],100))
    assert refresh.pending['deadline'] == deadline
    now[0] = deadline
    refresh.tick()
    assert refresh.failure == 'refresh_timeout'
    refresh.tick()
    assert len(sent) == 1


@pytest.mark.parametrize('code,reason', [(401,'refresh_reauthentication'),(403,'refresh_rejected'),(503,'refresh_rejected')])
def test_failed_refresh_never_claims_renewal(code, reason):
    refresh, now, sent = create()
    now[0] = refresh.refresh_at
    refresh.tick()
    assert refresh.receive(response(sent[0],code))
    assert refresh.failure == reason and refresh.generation == 0


def test_wrong_contact_is_rejected():
    refresh, now, sent = create()
    now[0] = refresh.refresh_at
    refresh.tick()
    refresh.receive(response(sent[0]).replace(b':45123;transport=tcp',b':45124;transport=tcp'))
    assert refresh.failure == 'refresh_invalid_contact'


@pytest.mark.parametrize('interval', ['nan','inf','-1','1'])
def test_invalid_test_interval_rejected(interval):
    with pytest.raises(ValueError):
        create(interval=interval)
