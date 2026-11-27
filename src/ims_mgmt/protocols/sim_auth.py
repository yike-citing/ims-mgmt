"""USIM AKA APDU encoding and strictly bounded response decoding."""
import re
import threading

_CHANNEL_LOCK = threading.RLock()


def encode_authenticate(nonce):
    if not isinstance(nonce, bytes) or len(nonce) < 32:
        raise ValueError('AKA nonce needs RAND and AUTN (32 bytes)')
    return '008800812210' + nonce[:16].hex().upper() + '10' + nonce[16:32].hex().upper()


def decode_authenticate(data):
    if len(data) < 3 or data[-2:] != b'\x90\x00':
        raise ValueError('AKA APDU unsuccessful status')
    body = data[:-2]
    pos = 1
    def field():
        nonlocal pos
        if pos >= len(body):
            raise ValueError('missing AKA length')
        size = body[pos]
        pos += 1
        if size == 0 or pos + size > len(body):
            raise ValueError('invalid AKA length')
        value = body[pos:pos+size]
        pos += size
        return value
    if body[0] == 0xDB:
        res, ck, ik = field(), field(), field()
        if not 4 <= len(res) <= 16 or len(ck) != 16 or len(ik) != 16:
            raise ValueError('invalid AKA key lengths')
        result = dict(res=res.hex(), ck=ck.hex(), ik=ik.hex(), res_b=res)
        # USIM may append the optional Kc value.
        if pos < len(body):
            if len(field()) != 8:
                raise ValueError('invalid Kc length')
    elif body[0] == 0xDC:
        auts = field()
        if len(auts) != 14:
            raise ValueError('invalid AUTS length')
        result = dict(auts=auts.hex())
    else:
        raise ValueError('unsupported AKA tag')
    if pos != len(body):
        raise ValueError('trailing AKA data')
    return result


def authenticate(atcmd, aid, nonce):
    from ims_mgmt.modems.locks import at_transaction
    apdu = encode_authenticate(nonce)
    if not re.fullmatch(r'(?:[0-9A-Fa-f]{2}){5,16}', aid):
        raise ValueError('invalid SIM AID')
    with _CHANNEL_LOCK, at_transaction():
        opened = atcmd('AT+CCHO="%s"' % aid, 2.0)
        match = re.search(r'\+CCHO:\s*(\d+)', opened) or re.search(r'\r?\n\s*(\d+)\s*\r?\n', opened)
        if not match:
            return None
        channel = int(match.group(1))
        if not 1 <= channel <= 19:
            return None
        try:
            response = atcmd('AT+CGLA=%d,%d,"%s"' % (channel, len(apdu), apdu), 6.0)
            match = re.search(r'\+CGLA:\s*(\d+),\s*"([0-9A-Fa-f]*)"', response)
            if not match or int(match.group(1)) != len(match.group(2)):
                raise ValueError('invalid CGLA length')
            return decode_authenticate(bytes.fromhex(match.group(2)))
        finally:
            atcmd('AT+CCHC=%d' % channel, 1.5)
