"""Pure ESP verification and bounded TCP stream assembly for the prototype."""
import hashlib
import hmac
import random
import struct


PROTECTED_SERVER_PORT = 5064


def create_security_offer(previous_port=None, previous_spis=()):
    """Fresh local selectors for one registration attempt, without hardware I/O."""
    rng = random.SystemRandom()
    port = rng.choice([p for p in range(40000, 49000) if p != previous_port])
    while True:
        client_spi, server_spi = rng.sample(range(256, 0x100000000), 2)
        if not set(previous_spis).intersection((client_spi, server_spi)):
            break
    header = ('Security-Client: ipsec-3gpp;alg=hmac-md5-96;prot=esp;mod=trans;ealg=null;'
              'spi-c=%d;spi-s=%d;port-c=%d;port-s=%d' %
              (client_spi, server_spi, port, PROTECTED_SERVER_PORT))
    return port, client_spi, server_spi, header


class EspReceiver:
    def __init__(self, spi=16909060, *, allowed_spis=None):
        self.spi = spi
        self.allowed_spis = frozenset((spi,) if allowed_spis is None else allowed_spis)
        self.windows = {}
        self.high = 0
        self.bitmap = 0

    def unpack(self, data, key):
        if len(data) < 24 or (len(data) - 20) % 4:
            return None
        spi, seq = struct.unpack('!II', data[:8])
        if spi not in self.allowed_spis or not seq:
            return None
        if not hmac.compare_digest(hmac.new(key, data[:-12], hashlib.md5).digest()[:12], data[-12:]):
            return None
        body = data[8:-12]
        padlen, nh = body[-2:]
        if padlen > len(body)-2 or body[len(body)-2-padlen:-2] != bytes(range(1, padlen+1)):
            return None
        high, bitmap = self.windows.get(spi, (0, 0))
        offset = high-seq
        if offset >= 64 or (offset >= 0 and bitmap & (1 << offset)):
            return None
        if seq > high:
            bitmap = ((bitmap << min(seq-high,64)) | 1) & ((1<<64)-1)
            high = seq
        else:
            bitmap |= 1 << offset
        self.windows[spi] = (high, bitmap)
        self.high, self.bitmap = high, bitmap
        return {'spi':spi, 'seq':seq, 'nh':nh, 'icv_ok':True, 'payload':body[:len(body)-2-padlen]}


def append_tcp(buf, expected, seq, data, limit=262144):
    """Trim duplicate prefixes; reject gaps and ACK expected sequence for retransmit."""
    delta = ((seq-expected+(1<<31)) % (1<<32))-(1<<31)
    if delta > 0:
        return buf, expected
    if delta < 0:
        data = data[min(-delta, len(data)):]
    if len(buf)+len(data) > limit:
        raise ValueError('SIP stream exceeds buffer limit')
    return buf+data, (expected+len(data)) & 0xffffffff
