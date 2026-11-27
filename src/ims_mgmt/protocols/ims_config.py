"""Explicit IMS identity and transport configuration; no device I/O on import."""
from dataclasses import dataclass
import ipaddress
import os
import re

# Local configuration placeholders. Keep real subscriber values in the private
# host configuration; never replace these with production identities
# in a source checkout or a release archive.
DEFAULT_INTERFACE = ''  # Linux network interface, for example wwan0.
DEFAULT_DOMAIN = ''  # Operator IMS domain, supplied by the SIM/operator.
DEFAULT_IMSI = ''  # SIM IMSI, only when the modem cannot safely provide it.
DEFAULT_IMPI = ''  # Private SIP identity, normally derived from IMSI and domain.
DEFAULT_IMPU = ''  # Public SIP identity assigned by the operator.
DEFAULT_AID = ''  # USIM application identifier (hex), from the operator/SIM profile.
DEFAULT_PANI = 'P-Access-Network-Info: 3GPP-E-UTRAN-FDD'  # Network access type.


@dataclass(frozen=True)
class IMSConfig:
    interface: str = DEFAULT_INTERFACE
    domain: str = DEFAULT_DOMAIN
    imsi: str = DEFAULT_IMSI
    impi: str = DEFAULT_IMPI
    impu: str = DEFAULT_IMPU
    aid: str = DEFAULT_AID
    pcscfs: tuple = ()
    pani: str = DEFAULT_PANI
    at_port: str = ''

    @classmethod
    def from_env(cls, env=None):
        env = os.environ if env is None else env
        defaults = cls()
        fields = dict(interface='IMS_INTERFACE', domain='IMS_DOMAIN', imsi='IMS_IMSI',
                      impi='IMS_IMPI', impu='IMS_IMPU', aid='IMS_AID', pani='IMS_PANI', at_port='IMS_AT_PORT')
        values = {key: env.get(name, getattr(defaults, key)).strip() for key, name in fields.items()}
        values['pcscfs'] = tuple(filter(None, re.split(r'[,\s]+', env.get('IMS_PCSCF', ','.join(defaults.pcscfs)))))
        for value in values.values():
            if isinstance(value, str) and any(ord(c) < 32 for c in value):
                raise ValueError('invalid IMS configuration control character')
        interface_pattern = r'[A-Za-z0-9_.:-]+'
        if not re.fullmatch(interface_pattern, values['interface']):
            raise ValueError('invalid IMS_INTERFACE')
        if os.name == 'nt' and int(values['interface']) > 0xffffffff:
            raise ValueError('invalid IMS_INTERFACE')
        if not re.fullmatch(r'[A-Za-z0-9.-]+', values['domain']):
            raise ValueError('invalid IMS_DOMAIN')
        if not values['aid']:
            raise ValueError('IMS_AID is required; configure the private USIM application identifier')
        if not re.fullmatch(r'(?:[0-9a-fA-F]{2}){5,16}', values['aid']):
            raise ValueError('invalid IMS_AID')
        if not values['pcscfs']:
            raise ValueError('IMS_PCSCF is required')
        for address in values['pcscfs']:
            ipaddress.IPv6Address(address)
        return cls(**values)

    def resolve(self, atcmd):
        from dataclasses import replace
        imsi = self.imsi
        # Check public identity before accessing a device. IMSI is not a phone number.
        if not re.fullmatch(r'sips?:[^<>"\s]+@[^<>"\s]+', self.impu):
            raise ValueError('IMS_IMPU must be explicitly configured as a SIP URI')
        if not imsi:
            response = atcmd('AT+CIMI', 3.0)
            match = re.search(r'(?m)^\s*([0-9]{14,15})\s*$', response)
            if not match:
                raise ValueError('AT+CIMI failed; configure IMS_IMSI')
            imsi = match.group(1)
        if not re.fullmatch(r'[0-9]{14,15}', imsi):
            raise ValueError('invalid IMS_IMSI')
        impi = self.impi or imsi + '@' + self.domain
        if not re.fullmatch(r'[^<>"\s]+@[^<>"\s]+', impi):
            raise ValueError('invalid IMS_IMPI')
        return replace(self, imsi=imsi, impi=impi)

    def apply(self, namespace):
        namespace.update(DEV=self.interface, DOMAIN=self.domain, IMSI=self.imsi,
                         IMPI=self.impi, IMPU=self.impu, AID=self.aid,
                         PCSCFS=list(self.pcscfs), PANI=self.pani if self.pani.startswith('P-Access-Network-Info:')
                         else 'P-Access-Network-Info: ' + self.pani)
