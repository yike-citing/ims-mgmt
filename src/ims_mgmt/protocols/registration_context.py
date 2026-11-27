"""Authenticated REGISTER response context for subsequent outgoing requests."""
import re

from .sip_utils import parse_sip, split_routes, uri


def registration_context(response, configured_identity):
    """Called only after transport, transaction and successful status validation.

    Service-Route order is the registrar's order, not Record-Route reversal.
    Associated URIs identify the subscriber's registered public identities.
    No raw response or identity is persisted by this pure helper.
    """
    headers = parse_sip(response)['hdrs']
    routes = split_routes(headers.get('service-route', ''))
    if len(routes) > 16:
        raise ValueError('too many service routes')
    normalized_routes = []
    for route in routes:
        target = uri(route)
        if len(target) > 2048 or not re.search(r';lr(?:[;?]|$)', target, re.I):
            raise ValueError('service route must use loose routing')
        normalized_routes.append('<' + target + '>')
    identities = []
    for value in split_routes(headers.get('p-associated-uri', '')):
        candidate = uri(value, allow_tel=True)
        if len(candidate) > 2048 or len(identities) >= 32:
            raise ValueError('invalid associated identities')
        identities.append(candidate)
    identity = configured_identity
    if identities and identity not in identities:
        identity = next((candidate for candidate in identities if candidate.lower().startswith('sip:')),
                        identities[0])
    return dict(identity=identity, routes=normalized_routes,
                summary=dict(service_routes=len(normalized_routes),
                             associated_identities=len(identities),
                             identity_changed=identity != configured_identity))
