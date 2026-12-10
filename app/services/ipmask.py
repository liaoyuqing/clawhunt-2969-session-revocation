from __future__ import annotations

import ipaddress

_MAX_LITERAL = 45


def mask_ip(raw: str | None) -> str:
    """Return an IP with every octet/hextet beyond the third masked.

    IPv4: 10.20.30.5      -> 10.20.30.x
    IPv6: 2001:db8:abcd:1234:... -> 2001:db8:abcd::x
    IPv4-mapped IPv6 is reduced to the IPv4 rule.
    Non-IP host literals are kept verbatim but truncated to 45 characters.

    Call this before persisting any client address: the database only ever
    holds the masked form, never the full address.
    """
    if raw is None:
        return "unknown"
    value = raw.strip()
    if not value:
        return "unknown"
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return value[:_MAX_LITERAL]
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            octets = address.ipv4_mapped.exploded.split(".")
            return ".".join(octets[:3]) + ".x"
        hextets = [format(int(part, 16), "x") for part in address.exploded.split(":")]
        return ":".join(hextets[:3]) + "::x"
    octets = address.exploded.split(".")
    return ".".join(octets[:3]) + ".x"
