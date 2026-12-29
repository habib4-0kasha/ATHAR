"""Write and read endpoint text: an address with an optional port.

IPv4 is written as before: "10.0.4.10:22". An IPv6 address has colons of its own, so "2001:db8::4:10:22"
could be an address or an address plus port 22. The standard fix (RFC 3986, the form browsers and URLs use)
is square brackets when a port follows: "[2001:db8::4:10]:22". A bare address, IPv4 or IPv6, has no brackets.
"""
import ipaddress


def join(ip, port):
    """('10.0.4.10', 22) -> '10.0.4.10:22'; ('2001:db8::1', 22) -> '[2001:db8::1]:22'; no port -> the address."""
    if port is None:
        return ip
    return f"[{ip}]:{port}" if ":" in str(ip) else f"{ip}:{port}"


def split(text):
    """The reverse of join: '10.0.4.10:22' -> ('10.0.4.10', 22); '[2001:db8::1]:22' -> ('2001:db8::1', 22);
    a bare address (IPv4 or IPv6) -> (address, None). Anything else is split at the last colon, as before."""
    text = str(text)
    if text.startswith("[") and "]:" in text:
        host, _, port = text[1:].partition("]:")
        return (host, int(port)) if port.isdigit() else (text, None)
    if is_ip(text):
        return text, None
    host, _, port = text.rpartition(":")
    return (host, int(port)) if port.isdigit() else (text, None)


def is_ip(text):
    """True if text is one IPv4 or IPv6 address (no port, no brackets)."""
    try:
        ipaddress.ip_address(str(text))
        return True
    except ValueError:
        return False
