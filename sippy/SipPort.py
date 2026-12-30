from sippy.Exceptions.SipParseError import SipParseError


def parse_port(value, allow_zero=False):
    """Parse a SIP port; URI zero may be repaired before destination use."""
    if not value.isascii() or not value.isdecimal():
        raise SipParseError('invalid port: %s' % value)
    try:
        port = int(value)
    except ValueError as ex:
        raise SipParseError('invalid port: %s' % value) from ex
    minimum = 0 if allow_zero else 1
    if not minimum <= port <= 65535:
        raise SipParseError('port not in range %d..65535: %s' % (minimum, value))
    return port
