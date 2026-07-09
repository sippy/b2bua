import unittest

from sippy.MsgBody import MsgBody
from sippy.SipContentType import SipContentType
from sippy.Exceptions.SdpParseError import SdpParseError

SDP = ('v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=session\r\nt=0 0\r\n'
       'c=IN IP4 127.0.0.1\r\nm=audio 1 RTP/AVP 0\r\n')


def _ct(text):
    c = SipContentType(text)
    c.parse()
    return c


class TestDelayedMediaContract(unittest.TestCase):
    def test_rtpproxy_returns_body_when_no_stream_needs_proxying(self):
        from types import SimpleNamespace
        from unittest.mock import Mock
        from sippy.Rtp_proxy.session import Rtp_proxy_session

        client = SimpleNamespace(online=True, notify_socket=None)
        session = Rtp_proxy_session({'rtp_proxy_client': client})
        for change in (session.on_caller_sdp_change, session.on_callee_sdp_change):
            with self.subTest(side=change.__name__):
                body = MsgBody(SDP.replace('RTP/AVP', 'TCP/RTP/AVP'), _ct('application/sdp'))
                done = Mock()
                self.assertIs(change(body, done), body)
                self.assertFalse(body.needs_update)
                done.assert_not_called()

    def test_rtpproxy_parse_failure_uses_completion_callback(self):
        from unittest.mock import Mock, patch
        from sippy.Rtp_proxy.Session.side import _rtpps_side

        for error in (SdpParseError('invalid SDP'), ValueError('bad field')):
            with self.subTest(error=error):
                body = MsgBody(SDP, _ct('application/sdp'))
                callback = Mock()
                with patch.object(body, 'parse', side_effect=error), \
                     patch('sippy.Rtp_proxy.Session.side.dump_exception'):
                    result = _rtpps_side('caller')._on_sdp_change(None, body, callback)
                self.assertIsNone(result)
                callback.assert_called_once()
                reported = callback.call_args.kwargs['ex']
                callback.assert_called_with(None, ex=reported)
                if isinstance(error, SdpParseError):
                    self.assertIs(reported, error)
                else:
                    self.assertIsInstance(reported, SdpParseError)
                    self.assertEqual(str(reported), str(error))
