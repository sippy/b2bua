from functools import partial
from io import StringIO
import unittest
from unittest.mock import Mock, patch

from sippy.Core.Exceptions import dump_exception
from sippy.Rtp_proxy.Cmd.sequencer import Rtp_proxy_cmd_sequencer


class TestSequencerErrorLogging(unittest.TestCase):
    def test_delayed_error_logs_original_traceback(self):
        def read_reply():
            raise OSError('RTPProxy read failed')

        try:
            read_reply()
        except OSError as err:
            failure = err

        client, callback = Mock(), Mock()
        seq = Rtp_proxy_cmd_sequencer(client)
        seq.send_command('V', callback)
        output = StringIO()
        with patch('sippy.Rtp_proxy.Cmd.sequencer.dump_exception',
                   partial(dump_exception, f=output)):
            seq.result_callback(None, ex=failure)
        self.assertIn('in read_reply', output.getvalue())
        self.assertIn('OSError: RTPProxy read failed', output.getvalue())
        callback.assert_called_once_with(None, ex=failure)
