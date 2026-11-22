#!/usr/bin/env python3.6
#
# Copyright (c) 2015-2018 Sippy Software, Inc. All rights reserved.
#
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without modification,
# are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice, this
# list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright notice,
# this list of conditions and the following disclaimer in the documentation and/or
# other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
# ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
# DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
# ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
# (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
# LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
# ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
# (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
# SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

from getopt import getopt, GetoptError
import os, sys

from os.path import dirname, abspath
from inspect import getfile, currentframe
currentdir = dirname(abspath(getfile(currentframe())))
_parentdir = dirname(currentdir)
parentdir = dirname(_parentdir)
sys.path.insert(0, parentdir)

#sys.path.append('../..')

from sippy.misc import daemonize
from sippy.Core.EventDispatcher import ED2
from sippy.SipConf import SipConf
from sippy.SipLogger import SipLogger

from IoTUAS import IoTUAS

# Optional REGISTER credentials use the shared [sip25519] parser and key
# loader (0600 permissions; no key logging). R25519 and server-proof policy
# are configured locally, with no wire signaling. No flag preserves Digest.
def load_sip25519_config(path):
    """Load the optional [sip25519] config file.  Returns a
    MyConfigParser with the section; raises Sip25519ConfigError
    (secret-free message: path/reason only, never key material)."""
    import os as _os
    from sippy.MyConfigParser import MyConfigParser
    from sippy.Security.Sip25519.config import Sip25519ConfigError
    if not _os.path.isfile(path):
        raise Sip25519ConfigError(
            'sip25519 config: %s is not a readable file' % path)
    cfg = MyConfigParser()
    try:
        cfg.read(path)
    except ValueError:
        # The INI parsed, but the [sip25519] section failed validation
        # (unknown or invalid option).  The message is accurate without
        # echoing the untrusted option name.
        raise Sip25519ConfigError(
            'sip25519 config: %s contains an unknown or invalid '
            '[sip25519] option' % path)
    except Exception:
        raise Sip25519ConfigError(
            'sip25519 config: %s is not a valid INI file' % path)
    if not cfg.has_section('sip25519'):
        raise Sip25519ConfigError(
            'sip25519 config: %s has no [sip25519] section' % path)
    return cfg

if __name__ == '__main__':
    try:
        opts, args = getopt(sys.argv[1:], 'fl:p:n:L:s:u:P:i:S:',
                            ['sip25519-config='])
    except GetoptError:
        print('usage: pel_collect.py [-l addr] [-p port] [-n addr] [-f] [-L logfile] [-u authname [-P authpass]]\n' \
          '                   [-i pidfile] [-S sip25519-config-file | --sip25519-config sip25519-config-file]')
        sys.exit(1)
    laddr = None
    lport = None
    sdev = None
    authname = None
    authpass = None
    sip25519_cfgfile = None
    logfile = '/var/log/pel_collect.log'
    pidfile = None
    global_config = {'nh_addr':['192.168.0.102', 5060]}
    foreground = False
    for o, a in opts:
        if o == '-f':
            foreground = True
        elif o == '-l':
            laddr = a
        elif o == '-p':
            lport = int(a)
        elif o == '-L':
            logfile = a
        elif o == '-n':
            if a.startswith('['):
                parts = a.split(']', 1)
                global_config['nh_addr'] = [parts[0] + ']', 5060]
                parts = parts[1].split(':', 1)
            else:
                parts = a.split(':', 1)
                global_config['nh_addr'] = [parts[0], 5060]
            if len(parts) == 2:
                global_config['nh_addr'][1] = int(parts[1])
        elif o == '-s':
            sdev = a
        elif o == '-u':
            authname = a
        elif o == '-P':
            authpass = a
        elif o == '-i':
            pidfile = a
        elif o == '-S' or o == '--sip25519-config':
            sip25519_cfgfile = a

    if not foreground:
        daemonize(logfile)
    if logfile == '-':
        lfile = sys.stdout
    else:
        lfile = open(logfile, 'a')

    if pidfile != None:
        open(pidfile, 'w').write('%d' % os.getpid())

    global_config['_sip_address'] = SipConf.my_address
    global_config['_sip_port'] = SipConf.my_port
    if laddr != None:
        global_config['_sip_address'] = laddr
    if lport != None:
        global_config['_sip_port'] = lport
    global_config['_sip_logger'] = SipLogger('pel_collect')

    # Opt-in sip25519 REGISTER credential.  Without the flag this
    # is None and the behavior is exactly the old classic one.  A
    # configured but invalid credential/pin fails closed at startup with
    # a secret-free error (no silent downgrade to classic).
    sip25519_cfg = None
    from sippy.Security.Sip25519.config import Sip25519ConfigError
    try:
        if sip25519_cfgfile != None:
            sip25519_cfg = load_sip25519_config(sip25519_cfgfile)
            iua = IoTUAS(global_config, authname, authpass,
                         sip25519_config = sip25519_cfg)
        else:
            iua = IoTUAS(global_config, authname, authpass)
    except Sip25519ConfigError as e:
        print('sip25519: %s' % e)
        sys.exit(1)
    #pio = PELIO(lfile)
    #if sdev != None:
    #    pio.sdev = sdev
    #pio.sstart_cb = pua.sess_started
    #pio.send_cb = pua.sess_ended
    #pio.start()
    ED2.loop()
