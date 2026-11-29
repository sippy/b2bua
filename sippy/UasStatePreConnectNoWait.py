# Copyright (c) 2003-2005 Maxim Sobolev. All rights reserved.
# Copyright (c) 2021 Sippy Software, Inc. All rights reserved.
#
# Warning: This computer program is protected by copyright law and
# international treaties. Unauthorized reproduction or distribution of this
# program, or any portion of it, may result in severe civil and criminal
# penalties, and will be prosecuted under the maximum extent possible under
# law.

from sippy.UasStatePreConnect import UasStatePreConnect

class UasStatePreConnectNoWait(UasStatePreConnect):
    sname = 'PreConnectNoWait(UAS)'

    # The final response already settled the media; ACK only releases the dialog.
    def confirm_ack(self, req):
        return None
