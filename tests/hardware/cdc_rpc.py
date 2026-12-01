# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
from baseline import checked,words
class CdcRpc:
    def __init__(self,workspace):self.client=workspace.c;self.program=workspace.program('rpc_bridge');self.init_info=words(self._call(0))
    def _call(self,arg,data=b'',timeout=30):
        checked(len(data)<=244 and 0<timeout<=120,'CDC profile message/timeout bound');previous=self.client.timeout;self.client.timeout=timeout
        try:
            reply=self.program.call(arg,data);checked(reply['return']==0,f'CDC profile returned {reply["return"]}: {reply["data"].hex()}');return reply['data']
        finally:self.client.timeout=previous
    def call(self,command,data=b'',timeout=30):
        checked(command==0x40,'CDC adapter accepts diagnostic commands only');return self._call(1,data,timeout)
    def update(self,data):
        out=self.call(0x40,data);checked(bool(out) and out[0]==0,'CDC crypto operation rejected: '+out.hex());return out[1:]
    def info(self):
        values=words(self._call(2));checked(len(values)==5,'Bad CDC profile info');return dict(zip(('magic','mode','bss_end','untouched_stack_bytes','crypto_fault'),values))
