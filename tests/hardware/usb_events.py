# SPDX-License-Identifier: GPL-3.0-or-later
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
import re,shutil,subprocess,threading,time
class Events:
    def __init__(self):self.process=None;self.thread=None;self.lines=[];self.start=time.monotonic();self.reason=None;self.started_at=time.time();self.journal=None
    def begin(self):
        command=shutil.which('udevadm')
        if not command:self.reason='udevadm unavailable';return
        try:self.process=subprocess.Popen([command,'monitor','--kernel','--property','--subsystem-match=usb','--subsystem-match=hidraw'],stdout=subprocess.PIPE,text=True,bufsize=1)
        except OSError as error:self.reason=str(error);return
        def read():
            block=[]
            for line in self.process.stdout:
                if line.strip():block.append(line.rstrip())
                elif block:
                    text='\n'.join(block)
                    if '248a' in text.lower() or '0000248A' in text or any(x in text for x in ('PRODUCT=248a/8002','PRODUCT=248a/8003')):self.lines.append({'seconds':round(time.monotonic()-self.start,3),'event':text});self.lines[:]=self.lines[-128:]
                    block=[]
        self.thread=threading.Thread(target=read,daemon=True);self.thread.start()
    def snapshot(self):return {'available':self.process is not None,'reason':self.reason,'events':list(self.lines),'source':'udevadm kernel USB/hidraw events, matching VID only','kernel_journal':self.journal,'kernel_descriptor_errors':'kernel journal availability is explicit; absence of hidraw is not treated as descriptor-error proof'}
    def close(self):
        command=shutil.which('journalctl')
        if command:
            try:
                r=subprocess.run([command,'-k','--no-pager','--since','@'+str(int(self.started_at)),'-o','short-monotonic'],stdout=subprocess.PIPE,text=True,timeout=3);self.journal={'exit_code':r.returncode,'lines':[line for line in r.stdout.splitlines() if re.search(r'248a|8003|8002|device descriptor read|unable to enumerate|device not accepting address',line,re.I)][-128:]}
            except (OSError,subprocess.TimeoutExpired) as error:self.journal={'available':False,'reason':str(error)}
        if self.process:
            self.process.terminate()
            try:self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:self.process.kill();self.process.wait(timeout=2)
            self.thread.join(timeout=1);self.process.stdout.close()
