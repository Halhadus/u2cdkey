#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import datetime,json,os,subprocess,sys
from pathlib import Path
from verify import verify
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
def validate():
    os.environ['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
    results=[]
    for script,cases in (('offline_test.py',5),('stage2_test.py',8),('native_test.py',13),('lab_restore_test.py',10),('capability_test.py',5),('runner_test.py',12),('transport_test.py',7),('recovery_test.py',8),('crypto_protocol_test.py',1),('root_policy_test.py',9),('layout_test.py',4),('clock_test.py',4),('suspend_test.py',4),('shared_probe_test.py',4)):
        code=subprocess.run([sys.executable,str(ROOT/script)],cwd=ROOT).returncode;results.append({'suite':script,'cases':cases,'exit_code':code})
        if code:raise RuntimeError('Offline suite failed: '+script)
    report={'version':'1.2.0-preinstall','test_generation':14,'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'host_workflow_model_passed':True,'test_cases':sum(x['cases'] for x in results),'suites':results,'images':verify(),'hardware_tests':'not run by this offline validation','models':'Host Flash/transport doubles; real C workspace module with mocked peripherals; real C diagnostic dispatcher with OpenSSL/software crypto substitution'};(HW_BUILD/'validation.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':validate()
