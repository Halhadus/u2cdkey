#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse,datetime,json,os,subprocess,sys,unittest
from pathlib import Path
from verify import verify
ROOT=Path(__file__).resolve().parent
from paths import TARGET,HW_BUILD,BUILD,WORKSPACE
def run_suite(name,output):
    suite=unittest.defaultTestLoader.discover(str(ROOT),pattern=name,top_level_dir=str(ROOT));result=unittest.TextTestRunner(verbosity=2).run(suite)
    output.write_text(json.dumps({'suite':name,'cases':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),'exit_code':0 if result.wasSuccessful() else 1})+'\n');return 0 if result.wasSuccessful() else 1
def validate():
    os.environ['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
    results=[]
    for script in ('offline_test.py','workspace_model_test.py','native_test.py','lab_restore_test.py','capability_test.py','runner_test.py','transport_test.py','recovery_test.py','crypto_protocol_test.py','root_policy_test.py','layout_test.py','clock_test.py','suspend_test.py','shared_probe_test.py'):
        output=HW_BUILD/(script+'.json');output.unlink(missing_ok=True);code=subprocess.run([sys.executable,str(Path(__file__).resolve()),'--suite',script,'--output',str(output)],cwd=ROOT).returncode
        results.append(json.loads(output.read_text()) if output.exists() else {'suite':script,'cases':0,'exit_code':code})
        if code:raise RuntimeError('Offline suite failed: '+script)
    report={'kind':'u2cdkey-preinstall','timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'host_workflow_model_passed':True,'test_cases':sum(x['cases'] for x in results),'suites':results,'images':verify(),'hardware_tests':'not run by this offline validation','models':'Host Flash/transport doubles; real C workspace module with mocked peripherals; real C diagnostic dispatcher with OpenSSL/software crypto substitution'};(HW_BUILD/'validation.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('--suite');parser.add_argument('--output',type=Path);args=parser.parse_args()
    if args.suite:
        if args.suite not in {p.name for p in ROOT.glob('*_test.py')} or not args.output:parser.error('A local test suite and --output are required')
        raise SystemExit(run_suite(args.suite,args.output))
    validate()
