#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse,ast,datetime,hashlib,json,os,subprocess,sys,tempfile
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tools'))
from config import BUILD
ROOT=Path(__file__).resolve().parents[1]
def main():
    parser=argparse.ArgumentParser();parser.add_argument("--host-only",action="store_true");args=parser.parse_args()
    commands=[('root-recovery-reenumeration',[sys.executable,str(ROOT/'tests/test_recovery_transport.py')]),('workspace-isolation-and-fresh-setup',[sys.executable,str(ROOT/'tests/test_workspace.py')]),('release-metadata-integrity',[sys.executable,str(ROOT/'tests/test_release.py')]),('ed25519-scalar-regression',[sys.executable,str(ROOT/'tests/test_scalar_regression.py')]),('compiler-runtime-and-constant-time-aes',[sys.executable,str(ROOT/'tests/test_runtime.py')]),('self-contained-first-install-bootstrap',[sys.executable,str(ROOT/'tools/build_bootstrap.py')]),('target-layout',[sys.executable,str(ROOT/'tools/verify_build.py')]),('shared-layout-regression',[sys.executable,str(ROOT/'tests/test_layout.py')]),('ctap-and-root',[sys.executable,str(ROOT/'tests/test_protocols.py')]),('storage-capacity-and-faults',[sys.executable,str(ROOT/'tests/test_storage.py')]),('modern-features-and-delegation',[sys.executable,str(ROOT/'tests/test_extensions.py')]),('full-flash-root-agent-and-transactions',[sys.executable,str(ROOT/'tests/test_full_flash.py')]),('recovery-state-preservation-and-conformance',[sys.executable,str(ROOT/'tests/test_preservation.py')]),('independent-python-fido2-client',[sys.executable,str(ROOT/'tests/test_client.py')]),('installed-device-test-workflow',[sys.executable,str(ROOT/'tests/test_device_tools.py')]),('usb-register-model',[sys.executable,str(ROOT/'tests/test_usb.py')]),('local-signing-and-installer-tools',[sys.executable,str(ROOT/'tests/test_tools.py')]),('asan-build',[sys.executable,str(ROOT/'tests/build_host.py'),'--sanitize']),('asan-fuzz',[str(BUILD/'host/fuzz')])];results=[]
    commands.insert(0,('installed-functional-workflow',[sys.executable,str(ROOT/'tests/test_functional_tools.py')]))
    commands.insert(0,('dense-credential-management-cooperative-work',[sys.executable,str(ROOT/'tests/test_cooperative_management.py')]))
    if args.host_only:commands=[x for x in commands if x[0] not in ("self-contained-first-install-bootstrap","target-layout","shared-layout-regression","local-signing-and-installer-tools")]
    commands.insert(0,('standard-pin-policy-reset-workflow',[sys.executable,str(ROOT/'tests/test_policy_tools.py')]))
    commands.insert(0,('target-pke-domain-lifecycle',[sys.executable,str(ROOT/'tests/test_pke_lifecycle.py')]))
    commands.insert(0,('software-p256-reference-vectors',[sys.executable,str(ROOT/'tests/test_sw_p256.py')]))
    commands.insert(0,('encrypted-metadata-payment-pin-policy',[sys.executable,str(ROOT/'tests/test_metadata.py')]))
    commands.insert(0,('target-entropy-lifecycle',[sys.executable,str(ROOT/'tests/test_entropy.py')]))
    commands.insert(0,('flash-protection-transactions',[sys.executable,str(ROOT/'tests/test_flash_guards.py')]))
    commands.insert(0,('pinned-sdk-function-sections',[sys.executable,str(ROOT/'tests/test_sdk_pm.py')]))
    commands.insert(0,('hardware-register-hardening',[sys.executable,str(ROOT/'tests/test_hardware_hardening.py')]))
    commands.insert(0,("provisioning-policy",[sys.executable,str(ROOT/"tests/test_provision.py")]))
    commands.insert(0,('shared-codec-differential',[sys.executable,str(ROOT/'tests/test_shared_codec.py')]))
    commands.insert(0,('optimized-crypto-differential',[sys.executable,str(ROOT/'tests/test_optimization.py')]))
    commands.insert(0,('shared-usb-register-model',[sys.executable,str(ROOT/'tests/test_usb.py'),'--shared']))
    commands.insert(0,('shared-root-authorization',[sys.executable,str(ROOT/'tests/test_common_boot.py')]))
    commands.insert(0,('shared-build-signing',[sys.executable,str(ROOT/'tests/test_signing.py')]))
    commands.insert(0,('encrypted-portable-archives',[sys.executable,str(ROOT/'tests/test_archive.py')]))
    commands.insert(0,('ctap23-capability-deltas',[sys.executable,str(ROOT/'tests/test_ctap23.py')]))
    commands.insert(0,('hid-transport-and-archive-integration',[sys.executable,str(ROOT/'tests/test_hid_transport.py')]))
    commands.insert(0,('hardware-scalar-composition',[sys.executable,str(ROOT/'tests/test_scalar_offload.py')]))
    commands.insert(0,('webauthn-prf-client',[sys.executable,str(ROOT/'tests/test_interop.py')]))
    commands.insert(0,('installed-scalar-vectors',[sys.executable,str(ROOT/'tests/test_scalar_device_tools.py')]))
    commands.insert(0,('installed-root-scope-fixtures',[sys.executable,str(ROOT/'tests/test_root_device_tools.py')]))
    commands.insert(0,('edwards-target-fault-propagation',[sys.executable,str(ROOT/'tests/test_ed25519_target_faults.py')]))
    commands.insert(0,('peripheral-deadlines-and-health',[sys.executable,str(ROOT/'tests/test_peripheral_deadlines.py')]))
    commands.insert(0,('archive-format-validation',[sys.executable,str(ROOT/'tests/test_archive_format.py')]))
    commands.insert(0,('installed-authorization-workflow',[sys.executable,str(ROOT/'tests/test_authorization_tools.py')]))
    commands.insert(0,('installed-ctap-boundaries',[sys.executable,str(ROOT/'tests/test_conformance_tools.py')]))
    commands.insert(0,('variable-import-and-profile-capacity',[sys.executable,str(ROOT/'tests/test_audit_storage.py')]))
    commands.insert(0,('private-output-and-code-accounting',[sys.executable,str(ROOT/'tests/test_audit_tools.py')]))
    commands.insert(0,('source-binding-accounting-and-oem-framing',[sys.executable,str(ROOT/'tests/test_review_integrity.py')]))
    commands.insert(0,('reviewed-finding-regressions',[sys.executable,str(ROOT/'tests/test_findings.py')]))
    BUILD.mkdir(parents=True,exist_ok=True);accounted=[];accounting_complete=True
    for name,cmd in commands:
        print('Running',name,flush=True);env=dict(os.environ);env['UBSAN_OPTIONS']='halt_on_error=1:print_stacktrace=1'
        if name=='asan-fuzz':env['ASAN_OPTIONS']='detect_leaks=0'
        unit=len(cmd)>1 and Path(cmd[1]).parent==ROOT/'tests' and Path(cmd[1]).name.startswith('test_')
        with tempfile.TemporaryDirectory(prefix='suite-',dir=BUILD) as temporary:
            counts=Path(temporary)/'counts.json';status=subprocess.run([cmd[0],str(ROOT/'tests/run_case.py'),str(counts),*cmd[1:]] if unit else cmd,cwd=ROOT,env=env).returncode;row={'check':name,'exit_code':status}
            if unit:
                if counts.exists():
                    runs=json.loads(counts.read_text())['runs'];row.update({key:sum(r[key] for r in runs) for key in ('tests_run','skipped','failures','errors')});accounted.append(row)
                else:accounting_complete=False
            results.append(row)
        if status:break
    count=sum(isinstance(n,ast.FunctionDef) and n.name.startswith('test_') for _,cmd in commands if len(cmd)>1 and Path(cmd[1]).parent==ROOT/'tests' and Path(cmd[1]).name.startswith('test_') for n in ast.walk(ast.parse(Path(cmd[1]).read_text())))
    fuzz=next((r for r in results if r['check']=='asan-fuzz'),None);quantity=lambda n:n if fuzz and fuzz['exit_code']==0 else None if fuzz else 0
    meta=json.loads((BUILD/'manifest.json').read_text()) if not args.host_only else {};report={'source_tree_sha256':meta.get('source_tree_sha256'),'images_sha256':{k:v['sha256'] for k,v in meta.get('images',{}).items()},'timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'bundle_sha256':hashlib.sha256((BUILD/'bundle.bin').read_bytes()).hexdigest() if not args.host_only else None,'checks':results,'all_passed':len(results)==len(commands) and all(x['exit_code']==0 for x in results),'test_cases':sum(r['tests_run']-r['skipped'] for r in accounted) if accounting_complete else None,'skipped_tests':sum(r['skipped'] for r in accounted),'test_case_accounting_complete':accounting_complete,'planned_test_definitions':count,'fuzz_inputs':quantity(100000),'sanitized_storage_replacement_cycles':quantity(500),'sanitized_storage_algorithms':['ES256','Ed25519'] if fuzz and fuzz['exit_code']==0 else [],'hardware_tests':'not run','ctap_certification':False,'crypto_host_substitution':'OpenSSL P-256 for protocol models; target PKE wrapper lifecycle with driver doubles; BearSSL i15 reference vectors; Monocypher Ed25519 under HOST_TEST; modeled Flash and USB registers','leak_sanitizer':'disabled under ptrace; ASan and UBSan enabled'}
    BUILD.mkdir(parents=True,exist_ok=True);(BUILD/('host-validation.json' if args.host_only else 'validation.json')).write_text(json.dumps(report,indent=2)+'\n');return 0 if report['all_passed'] else 1
if __name__=='__main__':raise SystemExit(main())
