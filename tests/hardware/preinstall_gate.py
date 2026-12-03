# SPDX-License-Identifier: GPL-3.0-or-later
"""Pre-install evidence is staged hardware proof, distinct from full production boot."""
REQUIRED=('flash_write_protection','durable_trace_write','marker_retention_across_watchdog','relocated_island_literals_and_return','low_reset_entry_branch_and_return','destructive_prefix_copy_crc_and_live_restore','p256-rpc/complete_p256_sign_verify','p256-rpc/complete_p256_ecdh','p256-rpc/target_cose_signature','symmetric-rpc/production_aes256_cbc','symmetric-rpc/generic_aes256_ccm','sha-rpc/complete_tc32_sha512','sha-rpc/production_sha256_hmac_drbg','resident-hid/start','resident-hid/api_data_init','resident-hid/hid_framing_4','fixed-xip-runtime/startup_data','fixed-xip-runtime/physical_xip_and_constants','workspace_root/valid_signed_boot','workspace_root/wrong_owner_rejected','workspace_root/unsigned_rejected','workspace_root/wrong_scope_rejected','workspace_root/signed_update','workspace_root/rollback_rejected','workspace_root/same_version_different_hash_rejected','workspace_root/delegated_update','workspace_root/key_rotation','workspace_root/old_generation_rejected','workspace_root/full_scope_isolated_from_lab','workspace_root/persisted_floor_boot','workspace_root/persisted_generation_rejected','workspace_root/verified_handoff_and_fixture_startup','full_flash_restore','lab_return')
REQUIRED+=('production_interface_and_crypto_cleanup','production_flash_guards','documented_security_capabilities','volatile_swire_disable','fixed-xip-runtime/clock_domain_characterization','fixed-xip-runtime/flash_mid_then_xip')
REQUIRED+=tuple(label+'/'+item for label,mode in (('minimal-runtime',4),('fixed-xip-runtime',4),('p256-runtime',0),('ed25519-runtime',1),('symmetric-runtime',2),('sha-runtime',3)) for item in ('start','startup_data','stack','hid_framing_'+str(mode)))
REQUIRED+=tuple('workspace_root/'+prefix+name for name in ('wrong-owner','tampered-image','bad-header','unsigned-image') for prefix in ('negative_boot_','no_handoff_'))
REQUIRED+=tuple(label+'/'+name for label,names in (('p256-runtime',('complete_p256_sign_verify','complete_p256_ecdh','target_cose_signature')),('ed25519-runtime',('complete_ed25519_sign','compiler_abi_and_ed25519_scalars')),('symmetric-runtime',('production_aes256_cbc','generic_aes256_ccm')),('sha-runtime',('complete_tc32_sha512','production_sha256_hmac_drbg','timed_suspend_resume_3')),('resident-hid',('stack',))) for name in names)
def evaluate(report,source,code=None):
    errors=[];checks=report.get('checks',{})
    compatible=bool(code and report.get('code_tree_sha256')==code and report.get('candidate_source_bytes_verified'))
    if report.get('source_tree_sha256')!=source and not compatible:errors.append('Candidate code digest mismatch; only validated release metadata may differ')
    if not report.get('candidate_source_bytes_verified'):errors.append('Candidate source bytes not verified')
    if report.get('version')!='1.2.0-preinstall' or report.get('test_generation')!=14 or not report.get('hid_enabled'):errors.append('Complete 1.2.0-preinstall hardware run required')
    if report.get('fatal') or report.get('trace_restore_error') or report.get('interrupted') or not report.get('complete'):errors.append('Incomplete/failed run')
    if not report.get('baseline',{}).get('all_checks_passed'):errors.append('Baseline failed or absent')
    errors += ['Missing/failed '+name for name in REQUIRED if checks.get(name,{}).get('passed') is not True]
    if any(v.get('status')!='passed' for v in checks.values()):errors.append('A runnable check failed or was not executed')
    restored=checks.get('full_flash_restore',{}).get('result',{});backup=report.get('backup',{})
    if restored.get('all_131072_bytes_restored') is not True or restored.get('sha256')!=backup.get('sha256') or restored.get('status')!=backup.get('status'):errors.append('Full original Flash/status restore not proven')
    if checks.get('lab_return',{}).get('result',{}).get('abi')!=7:errors.append('Lab ABI7 return not proven')
    return {'passed':not errors,'errors':errors,'scope':'staged source-bound root, signed workspace fixture, USB and components; first actual production boot still untested','production_boot_proven':False}

REQUIRED+=('p256-rpc/p256_canonical_point_rejection','p256-runtime/p256_canonical_point_rejection')

REQUIRED+=('factory_info_shadow_readback','flash_capability_readback')

REQUIRED+=('production_unused_stack_cleanup','production_hardware_aes128','read_only_security_configuration','shared_xip_runtime','supply_temperature_observations','deep_sleep_timer_wake','retention32k_timer_wake')

REQUIRED+=tuple('shared_xip_runtime/'+name for name in ('public','sign','verify','ecdh','sha256','hmac'))

REQUIRED+=('production_timer_domains','workspace_root/timer_progress')+tuple(label+'/timer_progress' for label in ('resident-hid','minimal-runtime','fixed-xip-runtime','p256-runtime','ed25519-runtime','symmetric-runtime','sha-runtime'))

REQUIRED+=tuple(label+'/fixed_credential_aes256_ccm' for label in ('symmetric-rpc','symmetric-runtime'))
