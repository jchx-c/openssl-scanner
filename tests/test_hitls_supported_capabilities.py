"""Source-backed capability corrections and implementation backlog."""

import json
from pathlib import Path

import pytest

from openssl_scanner.hitls_compat import HiTLSCompat


DATA = Path(__file__).resolve().parents[1] / 'src' / 'openssl_scanner' / 'data'


@pytest.mark.parametrize('symbol,status,implementation', [
    ('OCSP_REQUEST_new', 'available', 'HITLS_OCSP_ReqNew'),
    ('OCSP_basic_verify', 'partial', 'HITLS_OCSP_BasicRespVerify'),
    ('OCSP_response_status', 'available', 'HITLS_OCSP_RespCtrl'),
    ('OCSP_response_get1_basic', 'partial', 'HITLS_OCSP_RespCtrl'),
    ('OCSP_check_nonce', 'partial', 'HITLS_OCSP_CheckNonce'),
    ('d2i_OCSP_RESPONSE', 'partial', 'HITLS_OCSP_RespParseBuff'),
    ('OCSP_sendreq_nbio', 'partial', 'HITLS_OCSP_HttpReqCtxExchange'),
    ('ASYNC_start_job', 'partial', 'BSL_ASYNC_StartTask'),
    ('ASYNC_WAIT_CTX_get_changed_fds', 'partial', 'BSL_ASYNC_NotifyCtxGetChangedNotifySources'),
    ('ASYNC_WAIT_CTX_free', 'available', 'BSL_ASYNC_NotifyCtxFree'),
    ('EVP_des_cbc', 'partial', 'CRYPT_CIPHER_DES_CBC'),
    ('EVP_des_ede3_cfb8', 'partial', 'CRYPT_CIPHER_TDES_CFB'),
    ('EVP_blake2s256', 'partial', 'CRYPT_MD_BLAKE2S256'),
    ('DES_set_odd_parity', 'requirements', 'CRYPT_DES_SetKeyOddParity'),
])
def test_existing_implementation_is_no_longer_missing(symbol, status, implementation):
    compat = HiTLSCompat()
    compat.load()
    entry = compat.lookup_entry(symbol)
    assert entry['status'] == status
    assert implementation in entry['hitls']
    assert entry['capability_status'] == 'implemented'
    assert entry['source_evidence']
    assert entry['notes']


@pytest.mark.parametrize('symbol,status', [
    ('OCSP_BASICRESP_it', 'not_available'),
    ('ASYNC_set_mem_functions', 'not_available'),
    ('DES_fcrypt', 'not_available'),
    ('EVP_blake2b512', 'requirements'),
    ('EVP_des_ede3_wrap', 'not_available'),
    ('CMS_encrypt', 'requirements'),
])
def test_family_support_does_not_promote_unsupported_contracts(symbol, status):
    compat = HiTLSCompat()
    compat.load()
    assert compat.lookup(symbol) == (status, None)


@pytest.mark.parametrize('symbol,capability', [
    ('OSSL_CMP_exec_certreq', 'cmp_crmf'),
    ('TS_RESP_create_response', 'timestamp_protocol'),
    ('SCT_validate', 'certificate_transparency'),
    ('SSL_dane_enable', 'dane'),
    ('SRP_create_verifier', 'srp'),
    ('CMS_encrypt', 'cms_envelopes_smime'),
    ('BN_GF2m_mod_mul', 'binary_field_ecc'),
    ('RSA_generate_multi_prime_key', 'multi_prime_rsa'),
    ('CRYPTO_secure_malloc_init', 'secure_heap'),
    ('EVP_aes_128_ocb', 'aes_ocb'),
    ('EVP_rc4', 'legacy_ciphers'),
    ('EVP_blake2b512', 'legacy_digests'),
])
def test_missing_implementation_has_a_concrete_requirement(symbol, capability):
    data = json.loads((DATA / 'hitls_compat.json').read_text(encoding='utf-8'))
    backlog = json.loads((DATA / 'hitls_required_capabilities.json').read_text(encoding='utf-8'))
    requirement = backlog['missing_capabilities'][capability]
    entry = data['mapping'][symbol]
    assert entry['status'] == 'requirements'
    assert entry['capability_status'] == 'missing'
    assert entry['required_capability'] == (
        'hitls_required_capabilities.json#/missing_capabilities/' + capability)
    assert requirement['requirement_type'] == 'implementation'
    assert requirement['status'] == 'pending'
    assert symbol in requirement['openssl_interfaces']
    assert requirement['required_work']
    assert requirement['source_evidence']


def test_exposure_and_implementation_backlogs_are_distinct():
    data = json.loads((DATA / 'hitls_compat.json').read_text(encoding='utf-8'))
    backlog = json.loads((DATA / 'hitls_required_capabilities.json').read_text(encoding='utf-8'))
    assert backlog['schema_version'] == 2
    assert backlog['mapping_version'] == data['version']
    missing = backlog['missing_capabilities']
    assert backlog['total_missing_capabilities'] == len(missing)
    missing_symbols = set()
    for key, requirement in missing.items():
        for symbol in requirement['openssl_interfaces']:
            assert symbol not in missing_symbols
            missing_symbols.add(symbol)
            entry = data['mapping'][symbol]
            assert entry['status'] == 'requirements'
            assert entry['required_capability'].endswith('/missing_capabilities/' + key)
    assert backlog['total_missing_interfaces'] == len(missing_symbols)
    assert not missing_symbols.intersection(backlog['requirements'])
    assert backlog['total_required_interfaces'] == len(missing_symbols) + len(backlog['requirements'])
    for requirement in backlog['requirements'].values():
        assert requirement['requirement_type'] == 'public_api_exposure'
        assert requirement['internal_apis']
    assert 'OCSP_basic_verify' not in missing_symbols
    assert 'EVP_des_cbc' not in missing_symbols
    assert 'ASYNC_start_job' not in missing_symbols
    assert 'EVP_blake2s256' not in missing_symbols
    assert 'ENGINE_cleanup' not in missing_symbols
