"""Internal implementations and pending public API requirements."""

from collections import Counter
import json
from pathlib import Path

import pytest

from openssl_scanner.hitls_compat import HiTLSCompat


DATA_DIR = Path(__file__).resolve().parents[1] / 'src' / 'openssl_scanner' / 'data'


@pytest.mark.parametrize('symbol,implementation', [
    ('BN_add', 'BN_Add'),
    ('BN_new', 'BN_Create'),
    ('BN_mod_exp', 'BN_ModExp'),
    ('EC_POINT_new', 'ECC_NewPoint'),
    ('EC_POINT_mul', 'ECC_PointMul'),
    ('SSL_SESSION_get_time', 'SESS_GetStartTime'),
    ('ASN1_STRING_to_UTF8', 'BSL_ASN1_ToUtf8String'),
    ('OPENSSL_LH_new', 'BSL_HASH_Create'),
    ('BN_mod_exp_mont_consttime', 'BN_MontExp'),
    ('BN_mod_exp_mont_consttime_x2', 'BN_MontExp'),
    ('BN_set_negative', 'BN_SetSign'),
    ('BN_nist_mod_256', 'ModNistP256'),
    ('DSA_generate_key', 'CRYPT_DSA_Gen'),
    ('DSA_sign', 'CRYPT_DSA_SignData'),
    ('DSA_generate_parameters_ex', 'CryptDsaFips1864GenParams'),
    ('i2d_CMS_ContentInfo', 'HITLS_CMS_GenBuff'),
    ('SSL_CTX_add_session', 'SESSMGR_InsertSession'),
])
def test_internal_capability_requires_public_api(symbol, implementation):
    compat = HiTLSCompat()
    compat.load()
    entry = compat.lookup_entry(symbol)
    assert entry['status'] == 'requirements'
    assert implementation in entry['hitls']
    assert entry['availability_basis'] == 'internal_implementation'
    assert entry['public_api_status'] == 'needs_exposure'


@pytest.mark.parametrize('symbol,status', [
    ('BN_GF2m_mod_mul', 'requirements'),
    ('BN_BLINDING_lock', 'not_available'),
    ('BN_get_rfc2409_prime_768', 'not_available'),
    ('ENGINE_by_id', 'not_available'),
    ('OSSL_CMP_CTX_new', 'requirements'),
    ('SSL_SESSION_get_ticket_lifetime_hint', 'not_available'),
])
def test_missing_capability_is_not_promoted(symbol, status):
    compat = HiTLSCompat()
    compat.load()
    assert compat.lookup(symbol) == (status, None)


def test_public_api_backlog_matches_promoted_entries():
    data = json.loads((DATA_DIR / 'hitls_compat.json').read_text(encoding='utf-8'))
    backlog = json.loads((DATA_DIR / 'hitls_required_capabilities.json').read_text(encoding='utf-8'))
    requirements = backlog['requirements']
    promoted = {key: value for key, value in data['mapping'].items()
                if value.get('availability_basis') == 'internal_implementation'}
    assert promoted
    assert set(requirements) == set(promoted)
    assert backlog['total_interfaces'] == len(requirements)
    assert backlog['source_revision']
    for symbol, requirement in requirements.items():
        assert promoted[symbol]['status'] == 'requirements'
        assert requirement['status'] == 'pending'
        assert requirement['internal_apis']
        assert requirement['required_work']
        assert requirement['source_evidence']
        assert requirement['previous_status'] == 'not_available'
        assert requirement['previous_notes']
        assert promoted[symbol]['hitls'] == requirement['hitls']
        assert promoted[symbol]['required_capability'] == (
            'hitls_required_capabilities.json#/requirements/' + symbol)
        for api in requirement['internal_apis']:
            assert any(item['symbol'] == api for item in requirement['source_evidence'])
    assert data['total_mapped'] == len(data['mapping'])
    assert data['coverage'] == dict(Counter(entry['status'] for entry in data['mapping'].values()))
