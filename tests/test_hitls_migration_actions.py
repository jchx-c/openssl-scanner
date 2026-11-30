"""Migration actions for obsolete OpenSSL calls."""

import json
from pathlib import Path

import pytest

from openssl_scanner.hitls_compat import HiTLSCompat
from openssl_scanner.source_analyzer import CallSite, SourceScanResult
from openssl_scanner.source_exporter import SourceExcelExporter, SourceJsonExporter


REMOVABLE = (
    'EVP_cleanup', 'CRYPTO_cleanup_all_ex_data', 'ERR_free_strings',
    'ENGINE_cleanup', 'CONF_modules_free', 'SSL_COMP_free_compression_methods',
    'ERR_remove_state', 'ERR_remove_thread_state', 'CRYPTO_set_locking_callback',
    'CRYPTO_set_id_callback', 'CRYPTO_THREADID_set_numeric',
    'RAND_cleanup', 'OPENSSL_malloc_init',
)
CONSTANT_RETURNS = {
    'CRYPTO_num_locks': 1,
    'CRYPTO_get_locking_callback': None,
    'CRYPTO_THREADID_set_callback': 0,
}


@pytest.fixture
def compat():
    mapping = HiTLSCompat()
    mapping.load()
    return mapping


@pytest.mark.parametrize('symbol', REMOVABLE)
def test_no_op_call_needs_no_hitls_capability(compat, symbol):
    entry = compat.lookup_entry(symbol)
    assert entry['status'] == 'available'
    assert entry['migration_action'] == 'remove'
    assert entry['availability_basis'] == 'openssl_no_op'
    assert entry['public_api_status'] == 'not_required'
    assert 'remove call' in entry['hitls']
    assert 'OpenSSL >= 1.1.0' in entry['hitls']
    assert entry['migration_conditions']
    assert '1.0.x' in ' '.join(entry['migration_conditions'])
    assert entry['migration_evidence']['revision']


@pytest.mark.parametrize('symbol,value', CONSTANT_RETURNS.items())
def test_constant_result_requires_caller_refactoring(compat, symbol, value):
    entry = compat.lookup_entry(symbol)
    assert entry['status'] == 'partial'
    assert entry['migration_action'] == 'refactor'
    assert entry['legacy_return_value'] == value
    assert entry['public_api_status'] == 'not_required'
    assert entry['migration_conditions']
    assert 'drop call' not in entry['hitls']


@pytest.mark.parametrize('symbol', [
    'SSL_library_init', 'OpenSSL_add_all_algorithms', 'SSL_load_error_strings',
])
def test_initialization_still_requires_replacement(compat, symbol):
    entry = compat.lookup_entry(symbol)
    assert entry['status'] == 'partial'
    assert entry['migration_action'] == 'replace'
    assert entry['migration_conditions']
    assert 'Init' in entry['hitls']


def test_migration_actions_do_not_add_public_api_requirements(compat):
    path = (Path(__file__).resolve().parents[1] / 'src' / 'openssl_scanner'
            / 'data' / 'hitls_required_capabilities.json')
    requirements = json.loads(path.read_text(encoding='utf-8'))['requirements']
    symbols = set(REMOVABLE) | set(CONSTANT_RETURNS)
    assert not symbols.intersection(requirements)
    assert all('required_capability' not in compat.lookup_entry(s) for s in symbols)
    assert compat.get_coverage_stats(symbols | {'ENGINE_by_id'}) == {
        'available': 13, 'partial': 3, 'requirements': 0,
        'not_available': 1, 'unknown': 0,
    }


@pytest.mark.parametrize('format_name', ['json', 'xlsx'])
def test_report_explains_removal_and_version_condition(compat, tmp_path, format_name):
    result = SourceScanResult(
        target='/test/src', scan_time='2026-11-30T00:00:00', tool_version='1.0.0',
        total_files_scanned=1, files_with_calls=1, total_call_sites=1,
        unique_symbols=['ENGINE_cleanup'],
        symbols_by_category={'crypto_engine': ['ENGINE_cleanup']},
        call_sites=[CallSite(
            file_path='/test/src/main.c', file_name='main.c',
            caller_function='cleanup', line_number=10, column=4,
            ossl_symbol='ENGINE_cleanup', category='crypto_engine',
            call_args='()', language='c',
        )], errors=[],
    )
    if format_name == 'json':
        data = json.loads(SourceJsonExporter().export(result, hitls_compat=compat))
        status = data['call_sites'][0]['hitls_status']
        replacement = data['call_sites'][0]['hitls_replacement']
    else:
        path = tmp_path / 'report.xlsx'
        SourceExcelExporter().export(result, str(path), hitls_compat=compat)
        from openpyxl import load_workbook
        workbook = load_workbook(path, read_only=True)
        try:
            headers, values = list(workbook['OpenSSL Call Sites'].values)
            row = dict(zip(headers, values))
            status = row['HiTLS Status']
            replacement = row['HiTLS Replacement']
        finally:
            workbook.close()
    assert status == 'available'
    assert 'remove call' in replacement
    assert 'OpenSSL >= 1.1.0' in replacement
