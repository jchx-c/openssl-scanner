"""Tests for HiTLS compat integration into source report pipeline."""

import json
import os
import sys
import tempfile
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from openssl_scanner.hitls_compat import HiTLSCompat
from openssl_scanner.source_analyzer import CallSite, SourceScanResult
from openssl_scanner.source_exporter import (
    SourceExcelExporter, SourceJsonExporter, SourceMergeExporter,
)

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), 'fixtures', 'test_hitls_compat.json'
)


def _make_compat():
    compat = HiTLSCompat()
    compat.load(FIXTURE_PATH)
    return compat


def _make_result(target="/test/src"):
    return SourceScanResult(
        target=target,
        scan_time="2026-03-12T10:00:00",
        tool_version="1.0.0",
        total_files_scanned=2,
        files_with_calls=1,
        total_call_sites=3,
        unique_symbols=["SSL_CTX_new", "EVP_DigestInit_ex", "ENGINE_init"],
        symbols_by_category={"ssl_core": ["SSL_CTX_new"],
                             "crypto_evp": ["EVP_DigestInit_ex"],
                             "crypto_engine": ["ENGINE_init"]},
        call_sites=[
            CallSite(file_path="/test/src/main.c", file_name="main.c",
                     caller_function="init_tls", line_number=10, column=4,
                     ossl_symbol="SSL_CTX_new", category="ssl_core",
                     call_args="(TLS_method())", language="c"),
            CallSite(file_path="/test/src/main.c", file_name="main.c",
                     caller_function="do_hash", line_number=20, column=4,
                     ossl_symbol="EVP_DigestInit_ex", category="crypto_evp",
                     call_args="(ctx, EVP_sha256(), NULL)", language="c"),
            CallSite(file_path="/test/src/eng.c", file_name="eng.c",
                     caller_function="setup_eng", line_number=5, column=4,
                     ossl_symbol="ENGINE_init", category="crypto_engine",
                     call_args="(e)", language="c"),
        ],
        errors=[],
    )


@pytest.mark.parametrize('report', ['json', 'xlsx', 'merge-json', 'merge-xlsx', 'merged-json'])
def test_reports_show_migration_guides_and_declarations(tmp_path, report):
    result = _make_result()
    result.call_sites = [
        CallSite(path, 'main.c', caller, i, 1, symbol, category, '()', 'c')
        for i, (path, caller, symbol, category) in enumerate([
            ('main.c', 'keygen', 'BN_new', 'crypto_bn'),
            ('main.c', 'keygen', 'RSA_generate_key_ex', 'crypto_rsa'),
            ('main.c', 'arithmetic', 'BN_new', 'crypto_bn'),
            ('other.c', 'keygen', 'BN_new', 'crypto_bn'),
            ('main.c', '<unknown>', 'BN_new', 'crypto_bn'),
            ('main.c', '<unknown>', 'DH_new', 'crypto_dh'),
            ('main.c', 'hash', 'SHA256_Init', 'crypto_hash'),
            ('main.c', 'tls', 'SSL_CTX_new', 'ssl_core'),
            ('main.c', 'decode', 'PEM_read_bio_RSAPrivateKey', 'encoding'),
            ('main.c', 'arithmetic', 'BN_lshift', 'crypto_bn'),
            ('main.c', 'keygen', 'BN_custom', 'SELF'),
            ('main.c', 'random', 'RAND_bytes', 'crypto_rand'),
            ('main.c', 'encrypt', 'CMS_encrypt', 'crypto_cms'),
        ], 1)
    ]
    result.unique_symbols = sorted({site.ossl_symbol for site in result.call_sites})
    result.total_call_sites = len(result.call_sites)
    compat = HiTLSCompat()
    compat.load()
    json_path = tmp_path / 'scan.json'
    xlsx_path = tmp_path / 'scan.xlsx'
    merger = SourceMergeExporter()

    if report == 'json':
        rows = json.loads(SourceJsonExporter().export(result, hitls_compat=compat))['call_sites']
    elif report == 'merged-json':
        merger.merge_from_results([('project', result)], str(json_path), hitls_compat=compat)
        rows = json.loads(json_path.read_text())['projects'][0]['call_sites']
    else:
        sheet = 'OpenSSL Call Sites'
        if report == 'xlsx':
            SourceExcelExporter().export(result, str(xlsx_path), hitls_compat=compat)
        else:
            # Merge older reports containing only the original call-site columns.
            merged_path = tmp_path / 'merged.xlsx'
            if report == 'merge-json':
                SourceJsonExporter().export(result, str(json_path))
                merger.merge_from_json([str(json_path)], str(merged_path), hitls_compat=compat)
            else:
                SourceExcelExporter().export(result, str(xlsx_path))
                merger.merge([str(xlsx_path)], str(merged_path), hitls_compat=compat)
            xlsx_path, sheet = merged_path, 'scan'
        from openssl_scanner import _vendor  # noqa: F401
        from openpyxl import load_workbook
        workbook = load_workbook(xlsx_path, read_only=True)
        try:
            headers, *values = workbook[sheet].values
            guide = headers.index('HiTLS Migration Guide')
            declarations = headers.index('HiTLS Declarations')
            args = headers.index('Call Arguments')
            assert all(value[args] == '()' for value in values)
            rows = [
                {'hitls_migration_guide': value[guide],
                 'openhitls_declarations': value[declarations]}
                for value in values
            ]
        finally:
            workbook.close()

    expected = [site.ossl_symbol for site in result.call_sites]
    expected[10] = None
    declarations = rows[0]['openhitls_declarations']
    rand = rows[expected.index('RAND_bytes')]
    cms = rows[expected.index('CMS_encrypt')]
    if report in ('json', 'merged-json'):
        assert [row.get('hitls_migration_guide') for row in rows] == [
            f'#/mapping/{symbol}/migration_guide' if symbol else None for symbol in expected
        ]
        assert '用已初始化的 CRYPT_EAL_Randbytes' in rand['hitls_migration_advice']['scenarios'][0]['replacement']
        assert '保留现有功能路径' in cms['hitls_migration_advice']['scenarios'][0]['replacement']
        assert 'no built-in implementation' in cms['hitls_migration_advice']['notes']
        by_name = {entry['name']: entry for entry in declarations}
        assert by_name['BN_Create']['scenario'] == 'bn_arithmetic'
        assert by_name['BN_Create']['visibility'] == 'internal'
        assert by_name['BN_Create']['parameters'][0]['name'] == 'bits'
        assert by_name['CRYPT_EAL_PkeySetPara']['scenario'] == 'rsa_key_workflow'
    else:
        assert '通过全局或库上下文' in rand['hitls_migration_guide']
        assert '用已初始化的 CRYPT_EAL_Randbytes' in rand['hitls_migration_guide']
        assert '#/mapping/' not in rand['hitls_migration_guide']
        assert '保留现有功能路径' in cms['hitls_migration_guide']
        assert 'no built-in implementation' in cms['hitls_migration_guide']
        assert '[internal] BN_BigNum *BN_Create(uint32_t bits);' in declarations
        assert '生成 RSA 密钥' in declarations
        assert 'CRYPT_EAL_PkeySetPara(' in declarations
    assert not rows[10].get('openhitls_declarations')


def test_builtin_migration_guide_references_resolve():
    path = Path(__file__).resolve().parents[1] / 'src/openssl_scanner/data/hitls_compat.json'
    data = json.loads(path.read_text(encoding='utf-8'))
    catalog = data['migration_guide']
    scenarios = catalog['scenarios']
    declarations = catalog['openhitls_interfaces']
    cfb = data['mapping']['AES_cfb1_encrypt']['evidence']
    assert ('https://github.com/openHiTLS/openhitls/blob/'
            'd9cc8577a5485085b65f15996194ed6cb5ceeb75/include/crypto/crypt_eal_cipher.h#L102'
            in cfb['hitls_decl'])
    assert ('https://github.com/openssl/openssl/blob/openssl-3.0.9/crypto/aes/aes_cfb.c#L35'
            in cfb['openssl_impl'])

    bn = data['mapping']['BN_bin2bn']['migration_guide']
    assert bn['deprecated_in_openssl_3_0'] is False
    assert {'bn_arithmetic', 'rsa_key_workflow'} <= {item['id'] for item in bn['scenarios']}
    assert declarations['BN_Bin2Bn']['visibility'] == 'internal'
    bn_choices = {item['id']: item['openhitls_declarations'] for item in bn['scenarios']}
    assert next(api for api in bn_choices['bn_arithmetic'] if api['name'] == 'BN_Bin2Bn')['visibility'] == 'internal'
    assert 'CRYPT_EAL_PkeySetPub' in {api['name'] for api in bn_choices['rsa_key_workflow']}
    assert data['mapping']['RSA_sign']['migration_guide']['deprecated_in_openssl_3_0'] is True
    assert 'CRYPT_EAL_PkeySignData' in scenarios['rsa_key_workflow']['openhitls_interfaces']
    rsa = data['mapping']['RSA_sign']['migration_guide']['scenarios']
    prehashed = {api['name']: api for api in rsa[0]['openhitls_declarations']}
    params = {param['name']: param for param in prehashed['CRYPT_EAL_PkeySignData']['parameters']}
    assert params['hash']['direction'] == 'IN'
    assert params['signLen']['description']
    assert 'CRYPT_EAL_PkeySignData' not in {api['name'] for api in rsa[1]['openhitls_declarations']}
    assert data['mapping']['CMS_encrypt']['migration_guide']['scenarios'][0]['openhitls_declarations'] == []

    assert data['mapping']['SSL_CTX_new']['migration_guide']['deprecated_in_openssl_3_0'] is False
    assert data['mapping']['SSL_get_peer_certificate']['migration_guide']['deprecated_in_openssl_3_0'] is True
    assert data['mapping']['EVP_DigestSqueeze']['migration_guide']['deprecated_in_openssl_3_0'] is None
    coverage = catalog['coverage']
    assert coverage['total'] == len(data['mapping'])
    levels = Counter()
    deprecation = Counter()
    for entry in data['mapping'].values():
        guide = entry['migration_guide']
        evidence = entry.get('evidence', {})
        for key in ('hitls_decl', 'hitls_impl', 'openssl_decl', 'openssl_impl'):
            assert all(url.startswith('https://') for url in evidence.get(key, []))
        deprecated = guide['deprecated_in_openssl_3_0']
        assert deprecated is None or isinstance(deprecated, bool)
        deprecation[deprecated] += 1
        levels[guide.get('guidance_level', 'scenario')] += 1
        assert guide['deprecation_evidence']
        assert guide['function']
        assert guide['scenarios']
        for choice in guide['scenarios']:
            scenario = scenarios[choice['id']]
            assert choice.get('when', scenario['when'])
            assert choice.get('replacement') or scenario.get('replacement')
            assert all(name in declarations for name in choice.get('openhitls_interfaces', []))
            inline = choice['openhitls_declarations']
            assert len({api['name'] for api in inline}) == len(inline)
            assert all(api['name'] in api['declaration'] for api in inline)
            for api in inline:
                assert api['header'].startswith('https://github.com/openHiTLS/openhitls/blob/')
                if api['name'] in declarations:
                    assert api['declaration'] == declarations[api['name']]['declaration']
    assert coverage['scenario'] == levels['scenario']
    assert coverage['compatibility'] == levels['compatibility']
    assert coverage['deprecated'] == deprecation[True]
    assert coverage['not_deprecated_in_3_0'] == deprecation[False]
    assert coverage['undetermined'] == deprecation[None]
    for scenario in scenarios.values():
        assert scenario['demo'] is None or scenario['demo']
        if scenario['demo'] and 'source_path' in scenario['demo']:
            stored = catalog['upstream_demos'][scenario['demo']['upstream_id']]
            assert stored['source_path'] == scenario['demo']['source_path']
            assert stored['source_path'].startswith('https://github.com/openHiTLS/openhitls/blob/')
            assert stored['code']
        for name in scenario['openhitls_interfaces']:
            assert f'{name}(' in declarations[name]['declaration']


class TestExcelWithHiTLS:

    def test_xlsx_with_hitls_has_extra_columns(self):
        compat = _make_compat()
        result = _make_result()
        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as f:
            path = f.name
        try:
            SourceExcelExporter().export(result, path, hitls_compat=compat)
            from openssl_scanner import _vendor  # noqa: F401
            from openpyxl import load_workbook
            wb = load_workbook(path, read_only=True)
            ws = wb["OpenSSL Call Sites"]
            headers = [cell.value for cell in next(ws.iter_rows(max_row=1))]
            assert "HiTLS Status" in headers
            assert "HiTLS Replacement" in headers
            hi_idx = headers.index("HiTLS Status")
            he_idx = headers.index("HiTLS Replacement")
            assert hi_idx == 6
            assert he_idx == 7

            row2 = [cell.value for cell in list(ws.iter_rows(min_row=2, max_row=2))[0]]
            assert row2[hi_idx] == "available"
            assert row2[he_idx] == "HITLS_CFG_NewTLSConfig"

            ws_sym = wb["Symbol Summary"]
            sym_headers = [cell.value for cell in next(ws_sym.iter_rows(max_row=1))]
            assert "HiTLS Status" in sym_headers
            assert "HiTLS Replacement" in sym_headers

            ws_cov = wb["HiTLS Coverage"]
            coverage_rows = list(ws_cov.iter_rows(values_only=True))
            assert coverage_rows[0] == ("Metric", "Value")
            assert ("Requirements", 0) in coverage_rows
            assert ("Direct Replace Ratio (%)", 66.67) in coverage_rows
            assert ("Direct+Partial Replace Ratio (%)", 66.67) in coverage_rows
            wb.close()
        finally:
            os.unlink(path)

    def test_xlsx_without_hitls_no_extra_columns(self):
        result = _make_result()
        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as f:
            path = f.name
        try:
            SourceExcelExporter().export(result, path)
            from openssl_scanner import _vendor  # noqa: F401
            from openpyxl import load_workbook
            wb = load_workbook(path, read_only=True)
            ws = wb["OpenSSL Call Sites"]
            headers = [cell.value for cell in next(ws.iter_rows(max_row=1))]
            assert "HiTLS Status" not in headers
            assert "HiTLS Replacement" not in headers
            assert "Detection" not in headers
            assert len(headers) == 7
            assert "HiTLS Coverage" not in wb.sheetnames
            wb.close()
        finally:
            os.unlink(path)


class TestJsonWithHiTLS:

    def test_json_with_hitls_has_fields(self):
        compat = _make_compat()
        result = _make_result()
        json_str = SourceJsonExporter().export(result, hitls_compat=compat)
        data = json.loads(json_str)

        cs0 = data['call_sites'][0]
        assert cs0['hitls_status'] == 'available'
        assert cs0['hitls_equiv'] == 'HITLS_CFG_NewTLSConfig'
        assert cs0['hitls_replacement'] == 'HITLS_CFG_NewTLSConfig'

        cs1 = data['call_sites'][1]
        assert cs1['hitls_status'] == 'available'
        assert cs1['hitls_equiv'] == 'CRYPT_EAL_MdInit'
        assert cs1['hitls_replacement'] == 'CRYPT_EAL_MdInit'

        cs2 = data['call_sites'][2]
        assert cs2['hitls_status'] == 'not_available'
        assert cs2['hitls_equiv'] is None
        assert cs2['hitls_replacement'] is None

        cov = data['summary']['hitls_coverage']
        assert cov['available'] == 2
        assert cov['partial'] == 0
        assert cov['not_available'] == 1
        assert cov['unknown'] == 0
        assert data['summary']['hitls_direct_replace_ratio'] == 66.67
        assert data['summary']['hitls_direct_or_partial_replace_ratio'] == 66.67

    def test_json_without_hitls_no_fields(self):
        result = _make_result()
        json_str = SourceJsonExporter().export(result)
        data = json.loads(json_str)
        assert 'hitls_status' not in data['call_sites'][0]
        assert 'hitls_replacement' not in data['call_sites'][0]
        assert 'hitls_coverage' not in data['summary']

    @pytest.mark.parametrize(('symbol', 'replacement'), [
        ('RSA_sign', 'CRYPT_EAL_PkeySignData'),
        ('RSA_verify', 'CRYPT_EAL_PkeyVerifyData'),
    ])
    def test_rsa_migration_uses_prehashed_api(self, symbol, replacement):
        compat = HiTLSCompat()
        compat.load()
        entry = compat.lookup_entry(symbol)
        assert entry['hitls'].startswith(f'{replacement}(')
        assert 'CRYPT_CTRL_SET_RSA_EMSA_PKCSV15' in entry['notes']


class TestMergeWithHiTLS:

    def test_merge_from_json_with_hitls(self):
        compat = _make_compat()
        result = _make_result()

        with tempfile.TemporaryDirectory() as tmp:
            json_path = os.path.join(tmp, 'proj.json')
            SourceJsonExporter().export(result, json_path)

            xlsx_path = os.path.join(tmp, 'merged.xlsx')
            merger = SourceMergeExporter()
            merger.merge_from_json([json_path], xlsx_path,
                                   hitls_compat=compat)

            from openssl_scanner import _vendor  # noqa: F401
            from openpyxl import load_workbook
            wb = load_workbook(xlsx_path, read_only=True)
            ws_sym = wb["Symbol Summary"]
            sym_headers = [cell.value for cell in next(ws_sym.iter_rows(max_row=1))]
            assert "HiTLS Status" in sym_headers
            assert "HiTLS Replacement" in sym_headers
            assert "HiTLS Coverage" in wb.sheetnames
            wb.close()

    def test_merge_from_json_without_hitls(self):
        result = _make_result()

        with tempfile.TemporaryDirectory() as tmp:
            json_path = os.path.join(tmp, 'proj.json')
            SourceJsonExporter().export(result, json_path)

            xlsx_path = os.path.join(tmp, 'merged.xlsx')
            merger = SourceMergeExporter()
            merger.merge_from_json([json_path], xlsx_path)

            from openssl_scanner import _vendor  # noqa: F401
            from openpyxl import load_workbook
            wb = load_workbook(xlsx_path, read_only=True)
            ws_sym = wb["Symbol Summary"]
            sym_headers = [cell.value for cell in next(ws_sym.iter_rows(max_row=1))]
            assert "HiTLS Status" not in sym_headers
            wb.close()


class TestDiffWithHiTLS:

    def test_diff_xlsx_with_hitls(self):
        from openssl_scanner.source_diff import (
            DiffResult, ProjectDelta, SymbolDelta, DiffStatus,
            MetricDelta, SourceDiffExcelExporter,
        )

        compat = _make_compat()
        pd = ProjectDelta(
            project="test",
            metrics=[MetricDelta("total_call_sites", 2, 3, 1)],
            symbol_delta=[
                SymbolDelta(DiffStatus.ADDED, "SSL_CTX_new", "ssl_core", 0, 5),
                SymbolDelta(DiffStatus.REMOVED, "ENGINE_init", "crypto_engine", 3, 0),
            ],
            has_call_site_changes=True,
        )
        result = DiffResult(old_label="old.json", new_label="new.json",
                            projects=[pd])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as f:
            path = f.name
        try:
            SourceDiffExcelExporter(hitls_compat=compat).export(result, path)
            from openssl_scanner import _vendor  # noqa: F401
            from openpyxl import load_workbook
            wb = load_workbook(path, read_only=True)
            ws = wb["Symbol Delta"]
            headers = [cell.value for cell in next(ws.iter_rows(max_row=1))]
            assert "HiTLS Status" in headers
            assert "HiTLS Equivalent" in headers

            row2 = [cell.value for cell in list(ws.iter_rows(min_row=2, max_row=2))[0]]
            hi_idx = headers.index("HiTLS Status")
            assert row2[hi_idx] in ('available', 'not_available', 'partial', 'requirements', 'unknown')
            wb.close()
        finally:
            os.unlink(path)

    def test_diff_xlsx_without_hitls(self):
        from openssl_scanner.source_diff import (
            DiffResult, ProjectDelta, SymbolDelta, DiffStatus,
            MetricDelta, SourceDiffExcelExporter,
        )

        pd = ProjectDelta(
            project="test",
            metrics=[MetricDelta("total_call_sites", 2, 3, 1)],
            symbol_delta=[
                SymbolDelta(DiffStatus.ADDED, "SSL_CTX_new", "ssl_core", 0, 5),
            ],
            has_call_site_changes=True,
        )
        result = DiffResult(old_label="old.json", new_label="new.json",
                            projects=[pd])

        with tempfile.NamedTemporaryFile(suffix='.xlsx', delete=False) as f:
            path = f.name
        try:
            SourceDiffExcelExporter().export(result, path)
            from openssl_scanner import _vendor  # noqa: F401
            from openpyxl import load_workbook
            wb = load_workbook(path, read_only=True)
            ws = wb["Symbol Delta"]
            headers = [cell.value for cell in next(ws.iter_rows(max_row=1))]
            assert "HiTLS Status" not in headers
            wb.close()
        finally:
            os.unlink(path)

    def test_diff_json_with_hitls(self):
        from openssl_scanner.source_diff import (
            DiffResult, ProjectDelta, SymbolDelta, DiffStatus,
            MetricDelta, SourceDiffJsonExporter,
        )

        compat = _make_compat()
        pd = ProjectDelta(
            project="test",
            metrics=[MetricDelta("total_call_sites", 2, 3, 1)],
            symbol_delta=[
                SymbolDelta(DiffStatus.ADDED, "SSL_CTX_new", "ssl_core", 0, 5),
            ],
            has_call_site_changes=True,
        )
        result = DiffResult(old_label="old.json", new_label="new.json",
                            projects=[pd])

        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as f:
            path = f.name
        try:
            SourceDiffJsonExporter(hitls_compat=compat).export(result, path)
            with open(path) as f:
                data = json.load(f)
            sd = data['symbol_delta'][0]
            assert sd['hitls_status'] == 'available'
            assert sd['hitls_equiv'] == 'HITLS_CFG_NewTLSConfig'
        finally:
            os.unlink(path)

    def test_diff_json_without_hitls(self):
        from openssl_scanner.source_diff import (
            DiffResult, ProjectDelta, SymbolDelta, DiffStatus,
            MetricDelta, SourceDiffJsonExporter,
        )

        pd = ProjectDelta(
            project="test",
            metrics=[MetricDelta("total_call_sites", 2, 3, 1)],
            symbol_delta=[
                SymbolDelta(DiffStatus.ADDED, "SSL_CTX_new", "ssl_core", 0, 5),
            ],
            has_call_site_changes=True,
        )
        result = DiffResult(old_label="old.json", new_label="new.json",
                            projects=[pd])

        with tempfile.NamedTemporaryFile(suffix='.json', delete=False) as f:
            path = f.name
        try:
            SourceDiffJsonExporter().export(result, path)
            with open(path) as f:
                data = json.load(f)
            sd = data['symbol_delta'][0]
            assert 'hitls_status' not in sd
        finally:
            os.unlink(path)


class TestLoadHiTLSCompat:
    """GAP-1: Test _load_hitls_compat() CLI helper."""

    def test_disabled_returns_none(self):
        from openssl_scanner.__main__ import _load_hitls_compat
        args = SimpleNamespace(hitls_compat=False, hitls_map=None)
        assert _load_hitls_compat(args) is None

    def test_enabled_loads_builtin(self):
        from openssl_scanner.__main__ import _load_hitls_compat
        args = SimpleNamespace(hitls_compat=True, hitls_map=None)
        compat = _load_hitls_compat(args)
        assert compat is not None
        assert compat.is_loaded()

    def test_custom_path(self):
        from openssl_scanner.__main__ import _load_hitls_compat
        args = SimpleNamespace(hitls_compat=True, hitls_map=FIXTURE_PATH)
        compat = _load_hitls_compat(args)
        assert compat is not None
        status, _ = compat.lookup('SSL_CTX_new')
        assert status == 'available'

    def test_bad_path_raises(self):
        from openssl_scanner.__main__ import _load_hitls_compat
        args = SimpleNamespace(hitls_compat=True, hitls_map='/nonexistent.json')
        with pytest.raises(FileNotFoundError):
            _load_hitls_compat(args)


class TestMergeXlsxWithHiTLS:
    """GAP-3: Test merge() XLSX-to-XLSX path with HiTLS."""

    def test_merge_xlsx_with_hitls(self):
        compat = _make_compat()
        result = _make_result()

        with tempfile.TemporaryDirectory() as tmp:
            xlsx_path = os.path.join(tmp, 'proj.xlsx')
            SourceExcelExporter().export(result, xlsx_path)

            merged_path = os.path.join(tmp, 'merged.xlsx')
            merger = SourceMergeExporter()
            merger.merge([xlsx_path], merged_path, hitls_compat=compat)

            from openssl_scanner import _vendor  # noqa: F401
            from openpyxl import load_workbook
            wb = load_workbook(merged_path, read_only=True)
            ws_sym = wb["Symbol Summary"]
            headers = [cell.value for cell in next(ws_sym.iter_rows(max_row=1))]
            assert "HiTLS Status" in headers
            assert "HiTLS Replacement" in headers
            assert "HiTLS Coverage" in wb.sheetnames
            wb.close()


class TestRemergeHiTLSXlsx:
    """BUG-3: Re-merging HiTLS-enabled XLSX should not corrupt columns."""

    def test_remerge_hitls_xlsx_preserves_call_args(self):
        compat = _make_compat()
        result = _make_result()

        with tempfile.TemporaryDirectory() as tmp:
            xlsx_path = os.path.join(tmp, 'proj.xlsx')
            SourceExcelExporter().export(result, xlsx_path, hitls_compat=compat)

            merged_path = os.path.join(tmp, 'merged.xlsx')
            merger = SourceMergeExporter()
            merger.merge([xlsx_path], merged_path)

            from openssl_scanner import _vendor  # noqa: F401
            from openpyxl import load_workbook
            wb = load_workbook(merged_path, read_only=True)
            ws = wb[wb.sheetnames[1]]
            row2 = [cell.value for cell in
                    list(ws.iter_rows(min_row=2, max_row=2))[0]]
            assert "(TLS_method())" in str(row2), (
                f"call_args lost after re-merge: {row2}")
            wb.close()
