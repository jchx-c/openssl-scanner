"""Requirements stay distinct in compatibility data and reports."""

import json
from pathlib import Path

import pytest

from openssl_scanner.hitls_compat import HiTLSCompat
from openssl_scanner.source_analyzer import CallSite, SourceScanResult
from openssl_scanner.source_exporter import (
    SourceExcelExporter,
    SourceJsonExporter,
    SourceMergeExporter,
)
from openssl_scanner.source_summary import SourceSummaryBuilder


def test_builtin_requirements_match_backlog():
    compat = HiTLSCompat()
    compat.load()
    path = (Path(__file__).resolve().parents[1] / 'src' / 'openssl_scanner'
            / 'data' / 'hitls_required_capabilities.json')
    backlog = json.loads(path.read_text(encoding='utf-8'))
    expected = set(backlog['requirements'])
    for requirement in backlog['missing_capabilities'].values():
        expected.update(requirement['openssl_interfaces'])
    entries = compat.get_all_mappings()
    assert len(expected) == backlog['total_required_interfaces']
    assert {s for s, e in entries.items() if e.get('required_capability')} == expected
    assert {s for s, e in entries.items() if e['status'] == 'requirements'} == expected


@pytest.fixture
def requirement_report(tmp_path):
    mapping = {
        'ready': {'status': 'available', 'hitls': 'PublicAPI'},
        'adapt': {'status': 'partial', 'hitls': 'AdaptAPI'},
        'expose': {'status': 'requirements', 'hitls': 'InternalAPI'},
        'implement': {'status': 'requirements', 'hitls': None},
        'unavailable': {'status': 'not_available', 'hitls': None},
    }
    path = tmp_path / 'mapping.json'
    path.write_text(json.dumps({'mapping': mapping}), encoding='utf-8')
    compat = HiTLSCompat()
    compat.load(str(path))
    symbols = list(mapping) + ['unknown']
    calls = symbols + ['expose']
    result = SourceScanResult(
        target='/test/src', scan_time='2026-11-30T00:00:00', tool_version='1.0.0',
        total_files_scanned=1, files_with_calls=1, total_call_sites=len(calls),
        unique_symbols=symbols, symbols_by_category={'crypto': symbols},
        call_sites=[CallSite(
            file_path='/test/src/main.c', file_name='main.c',
            caller_function='main', line_number=i, column=1,
            ossl_symbol=symbol, category='crypto', call_args='()', language='c',
        ) for i, symbol in enumerate(calls, 1)], errors=[],
    )
    return compat, result


def test_coverage_counts_requirements_without_inflating_replacement_ratios(requirement_report):
    compat, result = requirement_report
    assert compat.get_coverage_summary(set(result.unique_symbols)) == {
        'available': 1, 'partial': 1, 'requirements': 2,
        'not_available': 1, 'unknown': 1, 'total_symbols': 6,
        'direct_replace_ratio': 16.67, 'direct_or_partial_replace_ratio': 33.33,
    }
    assert compat.get_coverage_stats(set())['requirements'] == 0


@pytest.mark.parametrize('format_name', ['json', 'xlsx', 'merged_json', 'merged_xlsx'])
def test_reports_preserve_requirements_status_and_counts(requirement_report, tmp_path, format_name):
    compat, result = requirement_report
    path = tmp_path / ('report.' + format_name.split('_')[-1])
    if format_name.startswith('merged_'):
        SourceMergeExporter().merge_from_results(
            [('project', result)], str(path), hitls_compat=compat)
    elif format_name == 'json':
        SourceJsonExporter().export(result, str(path), hitls_compat=compat)
    else:
        SourceExcelExporter().export(result, str(path), hitls_compat=compat)
    if path.suffix == '.json':
        data = json.loads(path.read_text(encoding='utf-8'))
        summary = data['meta'] if format_name == 'merged_json' else data['summary']
        calls = data['projects'][0]['call_sites'] if format_name == 'merged_json' else data['call_sites']
        statuses = {row['ossl_symbol']: row['hitls_status'] for row in calls}
        assert summary['hitls_coverage']['requirements'] == 2
        assert summary['hitls_coverage']['unknown'] == 1
        assert summary['hitls_direct_replace_ratio'] == 16.67
        assert summary['hitls_direct_or_partial_replace_ratio'] == 33.33
    else:
        from openpyxl import load_workbook
        workbook = load_workbook(path, read_only=True)
        try:
            headers, *values = list(workbook['Symbol Summary'].values)
            rows = [dict(zip(headers, row)) for row in values]
            statuses = {row['OpenSSL Symbol']: row['HiTLS Status'] for row in rows}
            coverage = dict(list(workbook['HiTLS Coverage'].values)[1:])
            assert coverage['Requirements'] == 2
            assert coverage['Unknown'] == 1
            assert coverage['Direct Replace Ratio (%)'] == 16.67
            assert coverage['Direct+Partial Replace Ratio (%)'] == 33.33
        finally:
            workbook.close()
    assert statuses['expose'] == 'requirements'
    assert statuses['implement'] == 'requirements'


def test_repository_summary_preserves_requirement_blockers(requirement_report, tmp_path):
    compat, result = requirement_report
    path = tmp_path / 'report.json'
    SourceJsonExporter().export(result, str(path), hitls_compat=compat)
    builder = SourceSummaryBuilder()
    rows, blockers = builder.build_from_inputs([str(path)])
    row = rows[0]
    assert row['待补能力接口数'] == 2
    assert row['待补能力调用点数'] == 3
    assert row['未知接口数'] == row['未知调用点数'] == 1
    assert row['直接替换率(调用点)'] == 14.29
    assert row['直接+部分替换率(调用点)'] == 28.57
    requirements = {b['OpenSSL接口']: b['调用点数'] for b in blockers
                    if b['HiTLS状态'] == 'requirements'}
    assert requirements == {'expose': 2, 'implement': 1}
    output = tmp_path / 'summary.xlsx'
    builder.write_workbook(rows, blockers, str(output))
    from openpyxl import load_workbook
    workbook = load_workbook(output, read_only=True)
    try:
        headers, values = list(workbook['AllRepos'].values)
        exported = dict(zip(headers, values))
        assert exported['待补能力接口数'] == 2
        assert exported['待补能力调用点数'] == 3
    finally:
        workbook.close()
