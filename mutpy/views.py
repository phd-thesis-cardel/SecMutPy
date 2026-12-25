import ast
import datetime
import hashlib
import inspect
import json
import marshal
import os
import re
import statistics
import traceback
from collections import Counter, defaultdict
from difflib import unified_diff

import jinja2
import yaml

from mutpy import codegen, termcolor, utils


class ViewNotifier:
    PREFIX = 'notify_'

    def __init__(self, views):
        self.views = views

    def add_view(self, views):
        self.views.append(views)

    def del_view(self, views):
        self.views.remove(views)

    def notify_all_views(self, notify, *args, **kwargs):
        for views in self.views:
            if hasattr(views, notify):
                attr = getattr(views, notify)
                attr(*args, **kwargs)

    def __getattr__(self, name):
        if name.startswith(ViewNotifier.PREFIX):
            notify = name[len(ViewNotifier.PREFIX):]
            return lambda *args, **kwargs: self.notify_all_views(notify, *args, **kwargs)
        else:
            raise AttributeError(name)


class QuietTextView:

    def __init__(self, colored_output=False):
        self.colored_output = colored_output

    def end(self, score, duration):
        self.level_print('Mutation score {}: {}'.format(
            self.time_format(duration),
            self.decorate('{:.1f}%'.format(score.count()), 'blue', attrs=['bold']),
        ))

    def level_print(self, msg, level=1, ended=True, continuation=False):
        end = "\n" if ended else ""

        if continuation:
            print(msg, end=end)
        else:
            if level == 1:
                prefix = self.decorate('[*]', 'blue')
            elif level == 2:
                prefix = self.decorate('   -', 'cyan')

            print('{} {}'.format(prefix, msg), end=end)

    def decorate(self, text, color=None, on_color=None, attrs=None):
        if self.colored_output:
            return termcolor.colored(text, color, on_color, attrs)
        else:
            return text

    @staticmethod
    def time_format(time=None):
        if time is None:
            return '[    -    ]'
        else:
            return '[{:.5f} s]'.format(time)


class TextView(QuietTextView):

    def __init__(self, colored_output=False, show_mutants=False):
        super().__init__(colored_output)
        self.show_mutants = show_mutants

    def initialize(self, targets, tests):
        self.level_print('Start mutation process:')
        self.level_print('targets: {}'.format(', '.join(targets)), 2)
        self.level_print('tests: {}'.format(', '.join(tests)), 2)

    def start(self):
        self.level_print('Start mutants generation and execution:')

    def end(self, score, duration):
        super().end(score, duration)
        self.level_print('all: {}'.format(score.all_mutants), 2)

        if score.all_mutants:
            self.level_print('killed: {} ({:.1f}%)'.format(score.killed_mutants,
                                                           100 * score.killed_mutants / score.all_mutants), 2)
            self.level_print('survived: {} ({:.1f}%)'.format(score.survived_mutants,
                                                             100 * score.survived_mutants / score.all_mutants), 2)
            self.level_print('incompetent: {} ({:.1f}%)'.format(score.incompetent_mutants,
                                                                100 * score.incompetent_mutants / score.all_mutants), 2)
            self.level_print('timeout: {} ({:.1f}%)'.format(score.timeout_mutants,
                                                            100 * score.timeout_mutants / score.all_mutants), 2)
            if score.all_nodes:
                self.level_print('Coverage: {} of {} AST nodes ({:.1f}%)'.format(
                    score.covered_nodes, score.all_nodes,
                    100 * score.covered_nodes / score.all_nodes
                ))

    def passed(self, tests, number_of_tests):
        self.level_print('{} tests passed:'.format(number_of_tests))

        for test, target, time in tests:
            test_name = test.__name__ + ('.' + target if target else '')
            self.level_print('{} {}'.format(test_name, self.time_format(time)), 2)

    def original_tests_fail(self, result):
        self.level_print(self.decorate('Tests failed:', 'red', attrs=['bold']))

        for fail in result.failed:
            self.level_print('fail in {} - {}'.format(fail.name, fail.short_message), 2)
        if result.is_incompetent():
            self.level_print(str(result.get_exception()), 2)

    def mutation(self, number, mutations, module, mutant):
        for mutation in mutations:
            self.level_print(
                '[#{:>4}] {:<3} {}: '.format(number, mutation.operator.name(), module.__name__),
                ended=False,
                level=2,
            )
            if mutation != mutations[-1]:
                print()
            if self.show_mutants:
                self.print_code(mutant, ast.parse(inspect.getsource(module)))

    def cant_load(self, name, exception):
        self.level_print(self.decorate('Can\'t load module: ', 'red', attrs=['bold']) + '{} ({}: {})'.format(name,
                                                                                                             exception.__class__.__name__,
                                                                                                             exception))

    def print_code(self, mutant, original):
        mutant_src = codegen.to_source(mutant)
        mutant_src = codegen.add_line_numbers(mutant_src)
        original_src = codegen.to_source(original)
        original_src = codegen.add_line_numbers(original_src)
        self._print_diff(mutant_src, original_src)

    def _print_diff(self, mutant_src, original_src):
        diff = self._create_diff(mutant_src, original_src)
        diff = [line for line in diff if not line.startswith(('---', '+++', '@@'))]
        diff = [self.decorate(line, 'blue') if line.startswith('- ') else line for line in diff]
        diff = [self.decorate(line, 'green') if line.startswith('+ ') else line for line in diff]
        print("\n{}\n".format('-' * 80) + "\n".join(diff) + "\n{}".format('-' * 80))

    @staticmethod
    def _create_diff(mutant_src, original_src):
        return list(unified_diff(original_src.split('\n'), mutant_src.split('\n'), n=4, lineterm=''))

    def killed(self, time, killer, *args, **kwargs):
        self.level_print(self.time_format(time) + ' ' + self.decorate('killed', 'green') + ' by ' + str(killer),
                         continuation=True)

    def survived(self, time, *args, **kwargs):
        self.level_print(self.time_format(time) + ' ' + self.decorate('survived', 'red'), continuation=True)

    def timeout(self, time, *args, **kwargs):
        self.level_print(self.time_format(time) + ' ' + self.decorate('timeout', 'yellow'), continuation=True)

    def incompetent(self, time, *args, **kwargs):
        self.level_print(self.time_format(time) + ' ' + self.decorate('incompetent', 'cyan'), continuation=True)


class DebugView:

    def print_exception(self, exception):
        print("\n" + "".join(traceback.format_exception(None, exception, None)))

    def incompetent(self, time, exception, tests_run, *args, **kwargs):
        self.print_exception(exception)

    def killed(self, time, killer, exception_traceback, *args, **kwargs):
        print('\n' + exception_traceback)


class AccReportView:

    def __init__(self):
        self.mutation_info = []

    def initialize(self, target, tests):
        self.target = target

    def passed(self, tests, number_of_tests):
        self.tests = tests
        self.number_of_tests = number_of_tests

    def mutation(self, number, mutations, module, mutant):
        mutations = [{'operator': mutation.operator.name(), 'lineno': mutation.node.lineno} for mutation in mutations]
        self.current_mutation = {
            'number': number,
            'mutations': mutations,
            'module': module,
        }

    def killed(self, time, killer, exception_traceback, tests_run, *args, **kwargs):
        self.end_mutation(
            'killed',
            time=time,
            killer=str(killer),
            tests_run=tests_run,
            exception_traceback=exception_traceback,
        )

    def survived(self, time, tests_run, *args, **kwargs):
        self.end_mutation('survived', time=time, tests_run=tests_run)

    def incompetent(self, time, exception, tests_run, *args, **kwargs):
        self.end_mutation('incompetent', time=time, tests_run=tests_run)

    def timeout(self, time, *args, **kwargs):
        self.end_mutation('timeout', time=time)

    def end_mutation(self, status, time=None, killer=None, tests_run=None, exception_traceback=None):
        self.current_mutation['status'] = status
        self.current_mutation['time'] = time
        self.current_mutation['killer'] = killer
        self.current_mutation['tests_run'] = tests_run
        self.current_mutation['exception_traceback'] = exception_traceback
        self.mutation_info.append(self.current_mutation)


class YAMLReportView(AccReportView):

    def __init__(self, file_name):
        super().__init__()
        self.file_name = file_name

    def end(self, score, duration):
        with open(self.file_name, 'w') as report_file:
            yaml.dump({
                'targets': self.target,
                'tests': [{'name': test.__name__, 'target': target, 'time': time} for test, target, time in self.tests],
                'number_of_tests': self.number_of_tests,
                'mutations': self.mutation_info,
                'total_time': duration,
                'time_stats': dict(utils.TimeRegister.executions),
                'mutation_score': score.count(),
                'coverage': {
                    'covered_nodes': score.covered_nodes,
                    'all_nodes': score.all_nodes,
                }
            }, report_file, default_flow_style=False)


class HTMLReportView(AccReportView):

    def __init__(self, dir_name):
        super().__init__()
        self.dir_name = dir_name
        os.makedirs(dir_name, exist_ok=True)
        os.makedirs(os.path.join(dir_name, 'mutants'), exist_ok=True)
        templates_path = os.path.join(os.path.dirname(__file__), 'templates')
        self.env = jinja2.Environment(loader=jinja2.FileSystemLoader(searchpath=templates_path))

    def mutation(self, number, mutations, module, mutant):
        super().mutation(number, mutations, module, mutant)
        self.current_mutation['mutant'] = mutant

    def end_mutation(self, *args, **kwargs):
        super().end_mutation(*args, **kwargs)
        template = self.env.get_template('detail.html')
        context = {
            'mutant_code': codegen.to_source(self.current_mutation['mutant']),
        }
        context.update(self.current_mutation)
        report = template.render(context)
        file_path = os.path.join(self.dir_name, 'mutants', '{}.html'.format(self.current_mutation['number']))
        with open(file_path, 'w') as report_file:
            report_file.write(report)

    def end(self, score, duration):
        template = self.env.get_template('index.html')
        context = {
            'targets': self.target,
            'tests': self.tests,
            'number_of_tests': self.number_of_tests,
            'score': score,
            'duration': duration,
            'mutations': self.mutation_info,
            'date_now': datetime.datetime.now(),
        }
        report = template.render(context)
        file_path = os.path.join(self.dir_name, 'index.html')
        with open(file_path, 'w') as report_file:
            report_file.write(report)


_OWASP_API_CATEGORY_RE = re.compile(r'^MO-API(\d+)-')


class MetricsReportView:
    """Aggregate metrics report (Markdown + JSON).

    Extension-based format detection on ``output_path``:

    * ``foo.md``    → Markdown only
    * ``foo.json``  → JSON only
    * ``foo``       → both ``foo.md`` and ``foo.json``

    Beyond MutPy's standard mutation score, the report computes:

    * **WMS** — Weighted Mutation Score, summing per-mutant CVSS-aligned
      severities from each operator's ``severity`` class attribute (or a
      user-supplied ``severity_weights`` mapping).
    * **OCB** — OWASP Coverage Breadth, the ratio of distinct ``API<N>``
      categories present in the active operator set over the ten OWASP
      API Security Top 10 categories. Only computed when at least one
      operator with an ``MO-API<N>-<SEQ>`` identifier is in the run.
    """

    def __init__(self, output_path, name_to_operator=None, severity_weights=None):
        self.output_path = output_path
        self.name_to_operator = dict(name_to_operator or {})
        self.severity_weights = dict(severity_weights or {})
        self.targets = []
        self.tests = []
        self.tests_meta = []
        self.number_of_tests = 0
        self.start_time = None
        self.records = []
        self._current = None

    def initialize(self, targets, tests):
        self.targets = list(targets or [])
        self.tests = list(tests or [])
        self.start_time = datetime.datetime.now(datetime.timezone.utc)

    def passed(self, tests, number_of_tests):
        self.tests_meta = [
            {
                'name': getattr(test, '__name__', str(test)),
                'target': target,
                'time': time,
            }
            for test, target, time in tests
        ]
        self.number_of_tests = number_of_tests

    def mutation(self, number, mutations, module, mutant):
        self._current = {
            'number': number,
            'module': getattr(module, '__name__', str(module)),
            'operators': [m.operator.name() for m in mutations],
            'lines': [getattr(m.node, 'lineno', None) for m in mutations],
        }

    def killed(self, time, killer, exception_traceback, tests_run, *args, **kwargs):
        self._finalize_record('killed', time=time, killer=str(killer), tests_run=tests_run)

    def survived(self, time, tests_run, *args, **kwargs):
        self._finalize_record('survived', time=time, tests_run=tests_run)

    def incompetent(self, time, exception, tests_run, *args, **kwargs):
        self._finalize_record('incompetent', time=time, tests_run=tests_run,
                              exception=type(exception).__name__ if exception else None)

    def timeout(self, time, *args, **kwargs):
        self._finalize_record('timeout', time=time)

    def end(self, score, duration):
        report = self._build_report(score, duration)
        for path, payload in self._resolve_outputs(report):
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, 'w') as fh:
                fh.write(payload)

    def _finalize_record(self, status, **fields):
        if self._current is None:
            return
        record = dict(self._current)
        record['status'] = status
        record.update(fields)
        self.records.append(record)
        self._current = None

    def _resolve_outputs(self, report):
        path = self.output_path
        ext = os.path.splitext(path)[1].lower()
        markdown = self._render_markdown(report)
        payload_json = json.dumps(report, indent=2, default=str)
        if ext == '.md':
            return [(path, markdown)]
        if ext == '.json':
            return [(path, payload_json)]
        return [
            (path + '.md', markdown),
            (path + '.json', payload_json),
        ]

    # ------------------------------------------------------------------
    # Aggregation
    # ------------------------------------------------------------------

    def _build_report(self, score, duration):
        records = self.records
        totals = self._totals(records, score)
        per_operator = self._per_operator(records)
        per_module = self._per_module(records)
        per_owasp = self._per_owasp_category(per_operator)
        survivors = [
            {
                'number': r['number'],
                'module': r['module'],
                'operators': r['operators'],
                'lines': r['lines'],
                'time': r.get('time'),
            }
            for r in records if r['status'] == 'survived'
        ]
        killers = self._killer_effectiveness(records)
        cost = self._cost_metrics(records, duration)
        wms = self._weighted_mutation_score(per_operator)
        wms_cvss = self._weighted_mutation_score(per_operator, 'cvss_base_score')
        ocb = self._owasp_coverage_breadth(per_operator)
        return {
            'meta': {
                'generated_at': self._iso(self.start_time)
                                or datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'targets': self.targets,
                'tests': self.tests,
                'number_of_tests': self.number_of_tests,
                'duration_seconds': duration,
            },
            'summary': {
                **totals,
                'mutation_score_percent': self._mutation_score_percent(records),
                'weighted_mutation_score_percent': wms,
                'weighted_mutation_score_cvss_percent': wms_cvss,
                'owasp_coverage_breadth': ocb,
            },
            'per_operator': per_operator,
            'per_module': per_module,
            'per_owasp_category': per_owasp,
            'surviving_mutants': survivors,
            'test_effectiveness': killers,
            'cost': cost,
        }

    @staticmethod
    def _totals(records, score):
        counter = Counter(r['status'] for r in records)
        return {
            'total_mutants': len(records),
            'killed': counter.get('killed', 0),
            'survived': counter.get('survived', 0),
            'incompetent': counter.get('incompetent', 0),
            'timeout': counter.get('timeout', 0),
            'covered_nodes': getattr(score, 'covered_nodes', 0),
            'all_nodes': getattr(score, 'all_nodes', 0),
        }

    @staticmethod
    def _mutation_score_percent(records):
        competent = [r for r in records if r['status'] != 'incompetent']
        if not competent:
            return 0.0
        killed = sum(1 for r in competent if r['status'] in ('killed', 'timeout'))
        return round(100.0 * killed / len(competent), 2)

    def _per_operator(self, records):
        groups = defaultdict(list)
        for r in records:
            primary = r['operators'][0] if r['operators'] else 'unknown'
            groups[primary].append(r)
        result = []
        for name in sorted(groups):
            bucket = groups[name]
            counts = Counter(r['status'] for r in bucket)
            killed = counts.get('killed', 0) + counts.get('timeout', 0)
            competent = sum(c for s, c in counts.items() if s != 'incompetent')
            kill_rate = round(100.0 * killed / competent, 2) if competent else 0.0
            times = [r.get('time') for r in bucket if isinstance(r.get('time'), (int, float))]
            severity = self._operator_severity(name)
            result.append({
                'operator': name,
                'severity': severity,
                'severity_weight': self.severity_weights.get(severity, 0),
                'cvss_base_score': self._operator_base_score(name),
                'total': len(bucket),
                'killed': counts.get('killed', 0),
                'survived': counts.get('survived', 0),
                'incompetent': counts.get('incompetent', 0),
                'timeout': counts.get('timeout', 0),
                'kill_rate_percent': kill_rate,
                'mean_time_seconds': round(statistics.mean(times), 4) if times else None,
            })
        return result

    @staticmethod
    def _per_module(records):
        groups = defaultdict(list)
        for r in records:
            groups[r['module']].append(r)
        result = []
        for module in sorted(groups):
            bucket = groups[module]
            counts = Counter(r['status'] for r in bucket)
            killed = counts.get('killed', 0) + counts.get('timeout', 0)
            competent = sum(c for s, c in counts.items() if s != 'incompetent')
            kill_rate = round(100.0 * killed / competent, 2) if competent else 0.0
            result.append({
                'module': module,
                'total': len(bucket),
                'killed': counts.get('killed', 0),
                'survived': counts.get('survived', 0),
                'incompetent': counts.get('incompetent', 0),
                'timeout': counts.get('timeout', 0),
                'kill_rate_percent': kill_rate,
            })
        return result

    @staticmethod
    def _per_owasp_category(per_operator):
        groups = defaultdict(list)
        for entry in per_operator:
            match = _OWASP_API_CATEGORY_RE.match(entry['operator'])
            if not match:
                continue
            groups[int(match.group(1))].append(entry)
        result = []
        for category in sorted(groups):
            entries = groups[category]
            total = sum(e['total'] for e in entries)
            killed = sum(e['killed'] + e['timeout'] for e in entries)
            incompetent = sum(e['incompetent'] for e in entries)
            competent = total - incompetent
            kill_rate = round(100.0 * killed / competent, 2) if competent else 0.0
            result.append({
                'category': 'API{}'.format(category),
                'operators': sorted(e['operator'] for e in entries),
                'total': total,
                'killed': killed,
                'incompetent': incompetent,
                'kill_rate_percent': kill_rate,
            })
        return result

    @staticmethod
    def _killer_effectiveness(records):
        counter = Counter()
        for r in records:
            if r['status'] == 'killed' and r.get('killer'):
                counter[r['killer']] += 1
        return [
            {'test': name, 'mutants_killed': count}
            for name, count in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
        ]

    @staticmethod
    def _cost_metrics(records, duration):
        times = [r.get('time') for r in records if isinstance(r.get('time'), (int, float))]
        return {
            'total_duration_seconds': duration,
            'mean_time_per_mutant_seconds': round(statistics.mean(times), 4) if times else None,
            'median_time_per_mutant_seconds': round(statistics.median(times), 4) if times else None,
            'max_time_per_mutant_seconds': round(max(times), 4) if times else None,
        }

    def _weighted_mutation_score(self, per_operator, weight_key='severity_weight'):
        """Kill rate weighted per mutant by ``weight_key``.

        ``severity_weight`` gives the band variant (Critical, High, Medium,
        Low mapped to integers); ``cvss_base_score`` gives the score of the
        definition, which weights each mutant by the base score of its
        operator's sheet. An operator without a weight is left out.
        """
        total_weighted = 0.0
        killed_weighted = 0.0
        for entry in per_operator:
            weight = entry[weight_key]
            if not weight:
                continue
            competent = entry['total'] - entry['incompetent']
            if competent <= 0:
                continue
            total_weighted += weight * competent
            killed_weighted += weight * (entry['killed'] + entry['timeout'])
        if total_weighted <= 0:
            return None
        return round(100.0 * killed_weighted / total_weighted, 2)

    def _operator_severity(self, name):
        op = self.name_to_operator.get(name)
        return getattr(op, 'severity', 'None') if op is not None else 'None'

    def _operator_base_score(self, name):
        op = self.name_to_operator.get(name)
        return getattr(op, 'cvss_base_score', None) if op is not None else None

    def _owasp_coverage_breadth(self, per_operator):
        categories = set()
        for entry in per_operator:
            match = _OWASP_API_CATEGORY_RE.match(entry['operator'])
            if match:
                categories.add(int(match.group(1)))
        if not categories:
            return None
        return {
            'covered_categories': sorted(categories),
            'covered_count': len(categories),
            'total_categories': 10,
            'ratio': round(len(categories) / 10.0, 2),
        }

    @staticmethod
    def _iso(value):
        if value is None:
            return None
        return value.isoformat()

    # ------------------------------------------------------------------
    # Markdown rendering
    # ------------------------------------------------------------------

    def _render_markdown(self, report):
        lines = []
        meta = report['meta']
        summary = report['summary']
        lines.append('# Mutation Testing Report')
        lines.append('')
        lines.append('- **Generated**: {}'.format(meta['generated_at']))
        lines.append('- **Targets**: {}'.format(', '.join(meta['targets']) or '_(none)_'))
        lines.append('- **Tests**: {}'.format(', '.join(meta['tests']) or '_(none)_'))
        lines.append('- **Tests run before mutation**: {}'.format(meta['number_of_tests']))
        lines.append('- **Total duration**: {:.3f} s'.format(meta['duration_seconds'] or 0.0))
        lines.append('')
        lines.append('## Summary')
        lines.append('')
        lines.append('| Metric | Value |')
        lines.append('| --- | --- |')
        lines.append('| Total mutants | {} |'.format(summary['total_mutants']))
        lines.append('| Killed | {} |'.format(summary['killed']))
        lines.append('| Survived | {} |'.format(summary['survived']))
        lines.append('| Incompetent | {} |'.format(summary['incompetent']))
        lines.append('| Timeout | {} |'.format(summary['timeout']))
        lines.append('| Mutation Score (MS) | {} % |'.format(summary['mutation_score_percent']))
        wms_cvss = summary['weighted_mutation_score_cvss_percent']
        lines.append('| Weighted Mutation Score (WMS, CVSS base scores) | {} |'.format(
            '{} %'.format(wms_cvss) if wms_cvss is not None else '_(no operator carries a base score)_'
        ))
        wms = summary['weighted_mutation_score_percent']
        lines.append('| WMS under severity bands | {} |'.format(
            '{} %'.format(wms) if wms is not None else '_(no severity-weighted operators)_'
        ))
        ocb = summary['owasp_coverage_breadth']
        if ocb is not None:
            lines.append('| OWASP Coverage Breadth (OCB) | {ratio} ({covered}/{total} categories) |'.format(
                ratio=ocb['ratio'], covered=ocb['covered_count'], total=ocb['total_categories']
            ))
        else:
            lines.append('| OWASP Coverage Breadth (OCB) | _(no OWASP-mapped operators)_ |')
        if summary['all_nodes']:
            lines.append('| AST coverage | {covered}/{total} nodes |'.format(
                covered=summary['covered_nodes'], total=summary['all_nodes']
            ))
        lines.append('')

        lines.append('## Per-operator breakdown')
        lines.append('')
        if report['per_operator']:
            lines.append('| Operator | Severity | Total | Killed | Survived | Incompetent | Timeout | Kill rate | Mean time (s) |')
            lines.append('| --- | --- | --- | --- | --- | --- | --- | --- | --- |')
            for entry in report['per_operator']:
                lines.append('| {op} | {sev} | {total} | {killed} | {surv} | {inc} | {to} | {rate} % | {mt} |'.format(
                    op=entry['operator'],
                    sev=entry['severity'],
                    total=entry['total'],
                    killed=entry['killed'],
                    surv=entry['survived'],
                    inc=entry['incompetent'],
                    to=entry['timeout'],
                    rate=entry['kill_rate_percent'],
                    mt=entry['mean_time_seconds'] if entry['mean_time_seconds'] is not None else '—',
                ))
        else:
            lines.append('_No mutants were generated._')
        lines.append('')

        lines.append('## Per-module breakdown')
        lines.append('')
        if report['per_module']:
            lines.append('| Module | Total | Killed | Survived | Incompetent | Timeout | Kill rate |')
            lines.append('| --- | --- | --- | --- | --- | --- | --- |')
            for entry in report['per_module']:
                lines.append('| {m} | {t} | {k} | {s} | {i} | {to} | {r} % |'.format(
                    m=entry['module'], t=entry['total'], k=entry['killed'], s=entry['survived'],
                    i=entry['incompetent'], to=entry['timeout'], r=entry['kill_rate_percent'],
                ))
        else:
            lines.append('_No modules were mutated._')
        lines.append('')

        lines.append('## Per-OWASP-category breakdown')
        lines.append('')
        if report['per_owasp_category']:
            lines.append('| Category | Operators | Total | Killed | Incompetent | Kill rate |')
            lines.append('| --- | --- | --- | --- | --- | --- |')
            for entry in report['per_owasp_category']:
                lines.append('| {c} | {ops} | {t} | {k} | {i} | {r} % |'.format(
                    c=entry['category'], ops=', '.join(entry['operators']),
                    t=entry['total'], k=entry['killed'], i=entry['incompetent'],
                    r=entry['kill_rate_percent'],
                ))
        else:
            lines.append('_No OWASP-mapped operators were active._')
        lines.append('')

        lines.append('## Surviving mutants')
        lines.append('')
        if report['surviving_mutants']:
            lines.append('| # | Module | Operator(s) | Line(s) | Time (s) |')
            lines.append('| --- | --- | --- | --- | --- |')
            for s in report['surviving_mutants']:
                lines.append('| {n} | {m} | {ops} | {ln} | {t} |'.format(
                    n=s['number'],
                    m=s['module'],
                    ops=', '.join(s['operators']),
                    ln=', '.join(str(x) for x in s['lines'] if x is not None) or '—',
                    t=round(s['time'], 4) if isinstance(s.get('time'), (int, float)) else '—',
                ))
        else:
            lines.append('_None — every competent mutant was killed._')
        lines.append('')

        lines.append('## Test effectiveness')
        lines.append('')
        if report['test_effectiveness']:
            lines.append('| Test | Mutants killed |')
            lines.append('| --- | --- |')
            for entry in report['test_effectiveness']:
                lines.append('| {t} | {k} |'.format(t=entry['test'], k=entry['mutants_killed']))
        else:
            lines.append('_No mutants were killed (or no killer test recorded)._')
        lines.append('')

        cost = report['cost']
        lines.append('## Cost')
        lines.append('')
        lines.append('| Metric | Value |')
        lines.append('| --- | --- |')
        lines.append('| Total duration (s) | {:.3f} |'.format(cost['total_duration_seconds'] or 0.0))
        for key, label in (
            ('mean_time_per_mutant_seconds', 'Mean time per mutant (s)'),
            ('median_time_per_mutant_seconds', 'Median time per mutant (s)'),
            ('max_time_per_mutant_seconds', 'Max time per mutant (s)'),
        ):
            value = cost.get(key)
            lines.append('| {} | {} |'.format(label, value if value is not None else '—'))
        lines.append('')
        return '\n'.join(lines) + '\n'


class DuplicateScreeningView:
    """Cuartas-style three-stage duplicate screening at the code level.

    Runs alongside any normal mutation-testing session and records
    three fingerprints per mutant:

    * **Stage A -- AST canonical hash.** SHA-256 over
      ``ast.unparse(mutant_ast)``. Two mutants with identical hashes
      have identical canonical source and are therefore syntactic
      duplicates.
    * **Stage C -- TCE bytecode hash.** SHA-256 over
      ``marshal.dumps(compile(mutant_ast, '<mutant>', 'exec'))``. Two
      mutants with identical bytecode are *Trivial Compiler
      Equivalent* (Papadakis et al.\ 2019, Kintis et al.\ 2018) and
      therefore semantically equivalent under any test suite.
      Stage C catches duplicates that Stage A misses (e.g., when the
      Python compiler folds different ASTs into the same bytecode).
    * **Stage B -- test verdict vector.** Outcome under the configured
      test suite. With ``--no-failfast`` the verdict is the sorted
      tuple of every failing test name (a full pass/fail vector); with
      the default failfast behavior it is the single first-killer test
      (coarse). Two mutants with the same vector are equivalent under
      the test suite at the runner's granularity.

    Stage ordering: A ⊆ C ⊆ B. A mutant pair that survives all three
    is the proper input to a true semantic-equivalence check (manual
    inspection or runtime trace comparison).

    Output mirrors :class:`MetricsReportView`: ``foo.md`` -> Markdown,
    ``foo.json`` -> JSON, ``foo`` (no extension) -> both.

    The view is the code-level counterpart of
    ``uppaal-models/scripts/check_duplicates.py``, which runs the
    analogous screening on the catalog's UPPAAL artifacts.
    """

    def __init__(self, output_path):
        self.output_path = output_path
        self.records = []
        self.targets = []
        self.tests = []
        self._current = None

    # -- ViewNotifier hooks --------------------------------------------

    def initialize(self, targets, tests):
        self.targets = list(targets or [])
        self.tests = list(tests or [])

    def mutation(self, number, mutations, module, mutant):
        try:
            src = ast.unparse(mutant)
        except Exception:
            src = ''
        ast_hash = hashlib.sha256(src.encode('utf-8')).hexdigest() if src else ''
        bytecode_hash = self._bytecode_hash(mutant)
        self._current = {
            'number': number,
            'module': getattr(module, '__name__', str(module)),
            'operators': [m.operator.name() for m in mutations],
            'lines': [getattr(m.node, 'lineno', None) for m in mutations],
            'ast_hash': ast_hash,
            'bytecode_hash': bytecode_hash,
        }

    def killed(self, time, killer, exception_traceback=None, tests_run=None,
               all_killers=None, *args, **kwargs):
        self._finalize(
            'KILLED', time=time,
            killer=str(killer),
            all_killers=tuple(all_killers) if all_killers else None,
        )

    def survived(self, time, tests_run=None, *args, **kwargs):
        self._finalize('SURVIVED', time=time)

    def incompetent(self, time, exception=None, tests_run=None,
                    *args, **kwargs):
        self._finalize(
            'INCOMPETENT', time=time,
            exception=type(exception).__name__ if exception else None,
        )

    def timeout(self, time=None, *args, **kwargs):
        self._finalize('TIMEOUT', time=time)

    def end(self, score, duration):
        report = self._build_report(score, duration)
        for path, payload in self._resolve_outputs(report):
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, 'w') as fh:
                fh.write(payload)

    # -- Internals -----------------------------------------------------

    @staticmethod
    def _bytecode_hash(mutant_ast):
        """Return a deterministic SHA-256 over the compiled bytecode.

        Compilation uses a fixed filename so the resulting code object's
        metadata is stable across mutants. ``marshal.dumps`` serializes
        the code object (including nested function and class bodies)
        into a deterministic byte string suitable for TCE-style
        equivalence.
        """
        try:
            code_obj = compile(mutant_ast, '<mutant>', 'exec')
        except Exception:
            return ''
        try:
            payload = marshal.dumps(code_obj)
        except ValueError:
            return ''
        return hashlib.sha256(payload).hexdigest()

    def _finalize(self, verdict, **fields):
        if self._current is None:
            return
        record = dict(self._current)
        record['verdict'] = verdict
        record.update(fields)
        record['stage_b_key'] = self._stage_b_key(record)
        self.records.append(record)
        self._current = None

    @staticmethod
    def _stage_b_key(record):
        """Verdict signature used to cluster mutants in Stage B.

        When ``all_killers`` is present (``--no-failfast`` mode) the
        signature is the sorted tuple of every failing test, giving a
        full pass/fail vector. Otherwise the signature falls back to a
        coarse (verdict, first-killer) pair.
        """
        v = record.get('verdict', '?')
        if v == 'KILLED':
            killers = record.get('all_killers')
            if killers:
                return 'KILLED:[' + '|'.join(sorted(killers)) + ']'
            return 'KILLED:' + (record.get('killer') or '?')
        if v == 'INCOMPETENT':
            return 'INCOMPETENT:' + (record.get('exception') or '?')
        return v

    def _resolve_outputs(self, report):
        path = self.output_path
        ext = os.path.splitext(path)[1].lower()
        markdown = self._render_markdown(report)
        payload_json = json.dumps(report, indent=2, default=str)
        if ext == '.md':
            return [(path, markdown)]
        if ext == '.json':
            return [(path, payload_json)]
        return [
            (path + '.md', markdown),
            (path + '.json', payload_json),
        ]

    def _build_report(self, score, duration):
        records = self.records

        # Stage A clusters: AST-canonical-source duplicates.
        stage_a = defaultdict(list)
        for r in records:
            if r.get('ast_hash'):
                stage_a[r['ast_hash']].append(r['number'])
        stage_a_clusters = [
            {'ast_hash': h, 'mutants': nums}
            for h, nums in stage_a.items() if len(nums) > 1
        ]
        a_dup_numbers = {n for c in stage_a_clusters for n in c['mutants']}

        # Stage C clusters: bytecode duplicates not already in Stage A.
        stage_c = defaultdict(list)
        for r in records:
            if r['number'] in a_dup_numbers:
                continue
            if r.get('bytecode_hash'):
                stage_c[r['bytecode_hash']].append(r['number'])
        stage_c_clusters = [
            {'bytecode_hash': h, 'mutants': nums}
            for h, nums in stage_c.items() if len(nums) > 1
        ]
        c_dup_numbers = {n for c in stage_c_clusters for n in c['mutants']}

        # Stage B clusters: verdict-equivalent mutants not already
        # explained by either A or C.
        stage_b = defaultdict(list)
        for r in records:
            if r['number'] in a_dup_numbers or r['number'] in c_dup_numbers:
                continue
            stage_b[r['stage_b_key']].append(r['number'])
        stage_b_clusters = [
            {'key': k, 'mutants': nums}
            for k, nums in stage_b.items() if len(nums) > 1
        ]

        def _pair_count(clusters):
            return sum(len(c['mutants']) * (len(c['mutants']) - 1) // 2
                       for c in clusters)
        stage_a_pairs = _pair_count(stage_a_clusters)
        stage_c_pairs = _pair_count(stage_c_clusters)
        stage_b_pairs = _pair_count(stage_b_clusters)
        n = len(records)
        total_pairs = n * (n - 1) // 2 if n > 1 else 0

        # Did at least one mutant arrive with a full pass/fail vector?
        # If not, Stage B is operating in coarse first-killer mode.
        b_mode_full_vector = any(r.get('all_killers') for r in records)

        return {
            'metadata': {
                'targets': self.targets,
                'tests': self.tests,
                'mutants_total': n,
                'duration_seconds': duration,
                'stage_b_mode': 'full-vector' if b_mode_full_vector else 'first-killer',
            },
            'records': records,
            'stage_a_clusters': stage_a_clusters,
            'stage_c_clusters': stage_c_clusters,
            'stage_b_clusters': stage_b_clusters,
            'summary': {
                'stage_a_clusters': len(stage_a_clusters),
                'stage_c_clusters': len(stage_c_clusters),
                'stage_b_clusters': len(stage_b_clusters),
                'stage_a_candidate_pairs': stage_a_pairs,
                'stage_c_candidate_pairs': stage_c_pairs,
                'stage_b_candidate_pairs': stage_b_pairs,
                'brute_force_pairs': total_pairs,
                'pairs_surviving_to_manual_check':
                    stage_a_pairs + stage_c_pairs + stage_b_pairs,
            },
        }

    def _render_markdown(self, report):
        meta = report['metadata']
        sm = report['summary']
        lines = []
        lines.append('# Three-stage duplicate screening (mutpy)')
        lines.append('')
        lines.append('Code-level companion to `uppaal-models/scripts/check_duplicates.py`. '
                     'Stage A: SHA-256 over `ast.unparse(mutant)`. '
                     'Stage C: SHA-256 over `marshal.dumps(compile(mutant, ..., \'exec\'))` '
                     '(Trivial Compiler Equivalence). '
                     'Stage B: test-suite verdict per mutant -- '
                     'full pass/fail vector when run with `--no-failfast`, '
                     'first-killer-only otherwise.')
        lines.append('')
        lines.append('## Run metadata')
        lines.append('')
        lines.append('| Field | Value |')
        lines.append('| --- | --- |')
        lines.append('| Targets | `{}` |'.format(', '.join(meta['targets']) or '-'))
        lines.append('| Tests | `{}` |'.format(', '.join(meta['tests']) or '-'))
        lines.append('| Mutants total | {} |'.format(meta['mutants_total']))
        lines.append('| Run duration (s) | {:.3f} |'.format(meta['duration_seconds'] or 0.0))
        lines.append('| Stage B mode | `{}` |'.format(meta['stage_b_mode']))
        lines.append('')

        lines.append('## Summary')
        lines.append('')
        lines.append('| Metric | Value |')
        lines.append('| --- | --- |')
        lines.append('| Stage A clusters (>1 member) | {} |'.format(sm['stage_a_clusters']))
        lines.append('| Stage A candidate pairs | {} |'.format(sm['stage_a_candidate_pairs']))
        lines.append('| Stage C clusters (>1 member, A-distinct) | {} |'.format(sm['stage_c_clusters']))
        lines.append('| Stage C candidate pairs | {} |'.format(sm['stage_c_candidate_pairs']))
        lines.append('| Stage B clusters (>1 member, A+C-distinct) | {} |'.format(sm['stage_b_clusters']))
        lines.append('| Stage B candidate pairs | {} |'.format(sm['stage_b_candidate_pairs']))
        lines.append('| Brute-force pairs (n choose 2) | {} |'.format(sm['brute_force_pairs']))
        lines.append('| Pairs surviving to manual check | {} |'.format(sm['pairs_surviving_to_manual_check']))
        if sm['brute_force_pairs']:
            reduction = 100 * (1 - sm['pairs_surviving_to_manual_check'] / sm['brute_force_pairs'])
            lines.append('| Search-space reduction | {:.1f}% |'.format(reduction))
        lines.append('')

        lines.append('## Per-mutant fingerprints')
        lines.append('')
        lines.append('| # | Operator(s) | Module | Line(s) | AST hash | Bytecode hash | Verdict | Killer(s) |')
        lines.append('| --- | --- | --- | --- | --- | --- | --- | --- |')
        for r in report['records']:
            ops = ', '.join(r['operators']) or '-'
            lines_ = ', '.join(str(x) for x in r['lines'] if x is not None) or '-'
            ah = (r['ast_hash'][:12] + '...') if r.get('ast_hash') else '-'
            bh = (r['bytecode_hash'][:12] + '...') if r.get('bytecode_hash') else '-'
            verdict = r.get('verdict', '?')
            killers = r.get('all_killers')
            if killers:
                killer_cell = ', '.join(killers)
            else:
                killer_cell = r.get('killer') or r.get('exception') or '-'
            lines.append('| {n} | `{op}` | `{mod}` | {ln} | `{ah}` | `{bh}` | {v} | {ex} |'.format(
                n=r['number'], op=ops, mod=r['module'], ln=lines_,
                ah=ah, bh=bh, v=verdict, ex=killer_cell,
            ))
        lines.append('')

        # Stage A
        lines.append('## Stage A clusters (syntactic duplicates)')
        lines.append('')
        if report['stage_a_clusters']:
            for c in report['stage_a_clusters']:
                lines.append('- hash `{}...` -> mutants {}'.format(
                    c['ast_hash'][:12],
                    ', '.join('#' + str(n) for n in c['mutants'])))
        else:
            lines.append('**No syntactic duplicates.** Every mutant is unique '
                         'under `ast.unparse` canonicalization.')
        lines.append('')

        # Stage C
        lines.append('## Stage C clusters (TCE-equivalent, A-distinct)')
        lines.append('')
        if report['stage_c_clusters']:
            for c in report['stage_c_clusters']:
                lines.append('- bytecode `{}...` -> mutants {}'.format(
                    c['bytecode_hash'][:12],
                    ', '.join('#' + str(n) for n in c['mutants'])))
        else:
            lines.append('**No TCE duplicates** beyond Stage A. The Python '
                         'compiler does not collapse any pair of distinct '
                         'mutant ASTs into the same bytecode.')
        lines.append('')

        # Stage B
        lines.append('## Stage B clusters (verdict-equivalent, A+C-distinct)')
        lines.append('')
        if report['stage_b_clusters']:
            for c in report['stage_b_clusters']:
                lines.append('- key `{}` -> mutants {}'.format(
                    c['key'],
                    ', '.join('#' + str(n) for n in c['mutants'])))
            lines.append('')
            if meta['stage_b_mode'] == 'first-killer':
                lines.append('_Stage B is operating in **first-killer** mode '
                             '(failfast). Re-run with `--no-failfast` to '
                             'collect the full pass/fail vector per mutant._')
        else:
            lines.append('**No additional behavioral duplicates** beyond '
                         'Stages A and C.')
        lines.append('')

        return '\n'.join(lines) + '\n'
