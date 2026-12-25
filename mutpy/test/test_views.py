import json
import os
import sys
import tempfile
import types
import unittest
from contextlib import contextmanager
from io import StringIO

from mutpy import operators, utils
from mutpy.controller import MutationScore
from mutpy.views import MetricsReportView, QuietTextView, TextView

COLOR_RED = 'red'


@contextmanager
def captured_output():
    new_out, new_err = StringIO(), StringIO()
    old_out, old_err = sys.stdout, sys.stderr
    try:
        sys.stdout, sys.stderr = new_out, new_err
        yield sys.stdout, sys.stderr
    finally:
        sys.stdout, sys.stderr = old_out, old_err


class QuietTextViewTest(unittest.TestCase):
    @staticmethod
    def get_quiet_text_view(colored_output=False):
        return QuietTextView(colored_output=colored_output)

    def test_decorate_with_color(self):
        # given
        text_view = self.get_quiet_text_view(colored_output=True)
        text = 'mutpy'
        expected_colored_text = '\x1b[31mmutpy\x1b[0m'
        # when
        colored_text = text_view.decorate(text, color=COLOR_RED)
        # then
        self.assertEqual(expected_colored_text, colored_text)


class TextViewTest(unittest.TestCase):
    SEPARATOR = '--------------------------------------------------------------------------------'
    EOL = "\n"

    @staticmethod
    def get_text_view(colored_output=False, show_mutants=False):
        return TextView(colored_output=colored_output, show_mutants=show_mutants)

    def test_print_code(self):
        # given
        text_view = self.get_text_view(show_mutants=True)
        original = utils.create_ast('x = x + 1')
        mutant = utils.create_ast('x = x - 1')
        # when
        with captured_output() as (out, err):
            text_view.print_code(mutant, original)
        # then
        output = out.getvalue().strip()
        self.assertEqual(
            self.SEPARATOR + self.EOL + '- 1: x = x + 1' + self.EOL + '+ 1: x = x - 1' + self.EOL + self.SEPARATOR,
            output
        )


class _FakeNode:
    def __init__(self, lineno):
        self.lineno = lineno


class _FakeMutation:
    def __init__(self, operator_cls, lineno=1):
        self.operator = operator_cls
        self.node = _FakeNode(lineno)


def _module(name):
    return types.ModuleType(name)


class MetricsReportViewTest(unittest.TestCase):
    """Unit tests for MetricsReportView aggregation and rendering."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.name_to_operator = {
            op.name(): op for op in operators.security_operators
        }
        self.severity_weights = dict(operators.SEVERITY_WEIGHTS)

    def tearDown(self):
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _new_view(self, name='out'):
        return MetricsReportView(
            os.path.join(self.tmp, name),
            name_to_operator=self.name_to_operator,
            severity_weights=self.severity_weights,
        )

    def _seed(self, view):
        view.initialize(['example.security.app'], ['example.security.tests.test_security'])
        view.passed([], 17)

    def _record(self, view, number, mutations, module_name, status, time=0.01, killer=None):
        view.mutation(number, mutations, _module(module_name), None)
        if status == 'killed':
            view.killed(time=time, killer=killer or 'tests.TestX', exception_traceback='', tests_run=1)
        elif status == 'survived':
            view.survived(time=time, tests_run=1)
        elif status == 'incompetent':
            view.incompetent(time=time, exception=ValueError('x'), tests_run=0)
        elif status == 'timeout':
            view.timeout(time=time)

    def test_empty_run_emits_both_files_with_zero_metrics(self):
        view = self._new_view()
        self._seed(view)
        view.end(MutationScore(), duration=0.0)
        md_path = os.path.join(self.tmp, 'out.md')
        json_path = os.path.join(self.tmp, 'out.json')
        self.assertTrue(os.path.isfile(md_path))
        self.assertTrue(os.path.isfile(json_path))
        with open(json_path) as fh:
            payload = json.load(fh)
        self.assertEqual(payload['summary']['total_mutants'], 0)
        self.assertEqual(payload['summary']['mutation_score_percent'], 0.0)
        self.assertIsNone(payload['summary']['weighted_mutation_score_percent'])
        self.assertIsNone(payload['summary']['owasp_coverage_breadth'])
        self.assertEqual(payload['per_operator'], [])

    def test_single_killed_mutant_yields_full_score(self):
        view = self._new_view()
        self._seed(view)
        self._record(view, 1, [_FakeMutation(operators.RawSerializer)],
                     'example.security.app', 'killed', killer='SerializerTest.test_dto_shape')
        view.end(MutationScore(), duration=0.5)
        with open(os.path.join(self.tmp, 'out.json')) as fh:
            payload = json.load(fh)
        self.assertEqual(payload['summary']['total_mutants'], 1)
        self.assertEqual(payload['summary']['killed'], 1)
        self.assertEqual(payload['summary']['mutation_score_percent'], 100.0)
        self.assertEqual(payload['summary']['weighted_mutation_score_percent'], 100.0)
        self.assertEqual(payload['per_operator'][0]['operator'], 'MO-API3-03')
        self.assertEqual(payload['per_operator'][0]['severity'], 'Medium')
        self.assertEqual(payload['per_operator'][0]['kill_rate_percent'], 100.0)
        self.assertEqual(payload['test_effectiveness'][0]['test'], 'SerializerTest.test_dto_shape')

    def test_mixed_outcomes_compute_weighted_and_unweighted_scores(self):
        view = self._new_view()
        self._seed(view)
        # All four mutants share the single retained operator (RawSerializer,
        # severity=Medium=4). With one operator the WMS reduces to MS.
        self._record(view, 1, [_FakeMutation(operators.RawSerializer)],
                     'example.security.app', 'killed')
        self._record(view, 2, [_FakeMutation(operators.RawSerializer)],
                     'example.security.app', 'survived')
        self._record(view, 3, [_FakeMutation(operators.RawSerializer)],
                     'example.security.app', 'killed')
        self._record(view, 4, [_FakeMutation(operators.RawSerializer)],
                     'example.security.app', 'incompetent')
        view.end(MutationScore(), duration=1.0)
        with open(os.path.join(self.tmp, 'out.json')) as fh:
            payload = json.load(fh)
        # MS = killed / (all - incompetent) = 2/3
        self.assertEqual(payload['summary']['total_mutants'], 4)
        self.assertEqual(payload['summary']['mutation_score_percent'], 66.67)
        # WMS = (4*2) / (4*3) = 66.67% (same as MS for a single-operator catalog)
        self.assertEqual(payload['summary']['weighted_mutation_score_percent'], 66.67)

    def test_cvss_weighted_score_uses_the_base_score_of_each_sheet(self):
        view = self._new_view()
        self._seed(view)
        # MO-API1-01 carries base score 9.1 and MO-API3-03 carries 6.5; one
        # mutant of each, and only the first is killed.
        self._record(view, 1, [_FakeMutation(operators.BrokenObjectLevelAuthorization)],
                     'example.security.app', 'killed')
        self._record(view, 2, [_FakeMutation(operators.RawSerializer)],
                     'example.security.app', 'survived')
        view.end(MutationScore(), duration=1.0)
        with open(os.path.join(self.tmp, 'out.json')) as fh:
            payload = json.load(fh)
        summary = payload['summary']
        # Base scores: 9.1 / (9.1 + 6.5). Bands: 10 / (10 + 4).
        self.assertEqual(summary['weighted_mutation_score_cvss_percent'], 58.33)
        self.assertEqual(summary['weighted_mutation_score_percent'], 71.43)
        scores = {e['operator']: e['cvss_base_score'] for e in payload['per_operator']}
        self.assertEqual(sorted(scores.values()), [6.5, 9.1])

    def test_every_catalog_operator_declares_a_base_score_inside_its_band(self):
        # CVSS v3.1 qualitative scale: the band an operator declares has to
        # contain the base score of its sheet.
        bands = {'Critical': (9.0, 10.0), 'High': (7.0, 8.9),
                 'Medium': (4.0, 6.9), 'Low': (0.1, 3.9)}
        for op in operators.security_operators:
            low, high = bands[op.severity]
            self.assertIsNotNone(op.cvss_base_score, op.name())
            self.assertTrue(low <= op.cvss_base_score <= high, op.name())

    def test_owasp_coverage_breadth_counts_distinct_categories(self):
        view = self._new_view()
        self._seed(view)
        # The retained catalog ships a single operator on category API3,
        # so OCB=0.1 with covered_categories=[3].
        self._record(view, 1, [_FakeMutation(operators.RawSerializer)],
                     'example.security.app', 'killed')
        view.end(MutationScore(), duration=0.1)
        with open(os.path.join(self.tmp, 'out.json')) as fh:
            payload = json.load(fh)
        ocb = payload['summary']['owasp_coverage_breadth']
        self.assertEqual(ocb['covered_categories'], [3])
        self.assertEqual(ocb['covered_count'], 1)
        self.assertEqual(ocb['ratio'], 0.1)

    def test_md_extension_emits_only_markdown(self):
        view = MetricsReportView(
            os.path.join(self.tmp, 'only.md'),
            name_to_operator=self.name_to_operator,
            severity_weights=self.severity_weights,
        )
        self._seed(view)
        view.end(MutationScore(), duration=0.0)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, 'only.md')))
        self.assertFalse(os.path.isfile(os.path.join(self.tmp, 'only.json')))

    def test_json_extension_emits_only_json(self):
        view = MetricsReportView(
            os.path.join(self.tmp, 'only.json'),
            name_to_operator=self.name_to_operator,
            severity_weights=self.severity_weights,
        )
        self._seed(view)
        view.end(MutationScore(), duration=0.0)
        self.assertTrue(os.path.isfile(os.path.join(self.tmp, 'only.json')))
        self.assertFalse(os.path.isfile(os.path.join(self.tmp, 'only.md')))

    def test_surviving_mutants_listed_in_report(self):
        view = self._new_view()
        self._seed(view)
        self._record(view, 1, [_FakeMutation(operators.RawSerializer, lineno=42)],
                     'example.security.app', 'survived')
        view.end(MutationScore(), duration=0.0)
        with open(os.path.join(self.tmp, 'out.md')) as fh:
            md = fh.read()
        self.assertIn('## Surviving mutants', md)
        self.assertIn('MO-API3-03', md)
        self.assertIn('42', md)

    def test_no_owasp_operators_means_no_ocb(self):
        view = self._new_view()
        self._seed(view)
        # Use a non-security operator whose name does not match MO-API*
        self._record(view, 1, [_FakeMutation(operators.ArithmeticOperatorReplacement)],
                     'example.security.app', 'killed')
        view.end(MutationScore(), duration=0.0)
        with open(os.path.join(self.tmp, 'out.json')) as fh:
            payload = json.load(fh)
        self.assertIsNone(payload['summary']['owasp_coverage_breadth'])
        self.assertIsNone(payload['summary']['weighted_mutation_score_percent'])
