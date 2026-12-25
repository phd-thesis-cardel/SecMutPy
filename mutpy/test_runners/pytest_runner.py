import os
from collections import defaultdict

import pytest
from _pytest.config import default_plugins

from mutpy import utils
from mutpy.test_runners.base import BaseTestSuite, BaseTestRunner, MutationTestResult, CoverageTestResult, BaseTest


class PytestMutpyPlugin:

    def __init__(self, skipped_tests):
        self.skipped_tests = skipped_tests
        self.mutation_test_result = MutationTestResult()

    def has_failed_before(self, nodeid):
        return next((test for test in self.mutation_test_result.failed if test.name == nodeid), None) is not None

    def has_been_skipped_before(self, nodeid):
        return next((test for test in self.mutation_test_result.skipped if test.name == nodeid), None) is not None

    def pytest_collection_modifyitems(self, items):
        for item in items:
            if item.nodeid in self.skipped_tests:
                item.add_marker(pytest.mark.skip)

    def pytest_runtest_logreport(self, report):
        if report.skipped:
            self.mutation_test_result.add_skipped(report.nodeid)
        elif report.failed and not self.has_failed_before(report.nodeid):
            if 'TypeError' in report.longrepr.reprcrash.message:
                self.mutation_test_result.set_type_error(TypeError(str(report.longrepr.reprcrash)))
            else:
                if not hasattr(report, 'longreprtext'):
                    with open("Output.txt", "w") as text_file:
                        text_file.write(report.nodeid + ' ' + vars(report))
                self.mutation_test_result.add_failed(report.nodeid, report.longrepr.reprcrash.message.splitlines()[0],
                                                     report.longreprtext)
        elif report.passed and report.when == 'teardown' and not self.has_failed_before(report.nodeid) \
                and not self.has_been_skipped_before(report.nodeid):
            self.mutation_test_result.add_passed(report.nodeid)


class PytestMutpyBaselinePlugin(PytestMutpyPlugin):
    """Collects the baseline result, the time per test and collection errors.

    In a single call, a module that cannot be collected stops the whole
    session. Without the collection hook the baseline would then pass with no
    test run.
    """

    def __init__(self):
        super().__init__(skipped_tests=set())
        self.test_files = {}
        self.test_durations = defaultdict(float)

    def pytest_collection_modifyitems(self, items):
        super().pytest_collection_modifyitems(items)
        for item in items:
            self.test_files[item.nodeid] = os.path.realpath(str(getattr(item, 'path', None) or item.fspath))

    def pytest_collectreport(self, report):
        if report.failed:
            message = str(report.longrepr)
            lines = message.strip().splitlines()
            self.mutation_test_result.add_failed(report.nodeid, lines[-1] if lines else 'collection error', message)

    def pytest_runtest_logreport(self, report):
        self.test_durations[report.nodeid] += report.duration
        super().pytest_runtest_logreport(report)

    def duration_of(self, test_module, target_test):
        module_file = getattr(test_module, '__file__', None)
        if not module_file:
            return 0.0
        module_file = os.path.realpath(module_file)
        return sum(
            duration for nodeid, duration in self.test_durations.items()
            if self.test_files.get(nodeid) == module_file and self._is_selected(nodeid, target_test)
        )

    @staticmethod
    def _is_selected(nodeid, target_test):
        if not target_test:
            return True
        name = nodeid.partition('::')[2]
        return name == target_test or name.startswith((target_test + '::', target_test + '['))


class PytestMutpyCoveragePlugin:

    def __init__(self, coverage_injector):
        self.current_test = None
        self.coverage_result = CoverageTestResult(coverage_injector=coverage_injector)

    def pytest_runtest_setup(self, item):
        self.coverage_result.start_measure_coverage()
        self.current_test = item

    def pytest_runtest_teardown(self, nextitem):
        self.coverage_result.stop_measure_coverage(PytestTest(self.current_test))
        self.current_test = None


class PytestMutpyTestDiscoveryPlugin:
    def __init__(self):
        self.tests = []

    def pytest_collection_modifyitems(self, items):
        for item in items:
            self.tests.append(item)


def pytest_argument(test_module, target_test):
    if target_test:
        return '{0}::{1}'.format(test_module.__file__, target_test)
    if hasattr(test_module, '__file__'):
        return test_module.__file__
    return test_module.__name__


class PytestTestSuite(BaseTestSuite):
    def __init__(self):
        self.tests = set()
        self.skipped_tests = set()

    def add_tests(self, test_module, target_test):
        self.tests.add(pytest_argument(test_module, target_test))

    def skip_test(self, test):
        self.skipped_tests.add(test.internal_test_obj.nodeid)

    def run(self):
        mutpy_plugin = PytestMutpyPlugin(skipped_tests=self.skipped_tests)
        pytest.main(args=list(self.tests) + ['-x', '-p', 'no:terminal'], plugins=list(default_plugins) + [mutpy_plugin])
        return mutpy_plugin.mutation_test_result

    def run_with_coverage(self, coverage_injector=None):
        mutpy_plugin = PytestMutpyCoveragePlugin(coverage_injector=coverage_injector)
        pytest.main(list(self.tests) + ['-p', 'no:terminal'], plugins=list(default_plugins) + [mutpy_plugin])
        return mutpy_plugin.coverage_result

    def __iter__(self):
        mutpy_plugin = PytestMutpyTestDiscoveryPlugin()
        pytest.main(args=list(self.tests) + ['--collect-only', '-p', 'no:terminal'],
                    plugins=list(default_plugins) + [mutpy_plugin])
        for test in mutpy_plugin.tests:
            yield PytestTest(test)


class PytestTest(BaseTest):

    def __repr__(self):
        return self.internal_test_obj.nodeid

    def __init__(self, internal_test_obj):
        self.internal_test_obj = internal_test_obj


class PytestBaselineMixin:
    """Runs the baseline in one pytest call for all test modules.

    Plugins that keep process-wide state accumulate it over repeated calls:
    pytest-django prefixes the test database name on every call, until the
    database server rejects the name for its length.
    """

    def run_baseline(self, tests):
        tests = list(tests)
        if not tests:
            # Without arguments pytest would collect the working directory.
            return
        plugin = PytestMutpyBaselinePlugin()
        arguments = list(dict.fromkeys(pytest_argument(*test) for test in tests))
        timer = utils.Timer()
        with self.stdout_manager:
            exit_code = pytest.main(args=arguments + ['-x', '-p', 'no:terminal'],
                                    plugins=list(default_plugins) + [plugin])
        duration = timer.stop()
        result = plugin.mutation_test_result
        if exit_code in (pytest.ExitCode.INTERNAL_ERROR, pytest.ExitCode.USAGE_ERROR) and result.was_successful():
            message = 'pytest stopped with exit code {0}'.format(int(exit_code))
            result.add_failed('baseline', message, message)
        timed_tests = [(module, target, plugin.duration_of(module, target)) for module, target in tests]
        yield timed_tests, result, duration


class PytestTestRunner(PytestBaselineMixin, BaseTestRunner):
    test_suite_cls = PytestTestSuite
