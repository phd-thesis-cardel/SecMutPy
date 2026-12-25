import os
import tempfile
import types
import unittest
import uuid
from unittest import mock

import pytest

from mutpy import controller, utils
from mutpy.test.utils import FileMockModulesLoader
from mutpy.test_runners import PytestSubprocessTestRunner, PytestTestRunner, UnittestTestRunner

TARGET_MUL_SRC = 'def mul(x): return x * x'
TARGET_MUL_TYPEERROR_SRC = 'def mul(x): return x * "a"'


class BaseTestCases:
    """Wrapper class around abstract test superclasses to prevent unittest from running them directly."""

    class BaseTestRunnerTest(unittest.TestCase):
        TEST_RUNNER_CLS = None
        TEST_SRC_SUCCESS = None
        TEST_SRC_FAIL = None
        TEST_SRC_SKIP = None

        def setUp(self):
            if None in [self.TEST_RUNNER_CLS, self.TEST_SRC_SUCCESS, self.TEST_SRC_FAIL, self.TEST_SRC_SKIP]:
                self.fail('Subclasses must override TEST_RUNNER_CLS, TEST_SRC_SUCCESS, TEST_SRC_FAIL and TEST_SRC_SKIP')

        def run_test(self, target_src, test_src):
            with FileMockModulesLoader('target', target_src) as target_loader, \
                    FileMockModulesLoader('test', test_src) as test_loader:
                target_loader.load()
                runner = self.TEST_RUNNER_CLS(test_loader, 5, utils.StdoutManager(True), False)
                test_module, target_test = test_loader.load()[0]
                result, time = runner.run_test(test_module, target_test)
            return result

        def test_run_test_success(self):
            result = self.run_test(TARGET_MUL_SRC, self.TEST_SRC_SUCCESS)
            self.assertTrue(result.was_successful())
            self.assertFalse(result.is_incompetent())
            self.assertTrue(result.is_survived())
            self.assertIsNone(result.get_killer())
            self.assertIsNone(result.get_exception_traceback())
            self.assertIsNone(result.get_exception())
            self.assertEqual(1, result.tests_run())
            self.assertEqual(0, result.tests_skipped())
            self.assertEqual(1, len(result.passed))
            self.assertEqual(0, len(result.failed))

        def test_run_test_fail(self):
            result = self.run_test(TARGET_MUL_SRC, self.TEST_SRC_FAIL)
            self.assertFalse(result.was_successful())
            self.assertFalse(result.is_incompetent())
            self.assertFalse(result.is_survived())
            self.assertIn('test_mul', result.get_killer())
            self.assertIsNotNone(result.get_exception_traceback())
            self.assertIsNone(result.get_exception())
            self.assertEqual(1, result.tests_run())
            self.assertEqual(0, result.tests_skipped())
            self.assertEqual(0, len(result.passed))
            self.assertEqual(1, len(result.failed))

        def test_run_test_skip(self):
            result = self.run_test(TARGET_MUL_SRC, self.TEST_SRC_SKIP)
            self.assertTrue(result.was_successful())
            self.assertFalse(result.is_incompetent())
            self.assertTrue(result.is_survived())
            self.assertIsNone(result.get_killer())
            self.assertIsNone(result.get_exception_traceback())
            self.assertIsNone(result.get_exception())
            self.assertEqual(0, result.tests_run())
            self.assertEqual(1, result.tests_skipped())
            self.assertEqual(0, len(result.passed))
            self.assertEqual(0, len(result.failed))


class UnittestTestRunnerTest(BaseTestCases.BaseTestRunnerTest):
    TEST_RUNNER_CLS = UnittestTestRunner
    TEST_SRC_SUCCESS = utils.f("""
        import target
        from unittest import TestCase
        class MulTest(TestCase):
            def test_mul(self):
                self.assertEqual(target.mul(2), 4)
        """)
    TEST_SRC_FAIL = utils.f("""
        import target
        from unittest import TestCase
        class MulTest(TestCase):
            def test_mul(self):
                self.assertEqual(target.mul(2), 5)
            """)

    TEST_SRC_SKIP = (utils.f("""
        import target
        from unittest import TestCase, skip
        class MulTest(TestCase):
            @skip("test skipping")
            def test_skipped(self):
                pass
        """))


class PytestTestRunnerTest(BaseTestCases.BaseTestRunnerTest):
    TEST_RUNNER_CLS = PytestTestRunner
    TEST_SRC_SUCCESS = utils.f("""
    import target
    def test_mul():
        assert target.mul(2) == 4
    """)
    TEST_SRC_FAIL = utils.f("""
    import target
    def test_mul():
        assert target.mul(2) == 5
    """)
    TEST_SRC_SKIP = utils.f("""
    import target
    import pytest
    @pytest.mark.skip(reason="test skipping")
    def test_mul():
        assert target.mul(2) == 4
    """)


class BaselineRunTest(unittest.TestCase):
    """The pytest runners run the original suite in one pytest call."""

    PASSING_SRC = utils.f("""
    import time
    def test_first():
        time.sleep(0.02)
    def test_second():
        pass
    """)
    OTHER_SRC = utils.f("""
    def test_other():
        pass
    """)
    FAILING_SRC = utils.f("""
    def test_broken():
        assert 1 == 2
    """)
    UNCOLLECTABLE_SRC = 'raise RuntimeError("cannot be collected")'
    UNITTEST_SRC = utils.f("""
    from unittest import TestCase
    class SomeTest(TestCase):
        def test_some(self):
            pass
    """)

    def load_tests(self, runner_cls, *sources):
        """Run the baseline over one test module per source and count the pytest calls."""
        with tempfile.TemporaryDirectory() as directory:
            tests = []
            for number, source in enumerate(sources):
                module = types.ModuleType('baseline_module_{0}'.format(number))
                # A name used once: pytest refuses a second file with the name of a loaded module.
                file_name = 'test_baseline_{0}_{1}.py'.format(uuid.uuid4().hex, number)
                module.__file__ = os.path.join(directory, file_name)
                with open(module.__file__, 'w') as module_file:
                    module_file.write(source)
                if runner_cls is UnittestTestRunner:
                    exec(source, module.__dict__)
                tests.append((module, None))
            test_loader = mock.Mock(names=[module.__name__ for module, _ in tests])
            test_loader.load.return_value = tests
            mutation_controller = controller.MutationController(
                runner_cls=runner_cls, target_loader=None, test_loader=test_loader, views=[],
                mutant_generator=None, disable_stdout=True)
            with mock.patch('pytest.main', wraps=pytest.main) as pytest_main:
                try:
                    return mutation_controller.load_and_check_tests(), pytest_main.call_count
                except controller.TestsFailAtOriginal as error:
                    return error.result, pytest_main.call_count

    def test_pytest_runners_call_pytest_once(self):
        for runner_cls in (PytestTestRunner, PytestSubprocessTestRunner):
            with self.subTest(runner=runner_cls.__name__):
                (test_modules, total_duration, number_of_tests), calls = self.load_tests(
                    runner_cls, self.PASSING_SRC, self.OTHER_SRC)

                self.assertEqual(1, calls)
                self.assertEqual(3, number_of_tests)
                self.assertEqual(['baseline_module_0', 'baseline_module_1'],
                                 [module.__name__ for module, _, _ in test_modules])
                self.assertEqual([None, None], [target for _, target, _ in test_modules])
                durations = [duration for _, _, duration in test_modules]
                self.assertGreaterEqual(durations[0], 0.02)
                self.assertGreater(durations[1], 0)
                self.assertGreaterEqual(total_duration, sum(durations))

    def test_failure_in_a_later_module_is_reported(self):
        result, calls = self.load_tests(PytestTestRunner, self.PASSING_SRC, self.FAILING_SRC)

        self.assertEqual(1, calls)
        self.assertEqual(1, len(result.failed))
        self.assertIn('test_broken', result.failed[0].name)

    def test_collection_error_fails_the_baseline(self):
        result, _ = self.load_tests(PytestTestRunner, self.PASSING_SRC, self.UNCOLLECTABLE_SRC)

        self.assertEqual(1, len(result.failed))
        self.assertIn('cannot be collected', result.failed[0].short_message)

    def test_no_test_modules_makes_no_call(self):
        self.assertEqual((([], 0, 0), 0), self.load_tests(PytestTestRunner))

    def test_unittest_runner_runs_each_module(self):
        with mock.patch.object(UnittestTestRunner, 'run_test', autospec=True,
                               side_effect=UnittestTestRunner.run_test) as run_test:
            (test_modules, _, number_of_tests), calls = self.load_tests(
                UnittestTestRunner, self.UNITTEST_SRC, self.UNITTEST_SRC)

        self.assertEqual(0, calls)
        self.assertEqual(2, run_test.call_count)
        self.assertEqual(2, len(test_modules))
        self.assertEqual(2, number_of_tests)


class PytestSubprocessRecordingHookTest(unittest.TestCase):
    """The observation hook of the subprocess runner is opt-in (MUTPY_OBS_DIR)."""

    def _run(self, env_extra):
        import os
        from unittest import mock
        from mutpy.test_runners.pytest_subprocess_runner import PytestSubprocessTestRunner
        runner = PytestSubprocessTestRunner.__new__(PytestSubprocessTestRunner)
        runner.test_loader = mock.Mock(names=['test_app'])
        runner.timeout_factor = 5
        proc = mock.Mock(returncode=0, stdout='1 passed', stderr='')
        with mock.patch.dict(os.environ, env_extra), \
                mock.patch('subprocess.run', return_value=proc) as run:
            os.environ.pop('MUTPY_OBS_DIR', None) if 'MUTPY_OBS_DIR' not in env_extra else None
            runner._run_pytest(1)
            runner._run_pytest(1)
        return run.call_args_list

    def test_default_keeps_fail_fast_and_adds_no_tag(self):
        calls = self._run({})
        args, kwargs = calls[0]
        self.assertIn('-x', args[0])
        self.assertNotIn('MUTPY_OBS_MUTANT', kwargs['env'])

    def test_recording_drops_fail_fast_and_tags_mutants_in_order(self):
        calls = self._run({'MUTPY_OBS_DIR': '/tmp/obs'})
        self.assertNotIn('-x', calls[0][0][0])
        self.assertEqual(calls[0][1]['env']['MUTPY_OBS_MUTANT'], 'm01')
        self.assertEqual(calls[1][1]['env']['MUTPY_OBS_MUTANT'], 'm02')
