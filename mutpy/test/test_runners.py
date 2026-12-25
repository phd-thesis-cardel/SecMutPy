import unittest

from mutpy import utils
from mutpy.test.utils import FileMockModulesLoader
from mutpy.test_runners import UnittestTestRunner, PytestTestRunner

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
