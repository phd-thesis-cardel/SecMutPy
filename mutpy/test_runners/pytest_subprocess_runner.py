"""Process-isolated pytest runner.

Each mutant is written to its target module's file and tested in a fresh
``pytest`` subprocess, so module-level import side effects (for example a
Flask-RESTX namespace that registers its resources at import time) cannot
accumulate across mutants. This removes the false ``incompetent`` verdicts that
the in-process runner produces on web-application modules, where reloading the
mutated module re-registers routes and raises.

Opt in with ``--runner pytest-subprocess``. The baseline run and coverage are
handled in-process by the parent (a single import, no accumulation); only the
per-mutant test execution is isolated.
"""
import ast
import os
import re
import subprocess
import sys

from mutpy import utils
from mutpy.test_runners.base import BaseTestRunner, SerializableMutationTestResult
from mutpy.test_runners.pytest_runner import PytestBaselineMixin, PytestTestSuite

_PASSED_RE = re.compile(r'(\d+) passed')
_FAILED_RE = re.compile(r'(\d+) failed')


def _survived(tests_run):
    return SerializableMutationTestResult(False, True, 'None', 'None', None, tests_run, ())


def _killed(killer, message, tests_run):
    return SerializableMutationTestResult(False, False, killer, message, None, tests_run, (killer,))


def _incompetent(message):
    return SerializableMutationTestResult(True, False, 'None', 'None', RuntimeError(message), 0, ())


class PytestSubprocessTestRunner(PytestBaselineMixin, BaseTestRunner):
    test_suite_cls = PytestTestSuite
    isolated = True
    _mutant_seq = 0

    def inject_coverage(self, target_ast, target_module):
        # In-process coverage would re-exec the target module and trigger the
        # import side effects this runner exists to avoid; skip it.
        return None, None

    def run_tests_with_mutant_isolated(self, target_module, mutant_ast, mutations, total_duration):
        timer = utils.Timer()
        target_file = target_module.__file__
        try:
            source = ast.unparse(mutant_ast)
        except Exception as exc:  # noqa: BLE001 - unparse failure is an incompetent mutant
            return _incompetent('unparse failed: {0}'.format(exc)), timer.stop()

        with open(target_file, 'r') as handle:
            original = handle.read()
        try:
            with open(target_file, 'w') as handle:
                handle.write(source)
            # Two mutants written within the same second and of the same size
            # leave the interpreter's mtime-and-size check satisfied, so the
            # subprocess would import the previous mutant's bytecode and
            # inherit its verdict. Drop the cached bytecode of the target
            # before every run and forbid the child to write a new one.
            self._drop_bytecode(target_file)
            result = self._run_pytest(total_duration)
        finally:
            with open(target_file, 'w') as handle:
                handle.write(original)
        return result, timer.stop()

    @staticmethod
    def _drop_bytecode(target_file):
        stem = os.path.splitext(os.path.basename(target_file))[0]
        cache_dir = os.path.join(os.path.dirname(target_file), '__pycache__')
        if os.path.isdir(cache_dir):
            for name in os.listdir(cache_dir):
                if name.startswith(stem + '.'):
                    try:
                        os.remove(os.path.join(cache_dir, name))
                    except OSError:
                        pass

    def _run_pytest(self, total_duration):
        # Opt-in observation recording: with MUTPY_OBS_DIR set, tag the child with
        # the mutant number and run every test (no -x) so a recording plugin sees
        # all requests. Off by default; the verdict logic below is unchanged.
        recording = bool(os.environ.get('MUTPY_OBS_DIR'))
        self._mutant_seq += 1
        args = [sys.executable, '-B', '-m', 'pytest', '-q', '-p', 'no:cacheprovider']
        if not recording:
            args.insert(4, '-x')
        for name in self.test_loader.names:
            # A test module that lives as a file under the working directory is
            # passed by path, so pytest picks its rootdir there and loads the
            # sibling conftest.py; ``--pyargs`` imports the module without the
            # conftest and every fixture-using test errors out, which the exit
            # code 1 would then report as a kill. Modules that only resolve on
            # sys.path keep the ``--pyargs`` route.
            candidate = os.path.join(os.getcwd(), name.replace('.', os.sep) + '.py')
            if os.path.isfile(candidate):
                args.append(candidate)
            else:
                args += ['--pyargs', name]
        timeout = self.timeout_factor * (total_duration if total_duration > 1 else 1) + 5
        try:
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
            if recording:
                env['MUTPY_OBS_MUTANT'] = 'm{0:02d}'.format(self._mutant_seq)
            proc = subprocess.run(args, cwd=os.getcwd(), env=env,
                                  capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return None  # the controller treats a falsy result as a timeout

        out = (proc.stdout or '') + (proc.stderr or '')
        passed = int(_PASSED_RE.search(out).group(1)) if _PASSED_RE.search(out) else 0
        failed = int(_FAILED_RE.search(out).group(1)) if _FAILED_RE.search(out) else 0
        if proc.returncode == 0:
            return _survived(passed)
        if proc.returncode == 1:
            return _killed(self._first_failure(out), out[-2000:], passed + failed)
        # returncode >= 2: collection or usage error -> the mutant module did not
        # load or run, which is a genuine incompetent mutant.
        return _incompetent('pytest exit {0}'.format(proc.returncode))

    @staticmethod
    def _first_failure(out):
        for line in out.splitlines():
            if line.startswith('FAILED '):
                return line.split()[1]
        return 'unknown'
