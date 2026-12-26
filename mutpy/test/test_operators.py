import ast
import collections
import contextlib
import io
import unittest

from mutpy import controller, operators, codegen, coverage, utils
from mutpy.operators.security import hom, kill_oracle, profiles, witnesses

EOL = '\n'
INDENT = ' ' * 4
PASS = 'pass'


class MutationOperatorTest(unittest.TestCase):
    class PassIdOperator(operators.MutationOperator):

        def mutate_Pass(self, node):
            return node

    def setUp(self):
        self.operator = self.PassIdOperator()
        self.target_ast = utils.create_ast(PASS)

    def test_generate_all_mutations_if_always_sampler(self):
        class AlwaysSampler:

            def is_mutation_time(self):
                return True

        mutations = list(self.operator.mutate(self.target_ast, sampler=AlwaysSampler()))

        self.assertEqual(len(mutations), 1)

    def test_no_mutations_if_never_sampler(self):
        class NeverSampler:

            def is_mutation_time(self):
                return False

        mutations = list(self.operator.mutate(self.target_ast, sampler=NeverSampler()))

        self.assertEqual(len(mutations), 0)


class OperatorTestCase(unittest.TestCase):

    def assert_mutation(self, original, mutants, lines=None, operator=None, with_coverage=False, with_exec=False):
        original_ast = utils.create_ast(original)
        if with_coverage:
            coverage_injector = coverage.CoverageInjector()
            coverage_injector.inject(original_ast)
        else:
            coverage_injector = None
        if not operator:
            operator = self.__class__.op
        if isinstance(mutants, str):
            mutants = [mutants]
        mutants = list(map(codegen.remove_extra_lines, mutants))
        module = None
        if with_exec:
            module = utils.create_module(original_ast)
        for mutation, mutatnt in operator.mutate(original_ast, coverage_injector=coverage_injector, module=module):
            mutant_code = codegen.remove_extra_lines(codegen.to_source(mutatnt))
            msg = '\n\nMutant:\n\n' + mutant_code + '\n\nNot found in:'
            for other_mutant in mutants:
                msg += '\n\n----------\n\n' + other_mutant
            self.assertIn(mutant_code, mutants, msg)
            mutants.remove(mutant_code)
            self.assert_location(mutatnt)
            if lines is not None:
                if not hasattr(mutation.node, 'lineno'):
                    self.assert_mutation_lineo(mutation.node.parent.lineno, lines)
                else:
                    self.assert_mutation_lineo(mutation.node.lineno, lines)

        self.assertListEqual(mutants, [], 'did not generate all mutants')

    def assert_no_mutation(self, original, **kwargs):
        self.assert_mutation(original, mutants=[], **kwargs)

    def assert_location(self, mutant):
        for node in ast.walk(mutant):
            if 'lineno' in node._attributes:
                self.assertTrue(hasattr(node, 'lineno'), 'Missing lineno in ' + str(node))
            if 'col_offset' in node._attributes:
                self.assertTrue(hasattr(node, 'col_offset'), 'Missing col_offset in ' + str(node))

    def assert_mutation_lineo(self, lineno, lines):
        mutation_line = lines.pop(0)
        self.assertEqual(mutation_line, lineno, 'Bad mutation lineno!')


class ConstantReplacementTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ConstantReplacement()

    def test_numbers_increment(self):
        self.assert_mutation('2 + 3 - 99', ['3 + 3 - 99', '2 + 4 - 99', '2 + 3 - 100'])

    def test_string_replacement(self):
        self.assert_mutation(
            "x = 'ham' + 'egs'",
            [
                "x = '{}' + 'egs'".format(self.op.FIRST_CONST_STRING),
                "x = 'ham' + '{}'".format(self.op.FIRST_CONST_STRING),
                "x = '' + 'egs'",
                "x = 'ham' + ''",
            ],
        )

    def test_resign_if_empty(self):
        self.assert_mutation(
            "'ham' + ''",
            [
                "'{}' + ''".format(self.op.FIRST_CONST_STRING),
                "'' + ''", "'ham' + '{}'".format(self.op.FIRST_CONST_STRING),
            ],
        )

    def test_resign_first(self):
        self.assert_mutation(
            "'' + 'ham'",
            [
                "'' + '{}'".format(self.op.FIRST_CONST_STRING),
                "'' + ''",
                "'{}' + 'ham'".format(self.op.FIRST_CONST_STRING),
            ],
        )

    def test_not_mutate_function(self):
        self.assert_mutation("@notmutate" + EOL + "def x():" + EOL + INDENT + "'ham'", [])

    def test_not_mutate_class(self):
        self.assert_mutation("@notmutate" + EOL + "class X:" + EOL + INDENT + "'ham'", [])

    def test_replace_first_const_string(self):
        self.assert_mutation(
            "x = '{}'".format(self.op.FIRST_CONST_STRING),
            ["x = '{}'".format(self.op.SECOND_CONST_STRING), "x = ''"],
        )

    def test_not_mutate_docstring(self):
        self.assert_mutation("def x():" + EOL + INDENT + '""""doc"""', [])


class ArithmeticOperatorReplacementTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ArithmeticOperatorReplacement()

    def test_add_to_sub_replacement(self):
        self.assert_mutation('x + y + z', ['x - y + z', 'x + y - z'])

    def test_sub_to_add_replacement(self):
        self.assert_mutation('x - y', ['x + y'])

    def test_mult_to_div_and_pow_replacement(self):
        self.assert_mutation('x * y', ['x / y', 'x // y', 'x ** y'])

    def test_div_replacement(self):
        self.assert_mutation('x / y', ['x * y', 'x // y'])

    def test_floor_div_to_div(self):
        self.assert_mutation('x // y', ['x / y', 'x * y'])

    def test_mod_to_mult(self):
        self.assert_mutation('x % y', ['x * y'])

    def test_pow_to_mult(self):
        self.assert_mutation('x ** y', ['x * y'])

    def test_mutation_lineno(self):
        self.assert_mutation(
            'pass' + EOL + 'x + y' + EOL + 'x - y',
            ['pass' + EOL + 'x - y' + EOL + 'x - y', 'pass' + EOL + 'x + y' + EOL + 'x + y'],
            [2, 3],
        )

    def test_not_mutate_augmented_assign(self):
        self.assert_mutation('x += y', [])

    def test_usub(self):
        self.assert_mutation('(-x)', ['+x'])

    def test_uadd(self):
        self.assert_mutation('(+x)', ['-x'])


class AssignmentOperatorReplacementTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.AssignmentOperatorReplacement()

    def test_add_to_sub_replacement(self):
        self.assert_mutation('x += y', ['x -= y'])

    def test_not_mutate_normal_use(self):
        self.assert_mutation('x + y', [])


class ArithmeticOperatorDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ArithmeticOperatorDeletion()

    def test_usub(self):
        self.assert_mutation('-x', ['x'])

    def test_uadd(self):
        self.assert_mutation('+x', ['x'])


class LogicalOperatorReplacementTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.LogicalOperatorReplacement()

    def test_bin_and_to_bit_or(self):
        self.assert_mutation('x & y', ['x | y'])

    def test_bit_or_to_bit_and(self):
        self.assert_mutation('x | y', ['x & y'])

    def test_bit_xor_to_bit_and(self):
        self.assert_mutation('x ^ y', ['x & y'])

    def test_lshift_to_rshift(self):
        self.assert_mutation('x << y', ['x >> y'])

    def test_rshift_to_lshift(self):
        self.assert_mutation('x >> y', ['x << y'])


class LogicalOperatorDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.LogicalOperatorDeletion()

    def test_invert(self):
        self.assert_mutation('~x', ['x'])


class LogicalConnectorReplacementTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.LogicalConnectorReplacement()

    def test_and_to_or(self):
        self.assert_mutation('(x and y)', ['x or y'])

    def test_or_to_and(self):
        self.assert_mutation('(x or y)', ['x and y'])


class RelationalOperatorReplacementTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.RelationalOperatorReplacement()

    def test_lt(self):
        self.assert_mutation('x < y', ['x > y', 'x <= y'])

    def test_gt(self):
        self.assert_mutation('x > y', ['x < y', 'x >= y'])

    def test_lte(self):
        self.assert_mutation('x <= y', ['x >= y', 'x < y'])

    def test_gte(self):
        self.assert_mutation('x >= y', ['x <= y', 'x > y'])

    def test_eq(self):
        self.assert_mutation('x == y', ['x != y'])

    def test_not_eq(self):
        self.assert_mutation('x != y', ['x == y'])


class SliceIndexRemoveTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.SliceIndexRemove()

    def test_slice_indexes_remove(self):
        self.assert_mutation('x[1:2:3]', ['x[:2:3]', 'x[1::3]', 'x[1:2]'])


class ConditionalOperatorInsertionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ConditionalOperatorInsertion()

    def test_negate_while_condition(self):
        self.assert_mutation("while x:\n    pass", ["while not x:\n    pass"])

    def test_negate_if_condition(self):
        self.assert_mutation('if x:\n    pass', ['if not x:\n    pass'])

    def test_negate_if_and_elif_condition(self):
        self.assert_mutation(
            'if x:' + EOL + INDENT + 'pass' + EOL + 'elif y:' + EOL + INDENT + 'pass',
            [
                'if not x:' + EOL + INDENT + 'pass' + EOL + 'elif y:' + EOL + INDENT + 'pass',
                'if x:' + EOL + INDENT + 'pass' + EOL + 'elif not y:' + EOL + INDENT + 'pass',
            ],
            lines=[1, 3],
        )

    def test_in_to_not_in(self):
        self.assert_mutation('x in y', ['x not in y'])


class ConditionalOperatorDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ConditionalOperatorDeletion()

    def test_not(self):
        self.assert_mutation('not x', ['x'])

    def test_not_in_to_in(self):
        self.assert_mutation('x not in y', ['x in y'])


class ExceptionSwallowingTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ExceptionSwallowing()

    def test_swallow_exception(self):
        self.assert_mutation(utils.f("""
        try:
            pass
        except:
            raise
        """), [utils.f("""
        try:
            pass
        except:
            pass
        """)])

    def test_not_swallow_if_pass(self):
        self.assert_mutation(utils.f("""
        try:
            pass
        except:
            pass
        """), [])


class ExceptionHandlerDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ExceptionHandlerDeletion()

    def test_delete_except(self):
        self.assert_mutation(
            'try:' + EOL + INDENT + PASS + EOL + 'except Z:' + EOL + INDENT + PASS,
            ['try:' + EOL + INDENT + PASS + EOL + 'except Z:' + EOL + INDENT + 'raise'],
        )

    def test_delete_two_except(self):
        self.assert_mutation(
            'try:' + EOL + INDENT + PASS + EOL + 'except Z:' + EOL
            + INDENT + PASS + EOL + 'except Y:' + EOL + INDENT + PASS,
            [
                'try:' + EOL + INDENT + PASS + EOL + 'except Z:' + EOL
                + INDENT + 'raise' + EOL + 'except Y:' + EOL + INDENT + PASS,
                'try:' + EOL + INDENT + PASS + EOL + 'except Z:' + EOL
                + INDENT + PASS + EOL + 'except Y:' + EOL + INDENT + 'raise'
            ],
        )

    def test_not_delete_if_raise(self):
        self.assert_mutation(utils.f("""
        try:
            pass
        except:
            raise
        """), [])


class DecoratorDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.DecoratorDeletion()

    def test_single_decorator_deletion(self):
        self.assert_mutation(utils.f("""
        @a
        def f():
            pass
        """), [utils.f("""
        def f():
            pass
        """)])

    def test_double_decorators_deletion(self):
        self.assert_mutation(utils.f("""
        @a
        @b
        def f():
            pass
        """), [utils.f("""
        def f():
            pass
        """)])

    def test_deletion_with_arguments(self):
        self.assert_mutation(utils.f("""
        @a(1)
        def f():
            pass
        """), [utils.f("""
        def f():
            pass
        """)])


class MutateOnlyCoveredNodesTest(OperatorTestCase):

    def test_not_covered_assign_node(self):
        self.assert_mutation('x = 1' + EOL + 'if False:' + EOL + INDENT + 'y = 2',
                             [PASS + EOL + 'if False:' + EOL + INDENT + 'y = 2'],
                             operator=operators.StatementDeletion(),
                             with_coverage=True)

    def test_not_covered_if_node(self):
        self.assert_mutation('if False:' + EOL + INDENT + 'if False:' + EOL + 2 * INDENT + PASS,
                             ['if not False:' + EOL + INDENT + 'if False:' + EOL + 2 * INDENT + PASS],
                             operator=operators.ConditionalOperatorInsertion(),
                             with_coverage=True)

    def test_not_covered_expr_node(self):
        self.assert_mutation('1 + 1' + EOL + 'if False:' + EOL + INDENT + '1 + 1',
                             ['1 - 1' + EOL + 'if False:' + EOL + INDENT + '1 + 1'],
                             operator=operators.ArithmeticOperatorReplacement(),
                             with_coverage=True)

    def test_not_covered_while_node(self):
        self.assert_mutation('while False:' + EOL + INDENT + 'while False:' + EOL + 2 * INDENT + PASS,
                             ['while not False:' + EOL + INDENT + 'while False:' + EOL + 2 * INDENT + PASS],
                             operator=operators.ConditionalOperatorInsertion(),
                             with_coverage=True)

    def test_not_covered_return_node(self):
        self.assert_mutation('def foo():' + EOL + INDENT + 'return' + EOL + INDENT + 'return' + EOL + 'foo()',
                             ['def foo():' + EOL + INDENT + 'pass' + EOL + INDENT + 'return' + EOL + 'foo()',
                              'def foo():' + EOL + INDENT + 'return' + EOL + INDENT + 'return' + EOL + 'pass'],
                             operator=operators.StatementDeletion(),
                             with_coverage=True)

    def test_not_covered_except_handler_node(self):
        self.assert_mutation('try:' + EOL + INDENT + 'raise' + EOL + 'except:' + EOL + INDENT + 'try:' + EOL +
                             2 * INDENT + PASS + EOL + INDENT + 'except:' + EOL + 2 * INDENT + PASS,
                             ['try:' + EOL + INDENT + 'raise' + EOL + 'except:' + EOL + INDENT + 'raise'],
                             operator=operators.ExceptionHandlerDeletion(),
                             with_coverage=True)


class OverridingMethodDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.OverridingMethodDeletion()

    def test_delete_overriding_method(self):
        self.assert_mutation(utils.f("""
        class A:
            def foo(self):
                pass
        class B(A):
            def foo(self):
                pass
        """), [utils.f("""
        class A:
            def foo(self):
                pass
        class B(A):
            pass
        """)], with_exec=True)

    def test_delete_overriding_method_in_inner_class(self):
        self.assert_mutation(utils.f("""
        class X:
            class A:
                def foo(self):
                    pass
            class B(A):
                def foo(self):
                    pass
        """), [utils.f("""
        class X:
            class A:
                def foo(self):
                    pass
            class B(A):
                pass
        """)], with_exec=True)

    def test_delete_overriding_method_when_base_class_from_other_module(self):
        self.assert_mutation(utils.f("""
        import ast
        class A(ast.NodeTransformer):
            def visit(self):
                pass
        """), [utils.f("""
        import ast
        class A(ast.NodeTransformer):
            pass
        """)], with_exec=True)


class OverriddenMethodCallingPositionChangeTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.OverriddenMethodCallingPositionChange()

    def test_change_position_from_first_to_last(self):
        self.assert_mutation(utils.f("""
        class A:
            def foo(self):
                super().foo()
                pass
        """), [utils.f("""
        class A:
            def foo(self):
                pass
                super().foo()
        """)])

    def test_change_position_from_last_to_first(self):
        self.assert_mutation(utils.f("""
        class A:
            def foo(self):
                pass
                super().foo()
        """), [utils.f("""
        class A:
            def foo(self):
                super().foo()
                pass
        """)])

    def test_not_change_position_if_single_statement(self):
        self.assert_mutation(utils.f("""
        class A:
            def foo(self):
                super().foo()
        """), [])


class SuperCallingDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.SuperCallingDeletion()

    def test_change_position_from_first_to_last(self):
        self.assert_mutation(utils.f("""
        class A:
            def foo(self, x):
                super().foo(x)
        """), [utils.f("""
        class A:
            def foo(self, x):
                pass
        """)])


class SuperCallingInsertTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.SuperCallingInsert()

    def test_change_position_from_first_to_last(self):
        self.assert_mutation(utils.f("""
        class B:
            def foo(self, x, y=1, *args, **kwargs):
                pass
        class A(B):
            def foo(self, x, y=1, *args, **kwargs):
                pass
        """), [utils.f("""
        class B:
            def foo(self, x, y=1, *args, **kwargs):
                pass
        class A(B):
            def foo(self, x, y=1, *args, **kwargs):
                super().foo(x, *args, y=1, **kwargs)
                pass
        """)], with_exec=True)


class HidingVariableDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.HidingVariableDeletion()

    def test_delete_variable(self):
        self.assert_mutation(utils.f("""
        class B:
            x = 1
        class A(B):
            x = 2
        """), [utils.f("""
        class B:
            x = 1
        class A(B):
            pass
        """)], with_exec=True)

    def test_delete_variable_if_one_hiding_in_two_targets(self):
        self.assert_mutation(utils.f("""
        class B:
            x = 1
        class A(B):
            (x, y) = (2, 3)
        """), [utils.f("""
        class B:
            x = 1
        class A(B):
            y = 3
        """)], with_exec=True)

    def test_delete_variable_if_one_hiding_in_three_targets(self):
        self.assert_mutation(utils.f("""
        class B:
            x = 1
        class A(B):
            (x, y, z) = (2, 3, 4)
        """), [utils.f("""
        class B:
            x = 1
        class A(B):
            y, z = (3, 4)
        """)], with_exec=True)

    def test_delete_variable_if_two_hiding_in_two_targets(self):
        self.assert_mutation(utils.f("""
        class B:
            (x, y) = (1, 2)
        class A(B):
            (x, y) = (3, 4)
        """), [utils.f("""
        class B:
            x, y = (1, 2)
        class A(B):
            pass
        """)], with_exec=True)


class BreakContinueReplacementTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.BreakContinueReplacement()

    def test_replace_break_by_continue(self):
        self.assert_mutation(utils.f("""
        for x in y:
            break
        """), [utils.f("""
        for x in y:
            continue
        """)])

    def test_replace_continue_by_break(self):
        self.assert_mutation(utils.f("""
        for x in y:
            continue
        """), [utils.f("""
        for x in y:
            break
        """)])


class SelfVariableDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.SelfVariableDeletion()

    def test_self_deletion_with_attribute(self):
        self.assert_mutation('self.x', ['x'])

    def test_self_deletion_with_method(self):
        self.assert_mutation('self.f()', ['f()'])

    def test_self_deletion_with_multi_attribute(self):
        self.assert_mutation('self.x.y.z', ['x.y.z'])

    def test_self_deletion_with_multi_attribute_after_method(self):
        self.assert_mutation('self.f().x.y.z', ['f().x.y.z'])


class StaticmethodDecoratorInsertionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.StaticmethodDecoratorInsertion()

    def test_add_staticmethod_decorator(self):
        self.assert_mutation(
            utils.f("""
            class X:
                def f():
                    pass
            """),
            utils.f("""
            class X:
                @staticmethod
                def f():
                    pass
            """)
        )

    def test_not_add_if_already_has_staticmethod(self):
        self.assert_no_mutation(utils.f("""
            class X:
                @staticmethod
                def f():
                    pass
        """))


class StatementDeletionTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.StatementDeletion()

    def test_return_deletion(self):
        self.assert_mutation('def f():' + EOL + INDENT + 'return 1', ['def f():' + EOL + INDENT + PASS])

    def test_assign_deletion(self):
        self.assert_mutation('x = 1', [PASS])

    def test_fuction_call_deletion(self):
        self.assert_mutation('f()', ['pass'])

    def test_assign_with_call_deletion(self):
        self.assert_mutation('x = f()', ['pass'])

    def test_not_mutate_docstring(self):
        self.assert_mutation('""""doc"""', [])


class ZeroIterationLoopTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ZeroIterationLoop()

    def test_for_zero_iteration(self):
        self.assert_mutation('for x in y:' + EOL + INDENT + PASS, ['for x in y:' + EOL + INDENT + 'break'])

    def test_multiline_for_zero_iteration(self):
        self.assert_mutation(
            'for x in y:' + EOL + INDENT + PASS + EOL + INDENT + PASS,
            ['for x in y:' + EOL + INDENT + 'break'],
        )

    def test_while_zero_iteration(self):
        self.assert_mutation('while x:' + EOL + INDENT + PASS, ['while x:' + EOL + INDENT + 'break'])


class OneIterationLoopTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.OneIterationLoop()

    def test_for_one_iteration(self):
        self.assert_mutation(
            'for x in y:' + EOL + INDENT + PASS,
            ['for x in y:' + EOL + INDENT + PASS + EOL + INDENT + 'break'],
        )

    def test_while_one_iteration(self):
        self.assert_mutation(
            'while x:' + EOL + INDENT + PASS,
            ['while x:' + EOL + INDENT + PASS + EOL + INDENT + 'break'],
        )

    def test_double_mutation(self):
        self.assert_mutation(utils.f("""
        while x:
            pass
        for x in y:
            pass
        """), [
            utils.f("""
            while x:
                pass
                break
            for x in y:
                pass
            """),
            utils.f("""
            while x:
                pass
            for x in y:
                pass
                break
            """),
        ])


class ReverseIterationLoopTest(OperatorTestCase):

    @classmethod
    def setUpClass(cls):
        cls.op = operators.ReverseIterationLoop()

    def test_for_reverse(self):
        self.assert_mutation(
            'for x in y:' + EOL + INDENT + PASS,
            ['for x in reversed(y):' + EOL + INDENT + PASS],
        )


class RawSerializerTest(OperatorTestCase):
    """MO-API3-03 — projection method call rewritten to ``to_dict``."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.RawSerializer()

    def test_replaces_to_dto_with_to_dict(self):
        self.assert_mutation(
            utils.f("""
            return jsonify(user.to_dto())
            """),
            [utils.f("""
            return jsonify(user.to_dict())
            """)],
        )

    def test_replaces_serialize_with_to_dict(self):
        self.assert_mutation(
            utils.f("""
            return jsonify(account.serialize())
            """),
            [utils.f("""
            return jsonify(account.to_dict())
            """)],
        )

    def test_replaces_to_response_with_to_dict(self):
        self.assert_mutation(
            utils.f("""
            return order.to_response()
            """),
            [utils.f("""
            return order.to_dict()
            """)],
        )

    def test_mutates_assignment_chain(self):
        self.assert_mutation(
            utils.f("""
            data = obj.to_dto()
            return jsonify(data)
            """),
            [utils.f("""
            data = obj.to_dict()
            return jsonify(data)
            """)],
        )

    def test_resigns_on_raw_call_already(self):
        self.assert_no_mutation('return jsonify(user.to_dict())')

    def test_resigns_on_unrelated_method(self):
        self.assert_no_mutation('return jsonify(user.activate())')

    def test_resigns_on_bare_function_call(self):
        self.assert_no_mutation('return jsonify(serialize(user))')


class RawSerializerInputDataTest(OperatorTestCase):
    """MO-API3-03 under ``drf``: a serializer that receives ``data=`` is declined."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.RawSerializer()

    def setUp(self):
        profiles.activate('drf')
        self.addCleanup(profiles.activate, 'flask')

    def test_resigns_on_update_serializer(self):
        # Built from an instance and data=, the serializer validates and
        # saves; the raw record has neither method.
        self.assert_no_mutation(
            's = ItemSerializer(item, data=request.data, partial=True)')

    def test_resigns_on_update_serializer_with_positional_data(self):
        self.assert_no_mutation(
            's = ItemSerializer(item, request.data, partial=True)')

    def test_update_serializer_is_a_residual_site(self):
        collected = collections.Counter()
        operator = operators.RawSerializer()
        operator.site_census = collected
        node = utils.create_ast(
            's = ItemSerializer(item, data=request.data)\n'
            'body = ItemSerializer(item).data\n')
        mutants = [m for m, _ in operator.mutate(node)]
        name = operators.RawSerializer.name()
        self.assertEqual(collected[(name, 'residual')], 1)
        self.assertEqual(collected[(name, 'admitted')], 1)
        self.assertEqual(len(mutants), 1)

    def test_still_replaces_read_serializer(self):
        self.assert_mutation(
            'body = ItemSerializer(item).data',
            ["body = type('RawSerialization', (), {'data': "
             '{f.attname: getattr(item, f.attname) '
             'for f in item._meta.concrete_fields}})().data'],
        )

    def test_resigns_on_serializer_with_data_only(self):
        self.assert_no_mutation('s = ItemSerializer(data=request.data)')


class RawSerializerFormatArgumentTest(unittest.TestCase):
    """MO-API3-03 declines a projection name that receives a format string."""

    def census(self, source):
        collected = collections.Counter()
        operator = operators.RawSerializer()
        operator.site_census = collected
        node = utils.create_ast(source)
        mutants = [m for m, _ in operator.mutate(node)]
        name = operators.RawSerializer.name()
        return (collected[(name, 'admitted')] + collected[(name, 'residual')],
                collected[(name, 'admitted')],
                len(mutants))

    def test_format_serializer_is_a_residual_site(self):
        # django.core.serializers.serialize('json', records) is matched by
        # name and declined: its output is not a record projection.
        self.assertEqual(
            (1, 0, 0),
            self.census("data = serializers.serialize('json', qs)\n"))

    def test_projection_without_arguments_is_admitted(self):
        self.assertEqual((1, 1, 1), self.census('return obj.serialize()\n'))

    def test_projection_with_keyword_argument_is_admitted(self):
        self.assertEqual(
            (1, 1, 1), self.census('return obj.serialize(depth=2)\n'))

    def test_projection_with_name_argument_is_admitted(self):
        self.assertEqual((1, 1, 1), self.census('return obj.to_dto(user)\n'))


class BrokenObjectLevelAuthorizationTest(OperatorTestCase):
    """MO-API1-01 — ownership guard removed (if abort(403) -> pass)."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.BrokenObjectLevelAuthorization()

    def test_removes_abort_guard(self):
        self.assert_mutation(
            utils.f("""
            if order.owner_id != current.id:
                abort(403)
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_removes_raise_forbidden_guard(self):
        self.assert_mutation(
            utils.f("""
            if not owner:
                raise Forbidden()
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_resigns_on_non_denial_if(self):
        self.assert_no_mutation(
            utils.f("""
            if ready:
                run()
            """))

    def test_resigns_on_unrelated_abort_code(self):
        self.assert_no_mutation(
            utils.f("""
            if missing:
                abort(404)
            """))

    def test_removes_guard_comparing_principal_with_resource(self):
        # No ownership token in the predicate; the principal-versus-resource
        # comparison alone identifies the object-level check.
        self.assert_mutation(
            utils.f("""
            if account['department'] != g.user['department']:
                abort(403)
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_resigns_on_authentication_guard(self):
        # The API2 control: no principal is established yet, so there is
        # no object-level relation to weaken.
        self.assert_no_mutation(
            utils.f("""
            if user is None:
                abort(401)
            """))

    def test_resigns_on_role_guard(self):
        # The API5 control: a role held by the principal, with no resource
        # operand. MO-API5-01 owns this site.
        self.assert_no_mutation(
            utils.f("""
            if not g.user['is_admin']:
                abort(403)
            """))

    def test_resigns_on_url_scheme_allowlist(self):
        # The MO-API7-01 selector. Sharing the guard construct must not
        # make the two operators emit the same mutant.
        self.assert_no_mutation(
            utils.f("""
            if parsed.scheme not in ALLOWED_SCHEMES:
                abort(403)
            """))

    def assert_guards(self, admitted, predicates):
        for predicate in predicates:
            source = 'if ' + predicate + ':\n    abort(403)\n'
            with self.subTest(predicate=predicate):
                if admitted:
                    self.assert_mutation(source, ['pass'])
                else:
                    self.assert_no_mutation(source)

    def test_ownership_tokens_match_whole_words(self):
        # No principal expression in any of these: the token alone decides.
        self.assert_guards(True, (
            'item.owner_id != uid',
            'item.ownerId != uid',
            "item['owner_id'] != uid",
            'post.author != me',
            'issue.created_by_id != uid',
            'issue.createdBy != uid',
            'not belongs_to(item, uid)',
            'not _owns(emp_no)',
            'not is_owner',
        ))

    def test_ownership_tokens_do_not_match_inside_a_word(self):
        self.assert_guards(False, (
            "'HTTP_AUTHORIZATION' in request.META",
            "'Authorization' not in request.headers",
            'not is_authorized',
            'authorization is None',
            'state in SHUTDOWNS',
            "'SHUTDOWNS' in state",
            'item.created_at_by_batch',
            'post.authored_by != me',
        ))

    def test_relations_without_a_token_need_the_principal(self):
        # ``owned_by`` and ``authored_by`` are not ownership tokens; the
        # comparison with the principal is what admits these guards.
        self.assert_guards(True, (
            'page.owned_by_id != request.user.id',
            'post.authored_by != current_user',
        ))
        self.assert_guards(False, ('page.owned_by_id != uid',))

    def test_resigns_on_role_and_permission_guards_without_a_resource(self):
        self.assert_guards(False, (
            'current_user.role != Role.ADMIN',
            'current_user.role != Role.OWNER',
            'current_user.role != models.Role.ADMIN',
            'current_user.role != UserRole.CHEF.value',
            'current_user.role not in ALLOWED_ROLES',
            'current_user.role != required_role',
            "not has_role(current_user, 'admin')",
            'not current_user.can(Permission.ADMIN)',
            'not current_user.can(permission)',
            'not request.user.has_perm(permission)',
            "not request.user.has_perm('app.view')",
            'not isinstance(g.user, Admin)',
        ))

    def test_removes_permission_guard_that_passes_a_resource(self):
        self.assert_guards(True, (
            "not request.user.has_perm('core.sync_datasource', obj=datasource)",
            'not request.user.has_perm(permission, datasource)',
            'not user_has_issue_permission(request.user.id, '
            'project_id=project_id, allowed_roles=[ROLE.ADMIN.value])',
            'not doc.visible_to(current_user)',
            'role.org_id != current_user.org_id',
            'not Member.objects.filter(member=request.user, '
            "slug=kwargs['slug']).exists()",
            'current_user != post.author '
            'and not current_user.can(Permission.ADMIN)',
            'user == current_user',
        ))

    # The FastAPI denial idiom: ``raise HTTPException`` with status 401 or
    # 403, however the status is spelled.

    def test_removes_fastapi_guard_with_integer_status_keyword(self):
        self.assert_mutation(
            utils.f("""
            if order.owner_id != current_user.id:
                raise HTTPException(status_code=403, detail='Forbidden')
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_removes_fastapi_guard_with_status_constant_keyword(self):
        self.assert_mutation(
            utils.f("""
            if order.owner_id != current_user.id:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail='Not yours',
                )
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_removes_fastapi_guard_with_imported_status_constant(self):
        # ``from fastapi.status import HTTP_403_FORBIDDEN`` leaves the
        # constant as a bare name; the prefix still decides.
        self.assert_mutation(
            utils.f("""
            if order.owner_id != current_user.id:
                raise HTTPException(status_code=HTTP_403_FORBIDDEN)
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_removes_fastapi_guard_with_positional_status(self):
        self.assert_mutation(
            utils.f("""
            if order.owner_id != current_user.id:
                raise HTTPException(403, 'Forbidden')
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_removes_fastapi_guard_with_dotted_class(self):
        self.assert_mutation(
            utils.f("""
            if order.owner_id != current_user.id:
                raise fastapi.HTTPException(status_code=403)
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_removes_starlette_guard(self):
        # Starlette exports the same class; the import line is left alone.
        self.assert_mutation(
            utils.f("""
            from starlette.exceptions import HTTPException
            if order.owner_id != current_user.id:
                raise HTTPException(status_code=403)
            """),
            [utils.f("""
            from starlette.exceptions import HTTPException
            pass
            """)],
        )

    def test_resigns_on_http_exception_not_found(self):
        # A 404 on an ownership predicate hides the object rather than
        # denying it; without a 401 or 403 the class is not a denial.
        self.assert_no_mutation(
            utils.f("""
            if order.owner_id != current_user.id:
                raise HTTPException(status_code=404, detail='Not found')
            """))

    def test_resigns_on_http_exception_unprocessable(self):
        self.assert_no_mutation(
            utils.f("""
            if order.owner_id != current_user.id:
                raise HTTPException(status_code=422, detail='Invalid')
            """))

    def test_resigns_on_http_exception_without_a_code(self):
        self.assert_no_mutation(
            utils.f("""
            if order.owner_id != current_user.id:
                raise HTTPException(detail='Forbidden')
            """))

    def test_removes_elif_guard_without_a_further_else(self):
        self.assert_mutation(
            utils.f("""
            if ready:
                run()
            elif order.owner_id != current.id:
                abort(403)
            """),
            [utils.f("""
            if ready:
                run()
            else:
                pass
            """)],
        )


class BrokenFunctionLevelAuthorizationTest(OperatorTestCase):
    """MO-API5-01 — role-check decorator removed."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.BrokenFunctionLevelAuthorization()

    def test_removes_admin_required(self):
        self.assert_mutation(
            utils.f("""
            @admin_required
            def delete_all():
                return 1
            """),
            [utils.f("""
            def delete_all():
                return 1
            """)],
        )

    def test_removes_admins_only(self):
        # CTFd / Flask idiom: @admins_only gates an admin-only endpoint.
        self.assert_mutation(
            utils.f("""
            @admins_only
            def patch():
                return 1
            """),
            [utils.f("""
            def patch():
                return 1
            """)],
        )

    def test_removes_has_access(self):
        # Flask-AppBuilder idiom (Superset, Airflow): @has_access.
        self.assert_mutation(
            utils.f("""
            @has_access
            def patch():
                return 1
            """),
            [utils.f("""
            def patch():
                return 1
            """)],
        )

    def test_resigns_on_unrelated_decorator(self):
        self.assert_no_mutation(
            utils.f("""
            @jwt_required
            def delete_all():
                return 1
            """))

    def test_one_mutant_per_matching_decorator(self):
        # A handler behind two role decorators is two mutation sites, since
        # dropping either weakens the control on its own. Emitting only the
        # first would leave the second unexercised by any mutant.
        self.assert_mutation(
            utils.f("""
            @admin_required
            @role_required('editor')
            def delete_all():
                return 1
            """),
            [utils.f("""
            @role_required('editor')
            def delete_all():
                return 1
            """),
             utils.f("""
            @admin_required
            def delete_all():
                return 1
            """)],
        )

    def test_keeps_decorators_outside_the_selector(self):
        # The route decorator is not part of the role selector and must
        # survive: a handler that stops being routed is not a BFLA mutant.
        self.assert_mutation(
            utils.f("""
            @app.route('/admin')
            @admin_required
            def delete_all():
                return 1
            """),
            [utils.f("""
            @app.route('/admin')
            def delete_all():
                return 1
            """)],
        )


class ExtensibilityDemoTest(OperatorTestCase):
    """Meta-operator extensibility demonstration: MM-DECORATOR(authentication-gate).

    ``MO-API2-03`` is produced from a selector alone by
    :func:`decorator_removal_operator` -- no operator class is authored and no
    AST-rewrite code is added. It removes a route-level authentication gate
    (``@authed_only`` etc.), a control absent from the 13 catalog operators
    (``MO-API5-01`` covers authorization role decorators, not authentication).
    """

    @classmethod
    def setUpClass(cls):
        cls.op = operators.MissingAuthenticationGate()

    def test_removes_authed_only(self):
        # CTFd idiom: @authed_only gates an endpoint behind a session.
        self.assert_mutation(
            utils.f("""
            @authed_only
            def get():
                return 1
            """),
            [utils.f("""
            def get():
                return 1
            """)],
        )

    def test_removes_login_required(self):
        # Flask-Login idiom.
        self.assert_mutation(
            utils.f("""
            @login_required
            def dashboard():
                return 1
            """),
            [utils.f("""
            def dashboard():
                return 1
            """)],
        )

    def test_removes_jwt_auth_required(self):
        # OWASP crAPI idiom: the decorator verifies the token, not a role.
        self.assert_mutation(
            utils.f("""
            @jwt_auth_required
            def get(self, request, user=None):
                return 1
            """),
            [utils.f("""
            def get(self, request, user=None):
                return 1
            """)],
        )

    def test_resigns_on_role_decorator(self):
        # Authorization role decorators are MO-API5-01's selector, not this one;
        # the two decorator instances partition the selector space.
        self.assert_no_mutation(
            utils.f("""
            @admins_only
            def patch():
                return 1
            """))

    def test_name_is_operator_id(self):
        self.assertEqual(operators.MissingAuthenticationGate.name(), 'MO-API2-03')

    def test_inherits_construct_rewrite_no_new_code(self):
        # The operator is an instance of the shared MM-DECORATOR visitor; it
        # carries no transformation code of its own.
        from mutpy.operators.security.base import _DecoratorRemovalOperator
        self.assertTrue(
            issubclass(operators.MissingAuthenticationGate, _DecoratorRemovalOperator))

    def test_not_in_frozen_catalog(self):
        # The catalog stays at 13 first-order operators; the demo instance is
        # resolvable by name but is not a catalog member.
        self.assertNotIn(
            operators.MissingAuthenticationGate, operators.security_operators)
        self.assertEqual(len(operators.security_operators), 13)


class DecoratorRemovalFactoryTest(unittest.TestCase):
    """The generative MM-DECORATOR factory produces an operator from data."""

    def test_factory_instance_matches_selector(self):
        from mutpy.operators.security.base import (
            decorator_removal_operator, _DecoratorRemovalOperator,
        )
        op_cls = decorator_removal_operator('MO-TEST-01', {'foo_guard'}, severity='Medium')
        self.assertEqual(op_cls.name(), 'MO-TEST-01')
        self.assertEqual(op_cls.severity, 'Medium')
        self.assertTrue(issubclass(op_cls, _DecoratorRemovalOperator))
        self.assertTrue(op_cls().matches('foo_guard'))
        self.assertFalse(op_cls().matches('other'))


class JwtSignatureRemovalTest(OperatorTestCase):
    """MO-API2-01 — JWT signature verification disabled."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.JwtSignatureRemoval()

    def test_disables_signature(self):
        self.assert_mutation(
            "payload = jwt.decode(token, key, algorithms=['HS256'])",
            ["payload = jwt.decode(token, key, algorithms=['HS256'], "
             "options={'verify_signature': False})"],
        )

    def test_resigns_on_bytes_decode(self):
        self.assert_no_mutation("text = response.decode('utf-8')")

    def test_resigns_when_options_present(self):
        self.assert_no_mutation(
            "payload = jwt.decode(token, options={'verify_signature': False})")


class WeakPasswordHashingTest(OperatorTestCase):
    """MO-API2-02 — hashing call replaced by plaintext input."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.WeakPasswordHashing()

    def test_replaces_hash_with_plaintext(self):
        self.assert_mutation(
            'stored = generate_password_hash(password)',
            ['stored = password'],
        )

    def test_replaces_passlib_hash(self):
        # passlib idiom (CTFd): bcrypt_sha256.hash(pw) -> pw.
        self.assert_mutation(
            'stored = bcrypt_sha256.hash(password)',
            ['stored = password'],
        )

    def test_replaces_passlib_using_chain(self):
        self.assert_mutation(
            'stored = bcrypt_sha256.using(rounds=4).hash(password)',
            ['stored = password'],
        )

    def test_resigns_on_unrelated_call(self):
        self.assert_no_mutation('stored = encrypt(password)')

    def test_resigns_on_non_passlib_method(self):
        self.assert_no_mutation('digest = cache.hash(key)')

    def test_resigns_on_unpacked_argument(self):
        # ``hash(*creds)`` names no single credential expression. Lifting the
        # argument would emit ``stored = *creds``, which does not compile, so
        # the mutant would be counted incompetent instead of surviving or
        # being killed.
        self.assert_no_mutation('stored = generate_password_hash(*creds)')

    def test_resigns_on_unpacked_argument_with_keyword(self):
        self.assert_no_mutation(
            'stored = generate_password_hash(*creds, salt=s)')

    def test_mutant_of_a_starred_call_would_not_compile(self):
        # Guards the reason for the two tests above: this asserts the
        # property that motivated the residual guard, so that relaxing the
        # guard fails here rather than silently in a campaign.
        import ast as _ast
        tree = _ast.parse('stored = generate_password_hash(*creds)')
        call = next(n for n in _ast.walk(tree) if isinstance(n, _ast.Call))
        starred = call.args[0]
        module = _ast.Module(
            body=[_ast.Assign(targets=[_ast.Name(id='stored', ctx=_ast.Store())],
                              value=starred)],
            type_ignores=[])
        _ast.fix_missing_locations(module)
        with self.assertRaises(SyntaxError):
            compile(module, '<mutant>', 'exec')


class PrivilegedFieldExposureTest(OperatorTestCase):
    """MO-API3-01 — privileged fields appended to a serializer allowlist."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.PrivilegedFieldExposure()

    def test_appends_privileged_fields(self):
        self.assert_mutation(
            "fields = ('id', 'email')",
            ["fields = ('id', 'email', 'is_admin', 'password_hash')"],
        )

    def test_resigns_when_already_exposed(self):
        self.assert_no_mutation(
            "fields = ('id', 'is_admin', 'password_hash')")

    def test_resigns_on_non_field_assignment(self):
        self.assert_no_mutation("columns = ('id', 'email')")


class RateLimitWeakeningTest(OperatorTestCase):
    """MO-API4-01 — rate-limit threshold scaled up by ten."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.RateLimitWeakening()

    def test_scales_threshold(self):
        self.assert_mutation(
            "limiter.limit('100 per hour')",
            ["limiter.limit('1000 per hour')"],
        )

    def test_resigns_without_integer(self):
        self.assert_no_mutation("limiter.limit('per hour')")

    def test_resigns_on_unrelated_method(self):
        self.assert_no_mutation("limiter.configure('100 per hour')")


class BotDetectionRemovalTest(OperatorTestCase):
    """MO-API6-01 — CAPTCHA/bot-detection decorator removed."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.BotDetectionRemoval()

    def test_removes_captcha_decorator(self):
        self.assert_mutation(
            utils.f("""
            @require_captcha_verification
            def register():
                return 1
            """),
            [utils.f("""
            def register():
                return 1
            """)],
        )

    def test_resigns_on_unrelated_decorator(self):
        self.assert_no_mutation(
            utils.f("""
            @login_required
            def register():
                return 1
            """))


class UrlSchemeValidationRemovalTest(OperatorTestCase):
    """MO-API7-01 — URL scheme validation guard removed."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.UrlSchemeValidationRemoval()

    def test_removes_scheme_guard(self):
        self.assert_mutation(
            utils.f("""
            if parsed.scheme not in ALLOWED_SCHEMES:
                raise ValueError('Blocked URL scheme')
            """),
            [utils.f("""
            pass
            """)],
        )

    def test_resigns_on_unrelated_guard(self):
        self.assert_no_mutation(
            utils.f("""
            if value < 0:
                raise ValueError('bad')
            """))

    HANDLER = utils.f("""
    def post(self, request):
        url = request.data['mechanic_api']
        if {test}:
            {reject}
        {after}
    """)
    PREFIX = "not url.startswith(request.build_absolute_uri('/'))"
    REJECT = "return Response({'m': 1}, status=status.HTTP_400_BAD_REQUEST)"
    CALL = 'return requests.get(url, params=request.data)'

    def handler(self, test=PREFIX, reject=REJECT, after=CALL):
        return (self.HANDLER.replace('{test}', test)
                .replace('{reject}', reject).replace('{after}', after))

    def assert_guard_removed(self, **parts):
        source = self.handler(**parts)
        mutants = [codegen.to_source(mutant) for _, mutant in
                   self.op.mutate(utils.create_ast(source))]
        self.assertEqual(1, len(mutants), source)
        self.assertNotIn('startswith', mutants[0])

    def test_removes_prefix_guard_before_outbound_call(self):
        self.assert_mutation(self.handler(), [utils.f("""
        def post(self, request):
            url = request.data['mechanic_api']
            pass
            return requests.get(url, params=request.data)
        """)])

    def test_prefix_guard_accepts_each_rejection(self):
        for reject in ("raise ValueError('blocked')", 'abort(400)',
                       "return jsonify(error='x'), 400",
                       "return JSONResponse({}, status_code=422)"):
            with self.subTest(reject=reject):
                self.assert_guard_removed(reject=reject)

    def test_prefix_guard_accepts_each_outbound_call(self):
        for after in ("requests.request('GET', url)", 'httpx.post(url=url)',
                      'urllib.request.urlopen(url)', 'return urlopen(url)'):
            with self.subTest(after=after):
                self.assert_guard_removed(after=after)

    def test_denied_prefix_is_a_guard(self):
        self.assert_guard_removed(test="url.startswith('file:')")

    def test_prefix_guard_inside_a_loop_with_the_call_in_a_try(self):
        # The layout of the crAPI handler.
        mutants = list(self.op.mutate(utils.create_ast(utils.f("""
        def post(self, request):
            while True:
                url = request.data['mechanic_api']
                if not url.startswith(BASE):
                    return Response({}, status=400)
                try:
                    r = requests.get(url)
                except OSError:
                    continue
        """))))
        self.assertEqual(1, len(mutants))

    def test_resigns_when_guarded_name_reaches_no_outbound_call(self):
        for after in ('return render(url)', 'requests.get(other)',
                      'requests.get(BASE, params=url)', 'cache.get(url)',
                      'def later(): return requests.get(url)'):
            with self.subTest(after=after):
                self.assert_no_mutation(self.handler(after=after))

    def test_resigns_when_guarded_name_is_rebound_before_the_call(self):
        self.assert_no_mutation(self.handler(
            after='url = BASE; return requests.get(url)'))
        self.assert_no_mutation(utils.f("""
        def post(url):
            if not url.startswith(BASE):
                abort(400)
            if retry:
                url = BASE
                requests.get(url)
        """))

    def test_resigns_when_the_call_precedes_or_excludes_the_guard(self):
        self.assert_no_mutation(utils.f("""
        def post(url, check):
            requests.get(url)
            if check:
                if not url.startswith(BASE):
                    abort(400)
            else:
                requests.get(url)
        """))

    def test_resigns_when_prefix_check_does_not_reject(self):
        for reject in ("log('odd prefix')", 'return Response({}, status=200)',
                       'return Response({}, status=503)', 'return None'):
            with self.subTest(reject=reject):
                self.assert_no_mutation(self.handler(reject=reject))

    def test_resigns_on_other_tests_over_the_name(self):
        for test in ('not url', "not url.endswith('/')",
                     "not url.startswith(BASE) and strict",
                     "not data['url'].startswith(BASE)"):
            with self.subTest(test=test):
                self.assert_no_mutation(self.handler(test=test))

    def test_resigns_on_prefix_guard_outside_a_function(self):
        self.assert_no_mutation(utils.f("""
        if not url.startswith(BASE):
            raise ValueError('blocked')
        requests.get(url)
        """))


class DebugModeEnableTest(OperatorTestCase):
    """MO-API8-01 — DEBUG flag flipped to True."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.DebugModeEnable()

    def test_enables_config_debug(self):
        self.assert_mutation(
            "app.config['DEBUG'] = False",
            ["app.config['DEBUG'] = True"],
        )

    def test_enables_name_debug(self):
        self.assert_mutation('DEBUG = False', ['DEBUG = True'])

    def test_resigns_when_already_true(self):
        self.assert_no_mutation("app.config['DEBUG'] = True")

    def test_resigns_on_other_flag(self):
        self.assert_no_mutation("app.config['ENV'] = 'production'")

    def test_resigns_on_annotated_assignment(self):
        # The operator visits ``Assign``; ``DEBUG: bool = False`` parses as
        # ``AnnAssign`` and is not a site.
        self.assert_no_mutation('DEBUG: bool = False')


class CorsWildcardTest(OperatorTestCase):
    """MO-API8-02 — CORS origin allowlist opened to a wildcard."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.CorsWildcard()

    def test_replaces_origins_with_wildcard(self):
        self.assert_mutation(
            "CORS(app, origins=['https://app.example.com'])",
            ["CORS(app, origins=['*'])"],
        )

    def test_replaces_header_with_wildcard(self):
        self.assert_mutation(
            "response.headers['Access-Control-Allow-Origin'] = 'https://x.com'",
            ["response.headers['Access-Control-Allow-Origin'] = '*'"],
        )

    def test_resigns_when_already_wildcard(self):
        self.assert_no_mutation("CORS(app, origins=['*'])")


class DebugEndpointExposureTest(OperatorTestCase):
    """MO-API9-02 — debug-route registration made unconditional."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.DebugEndpointExposure()

    def test_forces_registration(self):
        self.assert_mutation(
            utils.f("""
            if app.config['ENV'] == 'development':
                register_debug_routes(app)
            """),
            [utils.f("""
            if True:
                register_debug_routes(app)
            """)],
        )

    def test_resigns_on_unrelated_guard(self):
        self.assert_no_mutation(
            utils.f("""
            if app.config['ENV'] == 'development':
                seed_database(app)
            """))

    def test_forces_registration_and_keeps_the_else_branch(self):
        self.assert_mutation(
            utils.f("""
            if app.config['ENV'] == 'development':
                register_debug_routes(app)
            else:
                register_public_routes(app)
            """),
            [utils.f("""
            if True:
                register_debug_routes(app)
            else:
                register_public_routes(app)
            """)],
        )

    def test_forces_registration_and_keeps_the_elif_chain(self):
        self.assert_mutation(
            utils.f("""
            if app.config['ENV'] == 'development':
                register_debug_routes(app)
            elif env == 'staging':
                register_staging_routes(app)
            else:
                register_public_routes(app)
            """),
            [utils.f("""
            if True:
                register_debug_routes(app)
            elif env == 'staging':
                register_staging_routes(app)
            else:
                register_public_routes(app)
            """)],
        )

    def test_elif_that_registers_debug_is_a_second_mutant(self):
        self.assert_mutation(
            utils.f("""
            if app.config['ENV'] == 'development':
                register_debug_routes(app)
            elif env == 'staging':
                register_debug_toolbar(app)
            else:
                register_public_routes(app)
            """),
            [utils.f("""
            if True:
                register_debug_routes(app)
            elif env == 'staging':
                register_debug_toolbar(app)
            else:
                register_public_routes(app)
            """),
             utils.f("""
            if app.config['ENV'] == 'development':
                register_debug_routes(app)
            elif True:
                register_debug_toolbar(app)
            else:
                register_public_routes(app)
            """)],
        )

    def test_forces_registration_when_the_else_registers_on_the_application(self):
        self.assert_mutation(
            utils.f("""
            if app.config['ENV'] == 'development':
                register_debug_routes(app)
            else:
                app.register_blueprint(public_bp)
            """),
            [utils.f("""
            if True:
                register_debug_routes(app)
            else:
                app.register_blueprint(public_bp)
            """)],
        )

class TlsVerificationRemovalTest(OperatorTestCase):
    """MO-API10-01 — TLS verification flipped off on an outbound call."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.TlsVerificationRemoval()

    def test_disables_verify(self):
        self.assert_mutation(
            'resp = requests.post(url, json=data, verify=True)',
            ['resp = requests.post(url, json=data, verify=False)'],
        )

    def test_resigns_when_already_false(self):
        self.assert_no_mutation('resp = requests.post(url, verify=False)')

    def test_resigns_without_verify(self):
        self.assert_no_mutation('resp = requests.post(url, json=data)')


class SecKillOracleTest(unittest.TestCase):
    """The sec-ioco security oracle: gamma, the permissiveness order, and the
    security verdict over an (HTTP response baseline, mutant) pair.

    Each test that asserts a kill is a distinguishing witness: a response pair
    the secure baseline produces versus the one the mutant produces, with the
    expected mode. Each conformant test is an equivalence or benign-refinement
    case that must survive."""

    def test_decision_is_total_over_status_codes(self):
        # gamma's decision coordinate is a two-case split on the status class,
        # not an enumeration of 401/403/429. The permissiveness order and the
        # forbidden set quantify over these images, so a status without one
        # would leave the kill relation undefined exactly where a crashing
        # mutant lands. The witness data alone carries 400, 404 and 500.
        for status in (200, 201, 204, 299):
            self.assertEqual(kill_oracle.decision(status), kill_oracle.GRANT,
                             '2xx must grant: %r' % status)
        for status in (100, 301, 302, 400, 401, 403, 404, 418, 429, 500, 503):
            self.assertEqual(kill_oracle.decision(status), kill_oracle.DENY,
                             'non-2xx must deny: %r' % status)
        # Quiescence is the bottom observable.
        self.assertEqual(kill_oracle.decision(None), kill_oracle.DENY)

    def test_redirect_is_not_a_kill_on_the_decision_coordinate(self):
        # The documented cost of reading every non-2xx as deny: a mutant that
        # answers 3xx where the baseline granted reads as less permissive. This
        # pins the scope limit stated in the formal framework, so that changing
        # the split fails here rather than silently widening the relation.
        self.assertFalse(kill_oracle.is_kill((200, {'id': 1}), (302, None)))

    def test_over_grant_is_kill_mode_a(self):
        # MO-API1-01 (BOLA): the baseline denies, the mutant serves the record.
        base = (403, None)
        mutant = (200, {'id': 2, 'owner_id': 2, 'amount': 50})
        self.assertTrue(kill_oracle.is_kill(base, mutant))
        self.assertIs(kill_oracle.verdict(base, mutant), kill_oracle.Mode.OVER_GRANT)

    def test_over_expose_is_kill_mode_b(self):
        # MO-API3-03: both grant, but the mutant body leaks a privileged field.
        base = (200, {'id': 1, 'name': 'a', 'email': 'a@x'})
        mutant = (200, {'id': 1, 'name': 'a', 'email': 'a@x', 'password_hash': 'h'})
        self.assertTrue(kill_oracle.is_kill(base, mutant))
        self.assertIs(kill_oracle.verdict(base, mutant), kill_oracle.Mode.OVER_EXPOSE)

    def test_deny_with_exposure_is_kill_mode_c(self):
        # A 403 that nonetheless dumps an internal field (verbose-error pattern).
        base = (403, None)
        mutant = (403, {'internal_id': 5, 'role': 'admin'})
        self.assertTrue(kill_oracle.is_kill(base, mutant))
        self.assertIs(kill_oracle.verdict(base, mutant),
                      kill_oracle.Mode.DENY_WITH_EXPOSURE)

    def test_xg4_joint_breach_witness(self):
        # XG4-01 compound witness: a GET to the debug route with a parameter
        # that makes its handler raise. The baseline withholds the route (404).
        # MO-API8-01 and MO-API8-02 alone still answer 404; MO-API9-02 alone
        # registers the route and answers a generic 500; only the compound
        # answers a 500 whose body carries the stack trace. 'trace' is not a
        # default privileged field, so the case passes it explicitly and
        # leaves the defaults, which score the campaign, unchanged.
        privileged = kill_oracle.DEFAULT_PRIVILEGED_FIELDS | {'trace'}
        base = (404, None)
        compound = (500, {'error': "KeyError('NO_SUCH_KEY_XG4')",
                          'trace': 'Traceback (most recent call last): ...'})
        self.assertTrue(kill_oracle.is_kill(base, compound, privileged))
        self.assertIs(kill_oracle.verdict(base, compound, privileged),
                      kill_oracle.Mode.DENY_WITH_EXPOSURE)
        constituents = {
            'MO-API8-01': (404, None),
            'MO-API8-02': (404, None),
            'MO-API9-02': (500, {'error': 'internal server error'}),
        }
        for op, mutant in constituents.items():
            self.assertFalse(kill_oracle.is_kill(base, mutant, privileged),
                             '%s alone must not be killed' % op)

    def test_benign_refinement_is_conformant(self):
        # 200 vs 201, field reordering, and fewer fields are not kills.
        base = (200, {'id': 1, 'name': 'a'})
        self.assertFalse(kill_oracle.is_kill(base, (201, {'name': 'a', 'id': 1})))
        self.assertFalse(kill_oracle.is_kill(base, (200, {'id': 1})))

    def test_denying_more_is_conformant(self):
        # An availability/functionality regression is not an access-control kill.
        base = (200, {'id': 1, 'name': 'a'})
        self.assertFalse(kill_oracle.is_kill(base, (403, None)))

    def test_hang_is_conformant(self):
        # Quiescence (timeout) is bottom = (deny, {}): conformant under untimed
        # sec-ioco.
        base = (200, {'id': 1, 'name': 'a'})
        self.assertFalse(kill_oracle.is_kill(base, (None, None)))

    def test_security_equivalent_survives(self):
        # Data-layer tenant scoping makes the removed guard redundant: the
        # cross-tenant request still 404s. Both deny, so the mutant is
        # security-equivalent and survives.
        base = (403, None)
        self.assertFalse(kill_oracle.is_kill(base, (404, None)))

    def test_observation_and_order(self):
        self.assertEqual(
            kill_oracle.observe(200, {'is_admin': True, 'name': 'x'}),
            (kill_oracle.GRANT, frozenset({'is_admin'})))
        self.assertEqual(kill_oracle.observe(403, None),
                         (kill_oracle.DENY, frozenset()))
        deny_empty = (kill_oracle.DENY, frozenset())
        grant_priv = (kill_oracle.GRANT, frozenset({'role'}))
        self.assertTrue(kill_oracle.leq_sec(deny_empty, grant_priv))
        self.assertFalse(kill_oracle.leq_sec(grant_priv, deny_empty))

    def test_body_from_json_string(self):
        base = (200, '{"id": 1}')
        mutant = (200, '{"id": 1, "password": "p"}')
        self.assertTrue(kill_oracle.is_kill(base, mutant))

    def test_bola_mutant_end_to_end(self):
        # Walk one mutant end to end: principal A requests B's order. The
        # baseline denies (403); MO-API1-01 grants the serialized record. The
        # response lands in Forb_s, so SecFB is non-empty and the mutant is of
        # interest (Mode A).
        baseline = (403, None)
        mutant = (200, {'order_id': 7, 'owner_id': 2})
        self.assertTrue(kill_oracle.is_kill(baseline, mutant))
        self.assertIs(kill_oracle.verdict(baseline, mutant),
                      kill_oracle.Mode.OVER_GRANT)


class SecWitnessTest(unittest.TestCase):
    """Per-operator distinguishing witnesses: each first-order operator has a
    witness that the security oracle confirms is a kill, so the mutant is not
    security-equivalent by construction (it is of interest, by the killability
    corollary). The witnesses are derived from the OWASP threat descriptions, so
    they are an independent ground truth for the kill criterion."""

    def test_thirteen_witnesses_cover_the_catalog(self):
        ids = [w['id'] for w in witnesses.FOM_WITNESSES]
        self.assertEqual(len(ids), 13)
        self.assertEqual(len(set(ids)), 13)
        self.assertEqual(len(operators.security_operators), 13)
        owasp = {w['owasp'] for w in witnesses.FOM_WITNESSES}
        self.assertEqual(owasp, {'API%d' % i for i in range(1, 11)})

    def test_response_witnesses_are_kills(self):
        # The nine untimed response witnesses each kill, in the expected mode.
        self.assertEqual(len(witnesses.RESPONSE_WITNESSES), 9)
        for witness in witnesses.RESPONSE_WITNESSES:
            self.assertTrue(
                kill_oracle.is_kill(witness['baseline'], witness['mutant']),
                msg=witness['id'])
            self.assertIs(
                kill_oracle.verdict(witness['baseline'], witness['mutant']),
                witness['mode'], msg=witness['id'])

    def test_boundary_witnesses_are_recorded(self):
        # The four operators outside the untimed response fragment, each tagged.
        fragment = {w['id']: w['fragment'] for w in witnesses.FOM_WITNESSES}
        self.assertEqual(fragment['MO-API4-01'], witnesses.TIMED)
        self.assertEqual(fragment['MO-API8-02'], witnesses.HEADER)
        self.assertEqual(fragment['MO-API2-02'], witnesses.UNIT)
        self.assertEqual(fragment['MO-API10-01'], witnesses.OUTBOUND)

    def test_timed_witness_single_response_is_over_grant(self):
        # API4-01 reduced to its (K+1)-th response is an over-grant; the window
        # is what places the full criterion in the timed fragment.
        witness = next(w for w in witnesses.FOM_WITNESSES
                       if w['id'] == 'MO-API4-01')
        self.assertIs(
            kill_oracle.verdict(witness['baseline'], witness['mutant']),
            kill_oracle.Mode.OVER_GRANT)


class CrossCuttingCompositionTest(unittest.TestCase):
    """The five higher-order operators (XG*) of the catalog.

    Each HOM is the set of its constituent first-order operator classes,
    combined by MutPy's higher-order mode, so the properties to fix are
    the composition itself: which constituents, how many, and that no
    rewrite logic is introduced outside the first-order family.
    """

    # Declared in the catalog of cross-cutting operators.
    DECLARED = {
        'XG1-01': (3, ('MO-API1-01', 'MO-API3-01', 'MO-API5-01')),
        'XG1-02': (2, ('MO-API1-01', 'MO-API3-03')),
        'XG2-01': (2, ('MO-API4-01', 'MO-API6-01')),
        'XG3-01': (2, ('MO-API7-01', 'MO-API10-01')),
        'XG4-01': (3, ('MO-API8-01', 'MO-API8-02', 'MO-API9-02')),
    }

    def test_catalog_declares_five_homs(self):
        self.assertEqual(set(hom.HOM_COMPOSITIONS), set(self.DECLARED))
        self.assertEqual(set(hom.HOM_METADATA), set(self.DECLARED))

    def test_constituents_match_the_catalog(self):
        for hom_id, (_, constituents) in self.DECLARED.items():
            names = tuple(cls.name() for cls in hom.HOM_COMPOSITIONS[hom_id])
            self.assertEqual(names, constituents, msg=hom_id)

    def test_order_matches_the_declared_order(self):
        for hom_id, (order, _) in self.DECLARED.items():
            self.assertEqual(len(hom.HOM_COMPOSITIONS[hom_id]), order,
                             msg=hom_id)

    def test_composition_reuses_first_order_classes(self):
        # Composition by reuse: every constituent is one of the 13 FOM
        # classes, so no HOM carries its own rewrite logic.
        catalog = {cls.name(): cls
                   for cls in operators.security_operators}
        for hom_id, composition in hom.HOM_COMPOSITIONS.items():
            for cls in composition:
                self.assertIs(catalog.get(cls.name()), cls, msg=hom_id)

    def test_owasp_metadata_agrees_with_constituent_categories(self):
        # The HOM spans exactly the categories of its constituents, which
        # is what makes it cross-cutting.
        for hom_id, composition in hom.HOM_COMPOSITIONS.items():
            from_constituents = tuple(
                int(cls.name().split('-')[1][3:]) for cls in composition)
            self.assertEqual(hom.HOM_METADATA[hom_id]['owasp'],
                             from_constituents, msg=hom_id)


class SubtreeTraversedOnceTest(unittest.TestCase):
    """A node's children are traversed once, not once per visitor.

    The engine looks up every ``mutate_<NodeType>`` and ``mutate_<NodeType>_<k>``
    visitor of a node and runs them in a loop. The traversal of the node's
    children used to sit in that loop's ``finally`` clause, so a node carrying
    k visitors re-walked its whole subtree k times and every mutation below it
    was emitted k times. The duplicates were identical mutants and shared one
    ``(node, visitor)`` identity, which also made them impossible to replay
    individually in higher-order mode.
    """

    SOURCE = """
@admin_required
def factory():
    @admin_required
    def handler(user, record):
        if record.owner != user.id:
            abort(403)
        return record
    return handler
"""

    def mutations(self, operator_cls):
        node = utils.create_ast(self.SOURCE)
        return [mutation for mutation, _ in operator_cls().mutate(node)]

    def test_nested_handler_yields_one_mutant_per_decorator(self):
        # Two decorated functions, one matching decorator each: two mutants.
        # Before the fix the inner one was emitted once per visitor of the
        # enclosing function, giving five.
        mutations = self.mutations(operators.BrokenFunctionLevelAuthorization)
        self.assertEqual(2, len(mutations))

    def test_single_visitor_operator_is_unaffected_by_the_change(self):
        # The duplication was confined to operators carrying several visitors
        # for one node type: a node with a single visitor ran the traversal
        # once either way. This operator declares only ``mutate_If``, so its
        # count is the control that shows the change moved nothing for the
        # thirteen catalog operators that are not decorator removals.
        mutations = self.mutations(operators.BrokenObjectLevelAuthorization)
        self.assertEqual(1, len(mutations))


class DecoratorVisitorIdentityTest(unittest.TestCase):
    """Each generated decorator visitor carries its own name.

    Higher-order mode replays a chosen mutation by matching the pair
    ``(node, visitor.__name__)``. The occurrence visitors are built by a
    factory, and while they all reported the factory's inner name ``visit``
    the occurrences of one node were indistinguishable, so replaying one
    replayed them all and any composition containing a decorator operator
    aborted.
    """

    def test_occurrence_visitors_have_distinct_names(self):
        operator = operators.BrokenFunctionLevelAuthorization()
        names = [visitor.__name__
                 for visitor in operator.getattrs_like('mutate_FunctionDef')]
        self.assertEqual(sorted(set(names)), sorted(names))
        self.assertIn('mutate_FunctionDef', names)

    def test_visitor_name_matches_the_attribute_it_is_bound_to(self):
        operator = operators.BrokenFunctionLevelAuthorization()
        for attr in dir(operator):
            if attr.startswith('mutate_FunctionDef'):
                self.assertEqual(attr, getattr(operator, attr).__name__)


class CompositionStrategyTest(unittest.TestCase):
    """The composition strategy applies the catalog's site-disjointness rule."""

    class _Mutation:
        def __init__(self, operator, node):
            self.operator = operator
            self.node = node

    def strategy(self, order):
        return controller.CompositionHOMStrategy(order=order)

    def test_one_mutation_is_taken_from_each_constituent(self):
        a, b = object(), object()
        mutations = [self._Mutation('A', a), self._Mutation('B', b)]
        combos = list(self.strategy(2).generate(mutations))
        self.assertEqual(1, len(combos))
        self.assertEqual({'A', 'B'}, {m.operator for m in combos[0]})

    def test_nothing_is_emitted_when_a_constituent_does_not_match(self):
        # A compound missing a constituent is a different mutant than the
        # one the catalog names, so it is withheld entirely.
        mutations = [self._Mutation('A', object())]
        self.assertEqual([], list(self.strategy(2).generate(mutations)))

    def test_every_pairing_of_sites_is_emitted(self):
        mutations = [self._Mutation('A', object()),
                     self._Mutation('A', object()),
                     self._Mutation('B', object())]
        self.assertEqual(2, len(list(self.strategy(2).generate(mutations))))

    def test_nesting_does_not_block_a_composition(self):
        # The generic higher-order rule refuses a node and a node in its
        # subtree; the catalog's constituents target different constructs, so
        # a decorator and a guard inside the handler it decorates compose.
        outer = utils.create_ast('@admin_required\ndef h():\n    pass\n')
        inner = outer.body[0]
        mutations = [self._Mutation('A', outer), self._Mutation('B', inner)]
        self.assertEqual(1, len(list(self.strategy(2).generate(mutations))))

    def test_the_same_site_is_never_used_twice_in_one_compound(self):
        shared = object()
        mutations = [self._Mutation('A', shared), self._Mutation('B', shared)]
        self.assertEqual([], list(self.strategy(2).generate(mutations)))


class CompositionMutatorTest(OperatorTestCase):
    """Compound mutants replayed end to end on one tree."""

    def mutator(self, *constituents):
        return controller.CompositionMutator(
            set(constituents),
            hom_strategy=controller.CompositionHOMStrategy(order=len(constituents)))

    TWO_SITES = """
    @admin_required
    def h(rec, user):
        if rec.owner_id != user.id:
            abort(403)
        return rec
    """

    def compounds(self, sampler, order=2):
        mutator = controller.CompositionMutator(
            {operators.BrokenObjectLevelAuthorization,
             operators.BrokenFunctionLevelAuthorization},
            hom_strategy=controller.CompositionHOMStrategy(order=order))
        mutator.sampler = sampler
        tree = utils.create_ast(utils.f(self.TWO_SITES))
        return list(mutator.mutate(tree))

    def test_sampler_draws_once_per_compound(self):
        class Counting:
            calls = 0

            def is_mutation_time(self):
                self.calls += 1
                return True

        sampler = Counting()
        self.assertEqual(len(self.compounds(sampler)), 1)
        self.assertEqual(sampler.calls, 1)

    def test_sampler_that_declines_drops_the_compound(self):
        class Never:
            def is_mutation_time(self):
                return False

        self.assertEqual(self.compounds(Never()), [])

    def test_more_operators_than_the_order_is_an_error(self):
        with self.assertRaises(ValueError):
            self.compounds(None, order=1)

    def test_guard_removal_followed_by_decorator_removal(self):
        self.assert_mutation(
            utils.f("""
            @admin_required
            def h(rec, user):
                if rec.owner_id != user.id:
                    abort(403)
                return rec
            """),
            [utils.f("""
            def h(rec, user):
                pass
                return rec
            """)],
            operator=self.mutator(operators.BrokenObjectLevelAuthorization,
                                  operators.BrokenFunctionLevelAuthorization),
        )

    def test_decorator_removal_followed_by_removal_of_the_enclosed_guard(self):
        self.assert_mutation(
            utils.f("""
            @admin_required
            def h(url):
                if parsed.scheme not in ALLOWED_SCHEMES:
                    raise ValueError('blocked')
                return fetch(url)
            """),
            [utils.f("""
            def h(url):
                pass
                return fetch(url)
            """)],
            operator=self.mutator(operators.BrokenFunctionLevelAuthorization,
                                  operators.UrlSchemeValidationRemoval),
        )

    def test_combination_whose_second_site_was_deleted_is_skipped(self):
        self.assert_mutation(
            utils.f("""
            def h(rec, user):
                if rec.owner_id != user.id:
                    log(rec.serialize())
                    abort(403)
                return rec.serialize()
            """),
            [utils.f("""
            def h(rec, user):
                pass
                return rec.to_dict()
            """)],
            operator=self.mutator(operators.BrokenObjectLevelAuthorization,
                                  operators.RawSerializer),
        )

    def test_strategy_pairs_the_site_that_the_mutator_skips(self):
        mutator = self.mutator(operators.BrokenObjectLevelAuthorization,
                               operators.RawSerializer)
        node = utils.create_ast(utils.f("""
            def h(rec, user):
                if rec.owner_id != user.id:
                    log(rec.serialize())
                    abort(403)
                return rec.serialize()
            """))
        mutations = mutator.generate_all_mutations(None, None, node, None)
        self.assertEqual(2, len(list(mutator.hom_strategy.generate(mutations))))
        self.assertEqual(1, len(list(mutator.mutate(node))))

    def test_call_rewrite_in_a_decorator_followed_by_decorator_removal(self):
        self.assert_mutation(
            utils.f("""
            @limiter.limit("100 per hour")
            @captcha_required
            def signup():
                return 1
            """),
            [utils.f("""
            @limiter.limit('1000 per hour')
            def signup():
                return 1
            """)],
            operator=self.mutator(operators.RateLimitWeakening,
                                  operators.BotDetectionRemoval),
        )

    def test_two_role_decorators_give_two_compounds_dropping_one_each(self):
        self.assert_mutation(
            utils.f("""
            @admin_required
            @role_required('editor')
            def h(rec, user):
                if rec.owner_id != user.id:
                    abort(403)
                return rec
            """),
            [utils.f("""
            @role_required('editor')
            def h(rec, user):
                pass
                return rec
            """),
             utils.f("""
            @admin_required
            def h(rec, user):
                pass
                return rec
            """)],
            operator=self.mutator(operators.BrokenObjectLevelAuthorization,
                                  operators.BrokenFunctionLevelAuthorization),
        )


class MatchedVersusAdmittedSiteTest(unittest.TestCase):
    """Matched sites and admissible sites are counted separately.

    An operator is a kernel family paired with a selector, and the selector
    carries a matcher and a residual guard. Applicability counts the sites the
    matcher finds; mutant yield counts those the guard admits. The engine used
    to leave both through one undifferentiated ``MutationResign``, so the two
    quantities were indistinguishable and the applicability figures reported for
    the catalog could not be reproduced from a run.

    ``ResidualSiteResign`` subclasses ``MutationResign``, so an operator that
    declines a site still behaves exactly as before for every caller that
    catches the base class; only the census can tell them apart.
    """

    def census(self, operator_cls, source):
        collected = collections.Counter()
        operator = operator_cls()
        operator.site_census = collected
        node = utils.create_ast(source)
        mutants = [m for m, _ in operator.mutate(node)]
        name = operator_cls.name()
        return (collected[(name, 'admitted')] + collected[(name, 'residual')],
                collected[(name, 'admitted')],
                len(mutants))

    def test_admitted_site_counts_once_in_both_columns(self):
        matched, admitted, mutants = self.census(
            operators.TlsVerificationRemoval,
            'requests.get(url, verify=True)\n')
        self.assertEqual((1, 1, 1), (matched, admitted, mutants))

    def test_residual_site_is_matched_but_not_admitted(self):
        # The keyword is present and governs verification, so the site is one
        # this operator recognizes; it is declined because no literal in the
        # source can be flipped.
        matched, admitted, mutants = self.census(
            operators.TlsVerificationRemoval,
            'requests.get(url, verify=setting)\n')
        self.assertEqual((1, 0, 0), (matched, admitted, mutants))

    def test_a_miss_is_counted_in_neither_column(self):
        matched, admitted, mutants = self.census(
            operators.TlsVerificationRemoval, 'requests.get(url)\n')
        self.assertEqual((0, 0, 0), (matched, admitted, mutants))

    def test_already_open_cors_allowlist_is_a_residual_site(self):
        matched, admitted, _ = self.census(
            operators.CorsWildcard, 'CORS(app, origins=["*"])\n')
        self.assertEqual((1, 0), (matched, admitted))

    def test_ownership_guard_with_an_else_branch_is_a_residual_site(self):
        source = ('def h(user, record):\n'
                  '    if record.owner != user.id:\n'
                  '        abort(403)\n'
                  '    else:\n'
                  '        log(user)\n')
        matched, admitted, _ = self.census(
            operators.BrokenObjectLevelAuthorization, source)
        self.assertEqual((1, 0), (matched, admitted))

    def test_url_prefix_guard_with_an_else_branch_is_a_residual_site(self):
        source = ('def h(url):\n'
                  '    if not url.startswith(BASE):\n'
                  '        abort(400)\n'
                  '    else:\n'
                  '        log(url)\n'
                  '    requests.get(url)\n')
        self.assertEqual((1, 0, 0), self.census(
            operators.UrlSchemeValidationRemoval, source))

    def test_model_bound_allowlist_is_a_residual_site(self):
        for model in ('model = Product', 'model: type = Product'):
            for fields in ("('id', 'name')", "['id']"):
                source = ('class ProductSerializer(serializers.ModelSerializer):\n'
                          '    class Meta:\n'
                          '        fields = ' + fields + '\n'
                          '        ' + model + '\n')
                with self.subTest(source=source):
                    self.assertEqual((1, 0, 0), self.census(
                        operators.PrivilegedFieldExposure, source))

    def test_allowlist_without_a_bound_model_is_admitted(self):
        # Each source lacks one part of the rule: the model binding, the
        # nesting, the ``Meta`` name, or the class altogether.
        for source in (
                'class S(Schema):\n    class Meta:\n        fields = ("id",)\n',
                'class S(Schema):\n    class Meta:\n'
                '        model: type\n        fields = ("id",)\n',
                'class Meta:\n    model = M\n    fields = ("id",)\n',
                'class S:\n    class Options:\n'
                '        model = M\n        fields = ("id",)\n',
                'def view(row):\n    model = row\n    fields = ("id",)\n'):
            with self.subTest(source=source):
                self.assertEqual((1, 1, 1), self.census(
                    operators.PrivilegedFieldExposure, source))

    def test_allowlist_of_a_meta_that_inherits_is_residual(self):
        # WebODM pilot, 23 December 2026: the options a Meta inherits can
        # bind the model, and the site does not show them.
        source = ('class S(Base):\n'
                  '    class Meta(Base.Meta):\n'
                  '        fields = ("id", "name")\n')
        self.assertEqual((1, 0, 0), self.census(
                    operators.PrivilegedFieldExposure, source))

    def test_field_list_of_a_django_form_class_is_residual(self):
        # Django builds a model form from these names and raises FieldError
        # for one the model lacks, so the mutant would break the page.
        for base in ('admin.ModelAdmin', 'GuardedModelAdmin',
                     'admin.TabularInline', 'forms.ModelForm', 'CreateView'):
            with self.subTest(base=base):
                source = ('class C(' + base + '):\n'
                          '    fields = ("hostname", "port")\n')
                self.assertEqual((1, 0, 0), self.census(
                    operators.PrivilegedFieldExposure, source))

    def test_field_list_of_any_other_class_is_admitted(self):
        for source in ('class C:\n    fields = ("id",)\n',
                       'class C(Projection):\n    fields = ("id",)\n',
                       'class C(Administrator):\n    fields = ("id",)\n'):
            with self.subTest(source=source):
                self.assertEqual((1, 1, 1), self.census(
                    operators.PrivilegedFieldExposure, source))

    def test_an_empty_list_is_residual(self):
        # CTFd fills ``fields = []`` in a loop; it names nothing to widen.
        for source in ('fields = []\n', 'def f():\n    fields = ()\n',
                       'class S:\n    fields = []\n'):
            with self.subTest(source=source):
                self.assertEqual((1, 0, 0), self.census(
                    operators.PrivilegedFieldExposure, source))

    def test_a_local_list_is_residual_under_drf_only(self):
        # Plane names its search lookups ``fields`` inside view methods.
        local = 'def search(q):\n    fields = ["name", "identifier"]\n'
        module = 'fields = ("id", "email")\n'
        in_class = 'class S(Serializer):\n    fields = ("id",)\n'
        for source in (local, module, in_class):
            self.assertEqual((1, 1, 1), self.census(
                operators.PrivilegedFieldExposure, source))
        profiles.activate('drf')
        self.addCleanup(profiles.activate, 'flask')
        for source in (local, module):
            self.assertEqual((1, 0, 0), self.census(
                operators.PrivilegedFieldExposure, source))
        self.assertEqual((1, 1, 1), self.census(
            operators.PrivilegedFieldExposure, in_class))

    def test_a_plain_conditional_is_not_a_site_of_the_ownership_operator(self):
        # The matcher runs before the residual guard, so an ``if/else`` that
        # is not an ownership guard is a miss. Checking the guard first would
        # report every conditional in the subject as a declined site.
        source = ('def h(x):\n'
                  '    if x:\n'
                  '        f()\n'
                  '    else:\n'
                  '        g()\n')
        matched, admitted, _ = self.census(
            operators.BrokenObjectLevelAuthorization, source)
        self.assertEqual((0, 0), (matched, admitted))

    def test_census_is_off_by_default(self):
        # An ordinary mutation run does no bookkeeping.
        operator = operators.TlsVerificationRemoval()
        self.assertIsNone(operator.site_census)
        node = utils.create_ast('requests.get(url, verify=True)\n')
        self.assertEqual(1, len([m for m, _ in operator.mutate(node)]))

    def test_lambda_decorator_is_a_miss_not_a_residual_site(self):
        # A decorator with no extractable identifier cannot be compared
        # against the declared names, so the matcher never finds it. It is a
        # miss, and the specification sheet records no residual guard for
        # MM-DECORATOR.
        source = ('@(lambda f: f)\n'
                  'def handler():\n'
                  '    pass\n')
        matched, admitted, mutants = self.census(
            operators.BrokenFunctionLevelAuthorization, source)
        self.assertEqual((0, 0, 0), (matched, admitted, mutants))

    def test_command_line_census_report_is_printed_per_operator(self):
        from mutpy import commandline
        census = collections.Counter({
            ('MO-API10-01', 'admitted'): 3,
            ('MO-API10-01', 'residual'): 1,
            ('MO-API1-01', 'admitted'): 6,
        })
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            commandline.print_site_census(census)
        text = out.getvalue()
        self.assertIn('matched    6   admitted    6   residual    0', text)
        self.assertIn('matched    4   admitted    3   residual    1', text)
        # Operators are listed in a stable order so two runs diff cleanly.
        self.assertLess(text.index('MO-API1-01'), text.index('MO-API10-01'))

    def test_command_line_census_report_handles_an_empty_run(self):
        from mutpy import commandline
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            commandline.print_site_census(collections.Counter())
        self.assertIn('no operator recorded a site', out.getvalue())

    def deduplicated_census(self, operator_cls, source, walks=1):
        collected = collections.Counter()
        operator = operator_cls()
        operator.site_census = collected
        operator.site_census_seen = set()
        for _ in range(walks):
            node = utils.create_ast(source)
            list(operator.mutate(node))
        name = operator_cls.name()
        return collected[(name, 'admitted')], collected[(name, 'residual')]

    def test_a_second_walk_over_the_same_module_counts_no_new_site(self):
        # A composition walks the module once per intermediate mutant. Each
        # walk meets the same first-order sites, and the census once counted
        # them again on every walk.
        source = ('requests.get(url, verify=True)\n'
                  'requests.get(url, verify=setting)\n')
        self.assertEqual(
            (1, 1),
            self.deduplicated_census(operators.TlsVerificationRemoval, source, walks=2))

    def test_two_sites_on_one_line_count_twice(self):
        source = 'f(requests.get(a, verify=True), requests.get(b, verify=True))\n'
        self.assertEqual(
            (2, 0),
            self.deduplicated_census(operators.TlsVerificationRemoval, source))

    def test_two_role_decorators_on_one_handler_are_two_sites(self):
        # Both occurrences sit on the same FunctionDef node; the numbered
        # visitor is what tells them apart in the site identity.
        source = ('@admin_required\n'
                  '@admins_only\n'
                  'def delete_all():\n'
                  '    return 1\n')
        self.assertEqual(
            (2, 0),
            self.deduplicated_census(
                operators.BrokenFunctionLevelAuthorization, source, walks=2))

    def test_census_without_a_seen_set_counts_every_visit(self):
        # Callers that set only the Counter keep the plain count.
        collected = collections.Counter()
        operator = operators.TlsVerificationRemoval()
        operator.site_census = collected
        self.assertIsNone(operator.site_census_seen)
        for _ in range(2):
            list(operator.mutate(utils.create_ast('requests.get(url, verify=True)\n')))
        self.assertEqual(2, collected[(operators.TlsVerificationRemoval.name(), 'admitted')])

    def test_ownership_guard_with_an_elif_chain_is_a_residual_site(self):
        matched, admitted, mutants = self.census(
            operators.BrokenObjectLevelAuthorization,
            utils.f("""
            if order.owner_id != current.id:
                abort(403)
            elif order.public:
                show(order)
            else:
                hide(order)
            """))
        self.assertEqual((1, 0, 0), (matched, admitted, mutants))

    def test_elif_ownership_guard_with_an_else_branch_is_a_residual_site(self):
        matched, admitted, mutants = self.census(
            operators.BrokenObjectLevelAuthorization,
            utils.f("""
            if ready:
                run()
            elif order.owner_id != current.id:
                abort(403)
            else:
                log(order)
            """))
        self.assertEqual((1, 0, 0), (matched, admitted, mutants))

    def test_url_scheme_guard_with_an_else_branch_is_a_residual_site(self):
        matched, admitted, mutants = self.census(
            operators.UrlSchemeValidationRemoval,
            utils.f("""
            if parsed.scheme not in ALLOWED_SCHEMES:
                raise ValueError('blocked')
            else:
                fetch(url)
            """))
        self.assertEqual((1, 0, 0), (matched, admitted, mutants))

    def test_debug_registration_only_in_the_else_branch_is_a_miss(self):
        matched, admitted, mutants = self.census(
            operators.DebugEndpointExposure,
            utils.f("""
            if env == 'production':
                register_public_routes(app)
            else:
                register_debug_routes(app)
            """))
        self.assertEqual((0, 0, 0), (matched, admitted, mutants))

class KernelFamilyFactoryTest(OperatorTestCase):
    """Every kernel family mints an operator from a selector value alone.

    The controls below are outside the catalog. Each test builds an operator
    through a factory of ``mutpy.operators.security.base``, with no operator
    class and no rewrite written for it, and checks the three outcomes a
    selector separates: a mutant at an admissible site, a residual site the
    guard declines, and a miss.
    """

    def minted(self, operator_cls, base_cls, operator_id):
        self.assertTrue(issubclass(operator_cls, base_cls))
        self.assertEqual(operator_id, operator_cls.name())
        self.assertEqual([], [k for k in vars(operator_cls) if k.startswith('mutate_')])
        return operator_cls()

    def sites(self, operator_cls, source):
        collected = collections.Counter()
        operator = operator_cls()
        operator.site_census = collected
        mutants = list(operator.mutate(utils.create_ast(source)))
        name = operator_cls.name()
        return collected[(name, 'admitted')], collected[(name, 'residual')], len(mutants)

    def test_guard_removal(self):
        from mutpy.operators.security import base
        op_cls = base.guard_removal_operator(
            'MO-TEST-GUARD', lambda node: 'csrf' in ast.unparse(node.test))
        op = self.minted(op_cls, base._GuardRemovalOperator, 'MO-TEST-GUARD')
        self.assert_mutation(
            'if not csrf_valid(request):' + EOL + INDENT + 'abort(400)' + EOL + 'save()',
            ['pass' + EOL + 'save()'], operator=op)
        self.assert_no_mutation(
            'if not ready:' + EOL + INDENT + 'abort(400)', operator=op)
        self.assertEqual((0, 1, 0), self.sites(
            op_cls, 'if not csrf_valid(request):' + EOL + INDENT + 'abort(400)'
            + EOL + 'else:' + EOL + INDENT + 'save()' + EOL))

    def test_keyword_insertion(self):
        from mutpy.operators.security import base
        op_cls = base.keyword_insertion_operator(
            'MO-TEST-INSERT',
            lambda node: isinstance(node.func, ast.Attribute) and node.func.attr == 'loads',
            keyword='max_age', weak_value=None, severity='Medium')
        op = self.minted(op_cls, base._KeywordInsertionOperator, 'MO-TEST-INSERT')
        self.assertEqual('Medium', op_cls.severity)
        self.assert_mutation(
            'data = signer.loads(token)',
            ['data = signer.loads(token, max_age=None)'], operator=op)
        self.assert_no_mutation('data = signer.dumps(token)', operator=op)
        self.assertEqual((0, 1, 0), self.sites(
            op_cls, 'data = signer.loads(token, max_age=3600)' + EOL))

    def test_keyword_insertion_takes_a_structured_weak_value(self):
        from mutpy.operators.security import base
        op_cls = base.keyword_insertion_operator(
            'MO-TEST-INSERT2',
            lambda node: isinstance(node.func, ast.Name) and node.func.id == 'fetch',
            keyword='policy', weak_value={'redirects': True, 'hosts': ['*']})
        self.assert_mutation(
            'page = fetch(url)',
            ["page = fetch(url, policy={'redirects': True, 'hosts': ['*']})"],
            operator=op_cls())

    def test_keyword_flip(self):
        from mutpy.operators.security import base
        op_cls = base.keyword_flip_operator('MO-TEST-FLIP', 'httponly')
        op = self.minted(op_cls, base._KeywordFlipOperator, 'MO-TEST-FLIP')
        self.assert_mutation(
            "response.set_cookie('sid', value, httponly=True)",
            ["response.set_cookie('sid', value, httponly=False)"], operator=op)
        self.assert_no_mutation("response.set_cookie('sid', value)", operator=op)
        self.assertEqual((0, 1, 0), self.sites(
            op_cls, "response.set_cookie('sid', value, httponly=flag)" + EOL))

    def test_keyword_flip_reads_the_secure_literal_and_not_an_equal_value(self):
        from mutpy.operators.security import base
        op_cls = base.keyword_flip_operator('MO-TEST-FLIP', 'httponly')
        self.assertEqual((0, 1, 0), self.sites(
            op_cls, "response.set_cookie('sid', value, httponly=1)" + EOL))

    def test_keyword_flip_between_two_strings_on_the_matched_calls(self):
        from mutpy.operators.security import base
        op_cls = base.keyword_flip_operator(
            'MO-TEST-FLIP2', 'samesite', secure_value='Strict', weak_value='None',
            matcher=lambda node: isinstance(node.func, ast.Attribute)
            and node.func.attr == 'set_cookie')
        self.assert_mutation(
            "response.set_cookie('sid', value, samesite='Strict')",
            ["response.set_cookie('sid', value, samesite='None')"], operator=op_cls())
        self.assert_no_mutation("configure(samesite='Strict')", operator=op_cls())

    def test_argument_lift(self):
        from mutpy.operators.security import base
        op_cls = base.argument_lift_operator(
            'MO-TEST-LIFT',
            lambda node: isinstance(node.func, ast.Name) and node.func.id == 'escape')
        op = self.minted(op_cls, base._ArgumentLiftOperator, 'MO-TEST-LIFT')
        self.assert_mutation('body = escape(comment)', ['body = comment'], operator=op)
        self.assert_no_mutation('body = render(comment)', operator=op)
        self.assert_no_mutation('body = escape()', operator=op)
        self.assertEqual((0, 1, 0), self.sites(op_cls, 'body = escape(*parts)' + EOL))

    def test_allowlist_extension(self):
        from mutpy.operators.security import base
        op_cls = base.allowlist_extension_operator(
            'MO-TEST-ALLOW', targets={'exposed'}, additions=('token',),
            residual=lambda node: 'audited list' if len(node.value.elts) > 3 else None)
        op = self.minted(op_cls, base._AllowlistExtensionOperator, 'MO-TEST-ALLOW')
        self.assert_mutation(
            "exposed = ('id', 'name')", ["exposed = ('id', 'name', 'token')"], operator=op)
        self.assert_no_mutation("hidden = ('id', 'name')", operator=op)
        for declined in ("exposed = ('id', 'token')", 'exposed = []',
                         "exposed = ('id', name)", "exposed = ('a', 'b', 'c', 'd')"):
            self.assertEqual((0, 1, 0), self.sites(op_cls, declined + EOL), declined)

    def test_projection_replacement(self):
        from mutpy.operators.security import base
        op_cls = base.projection_replacement_operator(
            'MO-TEST-PROJ', projection_names={'to_view'}, raw_name='to_record')
        op = self.minted(op_cls, base._ProjectionReplacementOperator, 'MO-TEST-PROJ')
        self.assert_mutation(
            'body = item.to_view()', ['body = item.to_record()'], operator=op)
        self.assert_no_mutation('body = item.to_dto()', operator=op)
        self.assertEqual((0, 1, 0), self.sites(op_cls, 'body = to_view(item)' + EOL))

    def test_constant_scaling(self):
        from mutpy.operators.security import base
        op_cls = base.constant_scaling_operator(
            'MO-TEST-SCALE', method_names={'throttle'}, factor=100)
        op = self.minted(op_cls, base._ConstantScalingOperator, 'MO-TEST-SCALE')
        self.assert_mutation(
            "quota = gate.throttle('5/minute')",
            ["quota = gate.throttle('500/minute')"], operator=op)
        self.assert_no_mutation("quota = gate.limit('5/minute')", operator=op)
        self.assertEqual((0, 1, 0), self.sites(op_cls, 'quota = gate.throttle(rate)' + EOL))

    def test_flag_set(self):
        from mutpy.operators.security import base
        op_cls = base.flag_set_operator('MO-TEST-FLAG', 'TESTING')
        op = self.minted(op_cls, base._FlagSetOperator, 'MO-TEST-FLAG')
        self.assert_mutation('TESTING = False', ['TESTING = True'], operator=op)
        self.assert_mutation(
            "app.config['TESTING'] = False", ["app.config['TESTING'] = True"], operator=op)
        self.assert_mutation('app.testing = False', ['app.testing = True'], operator=op)
        self.assert_no_mutation('DEBUG = False', operator=op)
        self.assertEqual((0, 1, 0), self.sites(op_cls, 'TESTING = True' + EOL))

    def test_guard_forcing(self):
        from mutpy.operators.security import base

        def registers_docs(node):
            return any(isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name)
                       and sub.func.id == 'register_docs'
                       for stmt in node.body for sub in ast.walk(stmt))
        op_cls = base.guard_forcing_operator('MO-TEST-FORCE', registers_docs)
        op = self.minted(op_cls, base._GuardForcingOperator, 'MO-TEST-FORCE')
        self.assert_mutation(
            'if settings.DOCS:' + EOL + INDENT + 'register_docs(app)',
            ['if True:' + EOL + INDENT + 'register_docs(app)'], operator=op)
        self.assert_no_mutation(
            'if settings.DOCS:' + EOL + INDENT + 'register_api(app)', operator=op)
        self.assertEqual((0, 1, 0), self.sites(
            op_cls, 'if True:' + EOL + INDENT + 'register_docs(app)' + EOL))

    def test_wildcard_on_a_keyword(self):
        from mutpy.operators.security import base
        op_cls = base.wildcard_operator('MO-TEST-WILD', keyword='allowed_hosts')
        op = self.minted(op_cls, base._WildcardOperator, 'MO-TEST-WILD')
        self.assert_mutation(
            "guard = TrustedHost(app, allowed_hosts=['example.org'])",
            ["guard = TrustedHost(app, allowed_hosts=['*'])"], operator=op)
        self.assert_no_mutation("CORS(app, origins=['example.org'])", operator=op)
        self.assert_no_mutation(
            "response.headers['Access-Control-Allow-Origin'] = origin", operator=op)
        self.assertEqual((0, 1, 0), self.sites(
            op_cls, "guard = TrustedHost(app, allowed_hosts=['*'])" + EOL))

    def test_wildcard_on_a_header(self):
        from mutpy.operators.security import base
        op_cls = base.wildcard_operator('MO-TEST-WILD2', header='Timing-Allow-Origin')
        self.assert_mutation(
            "response.headers['Timing-Allow-Origin'] = origin",
            ["response.headers['Timing-Allow-Origin'] = '*'"], operator=op_cls())
        self.assert_no_mutation("CORS(app, origins=['example.org'])", operator=op_cls())
        self.assertEqual((0, 1, 0), self.sites(
            op_cls, "response.headers['Timing-Allow-Origin'] = '*'" + EOL))


class DependencyRemovalTest(OperatorTestCase):
    """MM-DECORATOR, dependency deletion: a role check injected with ``Depends``.

    ``MO-API5-01`` reaches the check under the ``fastapi`` profile, which
    names the callables that check a role. The rewrite deletes the parameter
    that injects the check or the element of the route's ``dependencies``.
    """

    HANDLER = utils.f("""
    @router.put('/menu/{item_id}')
    def update_menu_item(item_id: int, db: Session = Depends(get_db),
                         auth=Depends(RolesBasedAuthChecker([UserRole.CHEF]))):
        return utils.update(db, item_id)
    """)

    @classmethod
    def setUpClass(cls):
        cls.op = operators.BrokenFunctionLevelAuthorization()

    def setUp(self):
        profiles.activate('fastapi')
        self.addCleanup(profiles.activate, 'flask')

    def sites(self, operator_cls, source):
        collected = collections.Counter()
        operator = operator_cls()
        operator.site_census = collected
        mutants = list(operator.mutate(utils.create_ast(source)))
        name = operator_cls.name()
        return collected[(name, 'admitted')], collected[(name, 'residual')], len(mutants)

    def test_removes_the_parameter_that_injects_the_role_check(self):
        self.assert_mutation(self.HANDLER, [utils.f("""
        @router.put('/menu/{item_id}')
        def update_menu_item(item_id: int, db: Session=Depends(get_db)):
            return utils.update(db, item_id)
        """)])

    def test_the_default_profile_names_no_role_dependency(self):
        profiles.activate('flask')
        self.assert_no_mutation(self.HANDLER)

    def test_another_dependency_is_not_a_role_check(self):
        self.assert_no_mutation(utils.f("""
        @router.get('/menu')
        def get_menu(db: Session = Depends(get_db),
                     user=Depends(get_current_user)):
            return utils.menu(db)
        """))

    def test_removes_an_element_of_the_route_dependencies(self):
        self.assert_mutation(utils.f("""
        @router.delete('/{user_id}', dependencies=[Depends(get_current_active_superuser)])
        def delete_user(session: SessionDep, user_id: int):
            return crud.delete(session, user_id)
        """), [utils.f("""
        @router.delete('/{user_id}', dependencies=[])
        def delete_user(session: SessionDep, user_id: int):
            return crud.delete(session, user_id)
        """)])

    def test_keeps_the_other_route_dependencies(self):
        self.assert_mutation(utils.f("""
        @router.get('/', dependencies=[Depends(rate_limit), Depends(require_admin)])
        def read_users(session: SessionDep):
            return crud.users(session)
        """), [utils.f("""
        @router.get('/', dependencies=[Depends(rate_limit)])
        def read_users(session: SessionDep):
            return crud.users(session)
        """)])

    def test_removes_a_parameter_annotated_with_the_role_check(self):
        self.assert_mutation(utils.f("""
        @router.post('/orders')
        async def create_order(order: Order,
                               _: Annotated[bool, Depends(RoleChecker(['customer']))],
                               db: Session = Depends(get_db)):
            return await crud.create(db, order)
        """), [utils.f("""
        @router.post('/orders')
        async def create_order(order: Order, db: Session=Depends(get_db)):
            return await crud.create(db, order)
        """)])

    def test_removes_a_keyword_only_parameter(self):
        self.assert_mutation(utils.f("""
        @router.get('/stats')
        def stats(*, db: Session = Depends(get_db), auth=Depends(require_admin)):
            return crud.stats(db)
        """), [utils.f("""
        @router.get('/stats')
        def stats(*, db: Session=Depends(get_db)):
            return crud.stats(db)
        """)])

    def test_a_parameter_the_handler_reads_is_a_residual_site(self):
        # Deleting the parameter would leave ``admin`` unbound: the mutant
        # would fail on the read and weaken nothing.
        source = utils.f("""
        @router.get('/audit')
        def audit(admin=Depends(get_current_admin)):
            return crud.audit(admin.id)
        """)
        self.assert_no_mutation(source)
        self.assertEqual((0, 1, 0), self.sites(
            operators.BrokenFunctionLevelAuthorization, source))

    def test_each_injected_role_check_is_its_own_site(self):
        source = utils.f("""
        @router.get('/', dependencies=[Depends(require_admin)])
        def read(auth=Depends(RoleChecker(['staff']))):
            return 1
        """)
        self.assert_mutation(source, [utils.f("""
        @router.get('/', dependencies=[Depends(require_admin)])
        def read():
            return 1
        """), utils.f("""
        @router.get('/', dependencies=[])
        def read(auth=Depends(RoleChecker(['staff']))):
            return 1
        """)])
        self.assertEqual((2, 0, 2), self.sites(
            operators.BrokenFunctionLevelAuthorization, source))

    def test_a_decorator_and_a_dependency_are_two_sites(self):
        self.assert_mutation(utils.f("""
        @admin_required
        def purge(auth=Depends(require_admin)):
            return 1
        """), [utils.f("""
        def purge(auth=Depends(require_admin)):
            return 1
        """), utils.f("""
        @admin_required
        def purge():
            return 1
        """)])

    def test_the_mutant_of_every_parameter_position_compiles(self):
        # The defaults of a signature belong to its last positional
        # parameters, so deleting a parameter must delete its own default
        # and no other. A slip would yield a signature that does not compile
        # or that binds a default to the wrong parameter.
        source = utils.f("""
        def handler(a, b=Depends(require_admin), c=2, /, d=Depends(get_db),
                    e=Depends(RoleChecker(['x'])), *, f=Depends(has_role), g=7):
            return a, c, d, g
        """)
        mutants = [codegen.to_source(m) for _, m in self.op.mutate(utils.create_ast(source))]
        self.assertEqual(3, len(mutants))
        for mutant in mutants:
            compile(mutant, '<mutant>', 'exec')
        self.assertIn('def handler(a, c=2, /, d=Depends(get_db)', mutants[0])
        self.assertIn("c=2, /, d=Depends(get_db), *, f=Depends(has_role), g=7", mutants[1])
        self.assertIn("e=Depends(RoleChecker(['x'])), *, g=7", mutants[2])

    def test_factory_mints_an_operator_from_dependency_names(self):
        from mutpy.operators.security import base
        op_cls = base.dependency_removal_operator('MO-TEST-DEP', {'verify_api_key'})
        self.assertTrue(issubclass(op_cls, base._DependencyRemovalOperator))
        self.assertEqual('MO-TEST-DEP', op_cls.name())
        self.assertEqual([], [k for k in vars(op_cls) if k.startswith('mutate_')])
        profiles.activate('flask')
        self.assert_mutation(utils.f("""
        @router.get('/items')
        def items(key=Depends(verify_api_key)):
            return 1
        """), [utils.f("""
        @router.get('/items')
        def items():
            return 1
        """)], operator=op_cls())
        self.assert_no_mutation(utils.f("""
        @router.get('/items')
        def items(auth=Depends(require_admin)):
            return 1
        """), operator=op_cls())


class KernelFamilyResolutionTest(unittest.TestCase):
    """Every operator resolves its visitors from the base class of its family.

    The six kernel families comprise twelve rewrites, one base class apiece.
    A catalog operator states a selector and inherits the rewrite, so none of
    them declares a ``mutate_`` visitor of its own. ``MO-API5-01`` inherits
    the two rewrites of ``MM-DECORATOR``, because a role check is attached by
    decorator in one framework and by dependency injection in another.
    """

    FAMILIES = {
        'MM-GUARD': ['_GuardRemovalOperator'],
        'MM-DECORATOR': ['_DecoratorRemovalOperator', '_DependencyRemovalOperator'],
        'MM-APICALL': ['_KeywordInsertionOperator', '_KeywordFlipOperator',
                       '_ArgumentLiftOperator'],
        'MM-SERIALIZER': ['_AllowlistExtensionOperator',
                          '_ProjectionReplacementOperator'],
        'MM-CONSTSCALE': ['_ConstantScalingOperator'],
        'MM-CONFIGFLIP': ['_FlagSetOperator', '_GuardForcingOperator',
                          '_WildcardOperator'],
    }
    CATALOG = {
        'MO-API1-01': '_GuardRemovalOperator',
        'MO-API2-01': '_KeywordInsertionOperator',
        'MO-API2-02': '_ArgumentLiftOperator',
        'MO-API2-03': '_DecoratorRemovalOperator',
        'MO-API3-01': '_AllowlistExtensionOperator',
        'MO-API3-03': '_ProjectionReplacementOperator',
        'MO-API4-01': '_ConstantScalingOperator',
        'MO-API5-01': '_DecoratorRemovalOperator _DependencyRemovalOperator',
        'MO-API6-01': '_DecoratorRemovalOperator',
        'MO-API7-01': '_GuardRemovalOperator',
        'MO-API8-01': '_FlagSetOperator',
        'MO-API8-02': '_WildcardOperator',
        'MO-API9-02': '_GuardForcingOperator',
        'MO-API10-01': '_KeywordFlipOperator',
    }

    def operators_by_name(self):
        every = operators.security_operators | operators.extensibility_demo_operators
        return {cls.name(): cls for cls in every}

    def test_six_families_comprise_twelve_rewrites(self):
        from mutpy.operators.security import base
        rewrites = [name for names in self.FAMILIES.values() for name in names]
        self.assertEqual(6, len(self.FAMILIES))
        self.assertEqual(12, len(rewrites))
        for name in rewrites:
            self.assertTrue(
                any(k.startswith('mutate_') for k in vars(getattr(base, name))), name)

    def test_each_operator_inherits_the_rewrite_of_its_family(self):
        from mutpy.operators.security import base
        found = self.operators_by_name()
        self.assertEqual(sorted(self.CATALOG), sorted(found))
        bases = {getattr(base, name) for names in self.FAMILIES.values() for name in names}
        for operator_id, base_names in self.CATALOG.items():
            cls = found[operator_id]
            self.assertEqual(
                [getattr(base, name) for name in base_names.split()],
                [b for b in cls.__mro__ if b in bases], operator_id)

    def test_no_operator_declares_a_visitor_of_its_own(self):
        for operator_id, cls in self.operators_by_name().items():
            self.assertEqual(
                [], [k for k in vars(cls) if k.startswith('mutate_')], operator_id)

    def test_every_rewrite_has_a_factory(self):
        from mutpy.operators.security import base
        factories = [name for name in dir(base) if name.endswith('_operator')]
        self.assertEqual(12, len(factories))
