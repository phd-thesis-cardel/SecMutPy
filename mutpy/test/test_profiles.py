import collections
import contextlib
import io
import sys
import unittest

from mutpy import codegen, commandline, operators, utils
from mutpy.operators.security import profiles
from mutpy.test.test_operators import OperatorTestCase


class ProfileTestCase(OperatorTestCase):
    """Leaves the active selector profile at ``flask`` around each test."""

    def setUp(self):
        profiles.activate('flask')

    def tearDown(self):
        profiles.activate('flask')


class RoleDecoratorProfileTest(ProfileTestCase):
    """MO-API5-01 reads its role decorators from the active profile."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.BrokenFunctionLevelAuthorization()

    SOURCE = utils.f("""
    @protect()
    def delete_chart(self, pk):
        return 1
    """)

    def test_fab_protect_is_a_site_under_fab(self):
        profiles.activate('fab')
        self.assert_mutation(self.SOURCE, [utils.f("""
        def delete_chart(self, pk):
            return 1
        """)])

    def test_fab_protect_is_not_a_site_under_flask(self):
        self.assert_no_mutation(self.SOURCE)

    def test_authentication_gate_is_not_a_site_under_any_profile(self):
        # ``jwt_auth_required`` (OWASP crAPI) verifies a token and names no
        # role, so it belongs to the selector of MO-API2-03.
        for name in profiles.names():
            with self.subTest(profile=name):
                profiles.activate(name)
                self.assert_no_mutation(utils.f("""
                @jwt_auth_required
                def get(self, request, user=None):
                    return 1
                """))


class ReturnDenialProfileTest(ProfileTestCase):
    """MO-API1-01 reads a ``return`` with a denial status only under drf."""

    @classmethod
    def setUpClass(cls):
        cls.op = operators.BrokenObjectLevelAuthorization()

    FORBIDDEN = utils.f("""
    if obj.owner_id != request.user.id:
        return Response({"m": "x"}, status=status.HTTP_403_FORBIDDEN)
    """)

    NOT_FOUND = utils.f("""
    if obj.owner_id != request.user.id:
        return Response({"m": "x"}, status=status.HTTP_404_NOT_FOUND)
    """)

    def test_drf_forbidden_return_is_admitted_under_drf(self):
        profiles.activate('drf')
        self.assert_mutation(self.FORBIDDEN, [utils.f("""
        pass
        """)])

    def test_drf_forbidden_return_is_not_a_site_under_flask(self):
        self.assert_no_mutation(self.FORBIDDEN)

    def test_drf_not_found_return_is_admitted_under_drf(self):
        """A 404 ``return`` under an ownership predicate is a denial.

        Decided 2026-09-26 in ``_hides_as_denial``: the guard's purpose is
        read from its predicate, which names an ownership relation, and
        answering 404 is how the application conceals the object.
        """
        profiles.activate('drf')
        self.assert_mutation(self.NOT_FOUND, [utils.f("""
        pass
        """)])

    def test_drf_not_found_return_without_ownership_is_not_a_site(self):
        """A 404 ``return`` whose predicate names no ownership relation stays out."""
        profiles.activate('drf')
        self.assert_no_mutation(utils.f("""
        if obj is None:
            return Response({"m": "x"}, status=status.HTTP_404_NOT_FOUND)
        """))

    RAISE_NOT_FOUND = utils.f("""
    if obj.owner_id != request.user.id:
        raise NotFound()
    """)

    def test_drf_raise_not_found_is_admitted_under_drf(self):
        """``raise NotFound()`` is the exception form of the 404 ``return``."""
        profiles.activate('drf')
        self.assert_mutation(self.RAISE_NOT_FOUND, [utils.f("""
        pass
        """)])

    def test_drf_raise_http404_is_admitted_under_drf(self):
        profiles.activate('drf')
        self.assert_mutation(utils.f("""
        if obj.owner_id != request.user.id:
            raise Http404("x")
        """), [utils.f("""
        pass
        """)])

    def test_drf_raise_not_found_without_ownership_is_not_a_site(self):
        profiles.activate('drf')
        self.assert_no_mutation(utils.f("""
        if obj is None:
            raise NotFound()
        """))

    def test_drf_raise_not_found_is_not_a_site_under_flask(self):
        self.assert_no_mutation(self.RAISE_NOT_FOUND)

    def test_drf_raise_dotted_not_found_is_admitted_under_drf(self):
        profiles.activate('drf')
        self.assert_mutation(utils.f("""
        if obj.owner_id != request.user.id:
            raise exceptions.NotFound()
        """), [utils.f("""
        pass
        """)])


class SerializerProjectionProfileTest(ProfileTestCase):
    """MO-API3-03 matches the Django REST serializer projection only under drf."""

    ONE = 'return Response(ItemSerializer(item).data)\n'
    MANY = utils.f("""
    s = ItemSerializer(items, many=True)
    return Response(s.data)
    """)
    INPUT = 'ItemSerializer(data=request.data)\n'
    RESIDUAL = 'ItemSerializer(Item.objects.get(pk=1))\n'

    def census(self, source):
        collected = collections.Counter()
        operator = operators.RawSerializer()
        operator.site_census = collected
        mutants = [codegen.to_source(m)
                   for _, m in operator.mutate(utils.create_ast(source))]
        name = operators.RawSerializer.name()
        matched = collected[(name, 'admitted')] + collected[(name, 'residual')]
        return matched, collected[(name, 'admitted')], mutants

    def test_single_object_projection_is_admitted_under_drf(self):
        profiles.activate('drf')
        matched, admitted, mutants = self.census(self.ONE)
        self.assertEqual((1, 1, 1), (matched, admitted, len(mutants)))
        self.assertIn('_meta.concrete_fields', mutants[0])
        self.assertNotIn('ItemSerializer', mutants[0])

    def test_many_projection_in_two_statements_is_admitted_under_drf(self):
        profiles.activate('drf')
        matched, admitted, mutants = self.census(self.MANY)
        self.assertEqual((1, 1, 1), (matched, admitted, len(mutants)))
        self.assertIn('for o in items', mutants[0])
        self.assertIn('return Response(s.data)', mutants[0])

    def test_input_deserializer_is_not_a_site_under_drf(self):
        profiles.activate('drf')
        self.assertEqual((0, 0, []), self.census(self.INPUT))

    def test_computed_receiver_is_a_residual_site_under_drf(self):
        profiles.activate('drf')
        self.assertEqual((1, 0, []), self.census(self.RESIDUAL))

    def test_no_serializer_form_is_a_site_under_flask(self):
        for source in (self.ONE, self.MANY, self.INPUT, self.RESIDUAL):
            self.assertEqual((0, 0, []), self.census(source))

    def test_single_object_mutant_runs_and_exposes_every_column(self):
        profiles.activate('drf')
        _, _, mutants = self.census('result = ItemSerializer(item).data\n')

        class Field:
            def __init__(self, attname):
                self.attname = attname

        class Meta:
            concrete_fields = [Field('id'), Field('owner_id')]

        class Item:
            _meta = Meta()
            id = 7
            owner_id = 42

        namespace = {'item': Item()}
        exec(compile(mutants[0], '<mutant>', 'exec'), namespace)
        self.assertEqual({'id': 7, 'owner_id': 42}, namespace['result'])


class FlaskExtProfileTest(ProfileTestCase):
    """``flask-ext`` reads the flasky idioms: ``return forbidden(...)`` and ``to_json``."""

    GUARD = utils.f("""
    if g.current_user != post.author and not g.current_user.can(Permission.ADMIN):
        return forbidden('x')
    """)
    NO_OWNERSHIP = utils.f("""
    if obj is None:
        return forbidden('x')
    """)
    PROJECTION = 'return jsonify(post.to_json())\n'

    def census(self, operator, source):
        collected = collections.Counter()
        operator.site_census = collected
        mutants = [codegen.to_source(m)
                   for _, m in operator.mutate(utils.create_ast(source))]
        return collected[(operator.name(), 'admitted')], mutants

    def test_forbidden_helper_guard_is_admitted_under_flask_ext(self):
        profiles.activate('flask-ext')
        admitted, mutants = self.census(
            operators.BrokenObjectLevelAuthorization(), self.GUARD)
        self.assertEqual((1, ['pass']), (admitted, [m.strip() for m in mutants]))

    def test_forbidden_helper_guard_is_not_a_site_under_flask(self):
        self.assertEqual((0, []), self.census(
            operators.BrokenObjectLevelAuthorization(), self.GUARD))

    def test_forbidden_helper_without_ownership_is_not_a_site(self):
        profiles.activate('flask-ext')
        self.assertEqual((0, []), self.census(
            operators.BrokenObjectLevelAuthorization(), self.NO_OWNERSHIP))

    def test_to_json_projection_is_admitted_under_flask_ext(self):
        profiles.activate('flask-ext')
        admitted, mutants = self.census(operators.RawSerializer(), self.PROJECTION)
        self.assertEqual((1, 1), (admitted, len(mutants)))
        self.assertIn('__table__', mutants[0])
        self.assertIn('vars(', mutants[0])
        self.assertNotIn('to_json', mutants[0])

    def test_to_json_projection_is_not_a_site_under_flask(self):
        self.assertEqual((0, []), self.census(
            operators.RawSerializer(), self.PROJECTION))

    def run_to_json_mutant(self, post):
        profiles.activate('flask-ext')
        _, mutants = self.census(operators.RawSerializer(), self.PROJECTION)
        namespace = {'post': post, 'jsonify': lambda value: value}
        exec(compile('def handler():\n    ' + mutants[0].strip() + '\n',
                     '<mutant>', 'exec'), namespace)
        return namespace['handler']()

    def test_to_json_mutant_without_table_drops_private_attributes(self):
        class Post:
            def __init__(self):
                self.id = 7
                self.body = 'text'
                self._sa_instance_state = object()

        self.assertEqual({'id': 7, 'body': 'text'}, self.run_to_json_mutant(Post()))

    def test_to_json_mutant_with_table_reads_columns_through_getattr(self):
        reads = collections.Counter()

        class Column:
            def __init__(self, name):
                self.name = name

        class Table:
            columns = [Column('id'), Column('author_id')]

        def counted(name, value):
            def read(self):
                reads[name] += 1
                return value
            return property(read)

        class Post:
            __table__ = Table()
            id = counted('id', 7)
            author_id = counted('author_id', 42)

        # An instance with no __dict__ entries stands in for a model whose
        # attributes were expired by a commit: vars() would return {}.
        result = self.run_to_json_mutant(Post())
        self.assertEqual({'id': 7, 'author_id': 42}, result)
        self.assertEqual({'id': 1, 'author_id': 1}, dict(reads))


class ProfileRegistryTest(ProfileTestCase):

    def test_unknown_profile_raises(self):
        with self.assertRaises(ValueError):
            profiles.activate('django')
        self.assertEqual('flask', profiles.active())

    def test_default_profile_is_flask(self):
        self.assertEqual('flask', profiles.active())
        self.assertEqual(['drf', 'fab', 'fastapi', 'flask', 'flask-ext'],
                         profiles.names())

    def test_command_line_activates_profile(self):
        argv = sys.argv
        sys.argv = ['mut.py', '--selector-profile', 'fab']
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                commandline.run_mutpy(commandline.build_parser())
        finally:
            sys.argv = argv
        self.assertEqual('fab', profiles.active())

    def test_command_line_default_is_flask(self):
        cfg = commandline.build_parser().parse_args([])
        self.assertEqual('flask', cfg.selector_profile)


if __name__ == '__main__':
    unittest.main()
