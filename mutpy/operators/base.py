import ast
import copy
import re

from mutpy import utils


class MutationResign(Exception):
    pass


class ResidualSiteResign(MutationResign):
    """Raised when the matcher fires at a site but the residual guard declines it.

    The framework reads an operator as a kernel family paired with a selector,
    and the selector as a triple of a control denotation, a matcher and a
    residual guard. Matched sites and admissible sites are therefore different
    quantities: applicability counts the first, mutant yield the second, and a
    site the matcher finds and the guard declines is a *residual site* that
    belongs to neither the mutants nor the misses.

    The engine could not tell the two apart, because every rejection left a
    visitor through one undifferentiated ``MutationResign``. Subclassing it
    keeps that behavior exactly, since existing handlers catch the base class,
    while letting the applicability pass count residual sites separately.
    Raise this only where an operator declines a site it recognizes; a site
    that does not exhibit the operator's pattern at all is a plain
    ``MutationResign``.
    """


class Mutation:
    def __init__(self, operator, node, visitor=None):
        self.operator = operator
        self.node = node
        self.visitor = visitor


def copy_node(mutate):
    def f(self, node):
        copied_node = copy.deepcopy(node, memo={
            id(node.parent): node.parent,
        })
        return mutate(self, copied_node)

    return f


class MutationOperator:
    #: Optional ``{(operator_name, kind): count}`` mapping filled during a run.
    #: ``kind`` is ``'admitted'`` for a site that yielded a mutant and
    #: ``'residual'`` for one the matcher found and the residual guard
    #: declined. Their sum is the matched-site count, so applicability and
    #: mutant yield can be reported in separate columns. Left ``None`` during
    #: an ordinary mutation run, where the bookkeeping would be dead weight.
    site_census = None

    #: Optional set of site identities already counted in ``site_census``.
    #: A composition walks the module once per intermediate mutant, and each
    #: walk meets the same first-order sites again; without this set the
    #: census counted a site once per walk. ``None`` keeps the plain counting
    #: that callers holding only a ``Counter`` rely on.
    site_census_seen = None

    def site_identity(self, kind, node, visitor_name):
        return (self.__class__.name(), kind, type(node).__name__,
                getattr(node, 'lineno', None), getattr(node, 'col_offset', None),
                getattr(node, 'end_lineno', None), getattr(node, 'end_col_offset', None),
                visitor_name)

    def count_site(self, kind, node=None, visitor_name=None):
        if self.site_census is None:
            return
        if self.site_census_seen is not None:
            key = self.site_identity(kind, node, visitor_name)
            if key in self.site_census_seen:
                return
            self.site_census_seen.add(key)
        self.site_census[(self.__class__.name(), kind)] += 1

    def mutate(self, node, to_mutate=None, sampler=None, coverage_injector=None, module=None, only_mutation=None):
        self.to_mutate = to_mutate
        self.sampler = sampler
        self.only_mutation = only_mutation
        self.coverage_injector = coverage_injector
        self.module = module
        for new_node in self.visit(node):
            yield Mutation(operator=self.__class__, node=self.current_node, visitor=self.visitor), new_node

    def visit(self, node):
        if self.has_notmutate(node) or (self.coverage_injector and not self.coverage_injector.is_covered(node)):
            return
        if self.only_mutation and self.only_mutation.node != node and self.only_mutation.node not in node.children:
            return
        self.fix_lineno(node)
        visitors = self.find_visitors(node)
        for visitor in visitors:
            try:
                if self.sampler and not self.sampler.is_mutation_time():
                    raise MutationResign
                if self.only_mutation and \
                        (self.only_mutation.node != node or self.only_mutation.visitor != visitor.__name__):
                    raise MutationResign
                new_node = visitor(node)
                self.visitor = visitor.__name__
                self.current_node = node
                self.fix_node_internals(node, new_node)
                ast.fix_missing_locations(new_node)
                self.count_site('admitted', node, visitor.__name__)
                yield new_node
            except ResidualSiteResign:
                # Must precede the base class: a residual site is a matched
                # site the guard declined, and folding it into the plain
                # resign is what made applicability unmeasurable.
                self.count_site('residual', node, visitor.__name__)
            except MutationResign:
                pass
        # The children are traversed once, after every visitor of this node has
        # run. Traversing them inside the visitor loop, as a ``finally`` clause
        # once did, re-walked the whole subtree once per visitor: a node with
        # k visitors yielded every mutation below it k times. That stayed
        # invisible while each node type had a single visitor, and surfaced when
        # the decorator operators began exposing one visitor per occurrence.
        for new_node in self.generic_visit(node):
            yield new_node

    def generic_visit(self, node):
        for field, old_value in ast.iter_fields(node):
            if isinstance(old_value, list):
                generator = self.generic_visit_list(old_value)
            elif isinstance(old_value, ast.AST):
                generator = self.generic_visit_real_node(node, field, old_value)
            else:
                generator = []

            for _ in generator:
                yield node

    def generic_visit_list(self, old_value):
        old_values_copy = old_value[:]
        for position, value in enumerate(old_values_copy):
            if isinstance(value, ast.AST):
                for new_value in self.visit(value):
                    if not isinstance(new_value, ast.AST):
                        old_value[position:position + 1] = new_value
                    elif value is None:
                        del old_value[position]
                    else:
                        old_value[position] = new_value

                    yield
                    old_value[:] = old_values_copy

    def generic_visit_real_node(self, node, field, old_value):
        for new_node in self.visit(old_value):
            if new_node is None:
                delattr(node, field)
            else:
                setattr(node, field, new_node)
            yield
            setattr(node, field, old_value)

    def has_notmutate(self, node):
        try:
            for decorator in node.decorator_list:
                if decorator.id == utils.notmutate.__name__:
                    return True
            return False
        except AttributeError:
            return False

    def fix_lineno(self, node):
        if not hasattr(node, 'lineno') and getattr(node, 'parent', None) is not None and hasattr(node.parent, 'lineno'):
            node.lineno = node.parent.lineno

    def fix_node_internals(self, old_node, new_node):
        if not hasattr(new_node, 'parent'):
            new_node.children = old_node.children
            new_node.parent = old_node.parent
        if not hasattr(new_node, 'lineno') and hasattr(old_node, 'lineno'):
            new_node.lineno = old_node.lineno
        if hasattr(old_node, 'marker'):
            new_node.marker = old_node.marker

    def find_visitors(self, node):
        method_prefix = 'mutate_' + node.__class__.__name__
        return self.getattrs_like(method_prefix)

    def getattrs_like(ob, attr_like):
        pattern = re.compile(attr_like + r"($|(_\w+)+$)")
        return [getattr(ob, attr) for attr in dir(ob) if pattern.match(attr)]

    def set_lineno(self, node, lineno):
        for n in ast.walk(node):
            if hasattr(n, 'lineno'):
                n.lineno = lineno

    def shift_lines(self, nodes, shift_by=1):
        for node in nodes:
            ast.increment_lineno(node, shift_by)

    @classmethod
    def name(cls):
        return ''.join([c for c in cls.__name__ if str.isupper(c)])

    @classmethod
    def long_name(cls):
        return ' '.join(map(str.lower, (re.split('([A-Z][a-z]*)', cls.__name__)[1::2])))


class AbstractUnaryOperatorDeletion(MutationOperator):
    def mutate_UnaryOp(self, node):
        if isinstance(node.op, self.get_operator_type()):
            return node.operand
        raise MutationResign()
