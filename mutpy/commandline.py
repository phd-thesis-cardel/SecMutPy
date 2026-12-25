import argparse
import collections
import sys

from mutpy import __version__ as version
from mutpy import controller, views, operators, utils
from mutpy.operators.security import profiles


def main(argv):
    parser = build_parser()
    run_mutpy(parser)


def build_parser():
    DEF_TIMEOUT_FACTOR = 5
    parser = argparse.ArgumentParser(description='Mutation testing tool for Python 3.x source code. ',
                                     fromfile_prefix_chars='@')
    parser.add_argument('--version', '-v', action='version', version='%(prog)s {}'.format(version))
    parser.add_argument('--target', '-t', type=str, nargs='+', help='target module or package to mutate')
    parser.add_argument('--unit-test', '-u', type=str, nargs='+',
                        help='test class, test method, module or package with unit tests')
    parser.add_argument('--runner', type=str, choices=['unittest', 'pytest', 'pytest-subprocess'],
                        default='unittest', metavar='RUNNER', help='test runner')
    parser.add_argument('--report', '-r', type=str, help='generate YAML report', metavar='REPORT_FILE')
    parser.add_argument('--report-html', type=str, help='generate HTML report', metavar='DIR_NAME')
    parser.add_argument('--report-metrics', type=str, metavar='PATH',
                        help='generate aggregate Markdown + JSON metrics report '
                             '(extension .md or .json picks a single format; '
                             'no extension emits both)')
    parser.add_argument('--duplicate-screening', type=str, metavar='PATH',
                        help='run Cuartas-style AST-level duplicate screening '
                             'alongside the mutation run; emits Markdown + '
                             'JSON to PATH (extension .md or .json picks a '
                             'single format; no extension emits both). '
                             'AST-level companion of '
                             'uppaal-models/scripts/check_duplicates.py.')
    parser.add_argument('--severity-weights', type=str, metavar='YAML_FILE',
                        help='YAML file overriding the severity-bucket weights '
                             "(default: Critical=10, High=7, Medium=4, Low=1, None=0)")
    parser.add_argument('--timeout-factor', '-f', type=float, default=DEF_TIMEOUT_FACTOR,
                        help='max timeout factor (default {})'.format(DEF_TIMEOUT_FACTOR))
    parser.add_argument('--show-mutants', '-m', action='store_true', help='show mutants source code')
    parser.add_argument('--quiet', '-q', action='store_true', help='quiet mode')
    parser.add_argument('--debug', action='store_true', help='dubug mode')
    parser.add_argument('--colored-output', '-c', action='store_true', help='try print colored output')
    parser.add_argument('--disable-stdout', '-d', action='store_true',
                        help='try disable stdout during mutation '
                             '(this option can damage your tests if you interact with sys.stdout)')
    parser.add_argument('--experimental-operators', '-e', action='store_true', help='use experimental operators')
    parser.add_argument('--security-operators', '-s', action='store_true',
                        help='use OWASP API Security Top 10 mutation operators')
    parser.add_argument('--operator', '-o', type=str, nargs='+',
                        help='use only selected operators', metavar='OPERATOR')
    parser.add_argument('--disable-operator', type=str, nargs='+', default=[],
                        help='disable selected operators', metavar='OPERATOR')
    parser.add_argument('--list-operators', '-l', action='store_true', help='list available operators')
    parser.add_argument('--path', '-p', type=str, metavar='DIR', help='extend Python path')
    parser.add_argument('--percentage', type=int, metavar='PERCENTAGE', default=100,
                        help='percentage of the generated mutants (mutation sampling)')
    parser.add_argument('--coverage', action='store_true',
                        help='mutate only covered code')
    parser.add_argument('--order', type=int, metavar='ORDER', default=1, help='mutation order')
    parser.add_argument('--hom-strategy', type=str, metavar='HOM_STRATEGY', help='HOM strategy',
                        default='FIRST_TO_LAST')
    parser.add_argument('--list-hom-strategies', action='store_true', help='list available HOM strategies')
    parser.add_argument('--mutation-number', type=int, metavar='MUTATION_NUMBER',
                        help='run only one mutation (debug purpose)')
    parser.add_argument('--no-failfast', action='store_true',
                        help='collect every failing test per mutant instead of '
                             'stopping at the first one. Required for the full '
                             'pass/fail vector recorded by --duplicate-screening.')
    parser.add_argument('--site-census', action='store_true',
                        help='report matched and admitted sites per operator. A '
                             'matched site is one the operator pattern finds; an '
                             'admitted site is one that also satisfies the '
                             'residual guard and therefore yields a mutant. '
                             'Applicability counts the first, mutant yield the '
                             'second, and the two are not the same number.')
    parser.add_argument('--selector-profile', type=str, choices=profiles.names(),
                        default='flask', metavar='NAME',
                        help='framework idioms the authorization selectors read: '
                             '{}. Default flask, the catalog lists.'.format(', '.join(profiles.names())))
    return parser


def run_mutpy(parser):
    cfg = parser.parse_args()
    profiles.activate(cfg.selector_profile)
    if cfg.list_operators:
        list_operators()
    elif cfg.list_hom_strategies:
        list_hom_strategies()
    elif cfg.target and cfg.unit_test:
        mutation_controller = build_controller(cfg)
        if cfg.site_census:
            operators.MutationOperator.site_census = collections.Counter()
            operators.MutationOperator.site_census_seen = set()
        try:
            mutation_controller.run()
        finally:
            if cfg.site_census:
                print_site_census(operators.MutationOperator.site_census)
                operators.MutationOperator.site_census = None
                operators.MutationOperator.site_census_seen = None
    else:
        parser.print_usage()


def print_site_census(census):
    """Print matched and admitted sites per operator.

    The census is kept off during an ordinary run, where the bookkeeping would
    be dead weight, so this is the one path that reports it. Matched counts the
    sites the operator pattern found; admitted counts those that also satisfied
    the residual guard and produced a mutant. Their difference is the residual
    set, and reporting the two separately is what keeps applicability from
    being read as mutant yield.
    """
    names = sorted({name for name, _ in census})
    print('\n[*] Site census (matched = admitted + residual):')
    if not names:
        print('   - no operator recorded a site')
        return
    width = max(len(name) for name in names)
    for name in names:
        admitted = census[(name, 'admitted')]
        residual = census[(name, 'residual')]
        print('   - {0:<{1}}  matched {2:>4}   admitted {3:>4}   residual {4:>4}'
              .format(name, width, admitted + residual, admitted, residual))


def build_controller(cfg):
    runner_cls = get_runner_cls(cfg.runner)
    built_views = build_views(cfg)
    mutant_generator = build_mutator(cfg)
    target_loader = utils.ModulesLoader(cfg.target, cfg.path)
    test_loader = utils.ModulesLoader(cfg.unit_test, cfg.path)
    return controller.MutationController(
        runner_cls=runner_cls,
        target_loader=target_loader,
        test_loader=test_loader,
        views=built_views,
        mutant_generator=mutant_generator,
        timeout_factor=cfg.timeout_factor,
        disable_stdout=cfg.disable_stdout,
        mutate_covered=cfg.coverage,
        mutation_number=cfg.mutation_number,
        failfast=not cfg.no_failfast,
    )


def get_runner_cls(runner):
    if runner == 'unittest':
        from mutpy.test_runners import UnittestTestRunner
        return UnittestTestRunner
    elif runner == 'pytest':
        from mutpy.test_runners import PytestTestRunner
        return PytestTestRunner
    elif runner == 'pytest-subprocess':
        from mutpy.test_runners import PytestSubprocessTestRunner
        return PytestSubprocessTestRunner
    raise ValueError('Unknown runner: {0}'.format(runner))


def build_mutator(cfg):
    hom_id = resolve_hom_selection(cfg)
    if hom_id:
        return build_hom_mutator(cfg, hom_id)

    operators_set = set()

    if cfg.experimental_operators:
        operators_set |= operators.experimental_operators

    if cfg.security_operators:
        operators_set |= operators.security_operators

    name_to_operator = build_name_to_operator_map()

    if cfg.operator:
        operators_set |= {get_operator(name, name_to_operator)
                          for name in cfg.operator}
    elif not cfg.security_operators:
        operators_set |= operators.standard_operators

    operators_set -= {get_operator(name, name_to_operator)
                      for name in cfg.disable_operator}

    if cfg.order == 1:
        return controller.FirstOrderMutator(operators_set, cfg.percentage)
    else:
        hom_strategy = build_hom_strategy(cfg)
        return controller.HighOrderMutator(operators_set, cfg.percentage, hom_strategy=hom_strategy)


def resolve_hom_selection(cfg):
    """Return the cross-cutting operator id requested by ``--operator``, if any.

    A cross-cutting operator names a composition rather than a visitor, so it
    fixes the order and the strategy of the run. Combining it with a second
    composition, or with a first-order operator, would silently change what is
    generated, and both are refused instead.
    """
    requested = list(cfg.operator or [])
    selected = [name for name in requested if name in operators.HOM_COMPOSITIONS]
    if not selected:
        return None
    if len(selected) > 1:
        print('Select at most one cross-cutting operator per run; got {}.'
              .format(', '.join(sorted(selected))))
        sys.exit(-1)
    others = [name for name in requested if name not in operators.HOM_COMPOSITIONS]
    if others:
        print('{} is a composition and cannot be combined with other operators '
              'in one run; got {}.'.format(selected[0], ', '.join(others)))
        sys.exit(-1)
    return selected[0]


def build_hom_mutator(cfg, hom_id):
    """Build the mutator for one cross-cutting (higher-order) operator.

    The catalog defines each cross-cutting operator as the composition of its
    constituent first-order operators applied to disjoint sites, so the order
    and the strategy follow from the composition rather than from the command
    line: the order is the number of constituents, and ``COMPOSITION`` is the
    strategy that takes one mutation per constituent at distinct sites.
    """
    composition = operators.HOM_COMPOSITIONS[hom_id]
    order = len(composition)
    if cfg.order != 1 and cfg.order != order:
        print('{} is of order {}; --order {} contradicts its composition.'
              .format(hom_id, order, cfg.order))
        sys.exit(-1)
    hom_strategy = controller.CompositionHOMStrategy(order=order)
    return controller.CompositionMutator(set(composition), cfg.percentage,
                                         hom_strategy=hom_strategy)


def build_hom_strategy(cfg):
    if cfg.order < 1:
        print('Order should be > 0.')
        sys.exit(-1)
    try:
        name_to_hom_strategy = {hom_strategy.name: hom_strategy for hom_strategy in controller.hom_strategies}
        return name_to_hom_strategy[cfg.hom_strategy](order=cfg.order)
    except KeyError:
        print('Unsupported HOM strategy {}! Use --list-hom-strategies to show strategies.'.format(cfg.hom_strategy))
        sys.exit(-1)


def get_operator(name, name_to_operator):
    try:
        return name_to_operator[name]
    except KeyError:
        print('Unsupported operator {}! Use -l to show all operators.'.format(name))
        sys.exit(-1)


def build_name_to_operator_map():
    result = {}
    all_operators = (
        operators.standard_operators
        | operators.experimental_operators
        | operators.security_operators
        # The extensibility-demonstration instance is resolvable by name
        # (``--operator MO-API2-03``) but is deliberately not part of
        # ``security_operators``; the catalog stays frozen at 13 first-order
        # operators while the meta-operator layer can still mint this one.
        | operators.extensibility_demo_operators
    )
    for operator in all_operators:
        result[operator.name()] = operator
        result[operator.long_name()] = operator
    return result


def build_views(cfg):
    views_list = []

    if cfg.quiet:
        views_list.append(views.QuietTextView(cfg.colored_output))
    else:
        views_list.append(views.TextView(cfg.colored_output, cfg.show_mutants))

    if cfg.report:
        views_list.append(views.YAMLReportView(cfg.report))

    if cfg.report_html:
        views_list.append(views.HTMLReportView(cfg.report_html))

    if cfg.report_metrics:
        views_list.append(views.MetricsReportView(
            cfg.report_metrics,
            name_to_operator=build_name_to_operator_map(),
            severity_weights=resolve_severity_weights(cfg.severity_weights),
        ))

    if cfg.duplicate_screening:
        views_list.append(views.DuplicateScreeningView(cfg.duplicate_screening))

    if cfg.debug:
        views_list.append(views.DebugView())

    return views_list


def resolve_severity_weights(override_path):
    weights = dict(operators.SEVERITY_WEIGHTS)
    if override_path:
        import yaml as _yaml
        with open(override_path) as fh:
            override = _yaml.safe_load(fh) or {}
        if not isinstance(override, dict):
            print('Severity weights file must be a mapping.')
            sys.exit(-1)
        weights.update({str(k): v for k, v in override.items()})
    return weights


def list_operators():
    print('Standard mutation operators:')
    for operator in utils.sort_operators(operators.standard_operators):
        print(' - {:12} - {}'.format(operator.name(), operator.long_name()))
    print('Experimental mutation operators:')
    for operator in utils.sort_operators(operators.experimental_operators):
        print(' - {:12} - {}'.format(operator.name(), operator.long_name()))
    print('Security mutation operators (OWASP API Security Top 10):')
    for operator in utils.sort_operators(operators.security_operators):
        print(' - {:12} - {}'.format(operator.name(), operator.long_name()))
    print('Cross-cutting operators (compositions; select one per run):')
    for hom_id in sorted(operators.HOM_COMPOSITIONS):
        constituents = ', '.join(op.name() for op in operators.HOM_COMPOSITIONS[hom_id])
        print(' - {:12} - order-{} composition of {}'.format(
            hom_id, len(operators.HOM_COMPOSITIONS[hom_id]), constituents))


def list_hom_strategies():
    print('HOM strategies:')
    for strategy in controller.hom_strategies:
        print(' - {}'.format(strategy.name))
