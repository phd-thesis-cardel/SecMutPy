import unittest
from mutpy import commandline, controller
from mutpy.operators.security import hom


class CommandLineTest(unittest.TestCase):

    def test_build_mutator_with_disable_operator(self):
        parser = commandline.build_parser()
        default_mutator = commandline.build_mutator(parser.parse_args([]))

        mutator = commandline.build_mutator(
            parser.parse_args(['--disable-operator', 'AOR']))
        self.assertEqual(len(default_mutator.operators) - 1,
                         len(mutator.operators))

    def test_build_mutator_with_operator(self):
        parser = commandline.build_parser()
        mutator = commandline.build_mutator(
            parser.parse_args(['--operator', 'AOR']))
        self.assertEqual(1, len(mutator.operators))


class CrossCuttingOperatorSelectionTest(unittest.TestCase):
    """``--operator XGn-nn`` resolves a composition, not a visitor."""

    def build(self, argv):
        return commandline.build_mutator(
            commandline.build_parser().parse_args(argv))

    def test_every_catalog_composition_is_selectable(self):
        for hom_id in hom.HOM_COMPOSITIONS:
            mutator = self.build(['--operator', hom_id])
            self.assertIsInstance(mutator, controller.CompositionMutator,
                                  msg=hom_id)

    def test_selection_expands_to_the_constituent_operators(self):
        for hom_id, composition in hom.HOM_COMPOSITIONS.items():
            mutator = self.build(['--operator', hom_id])
            self.assertEqual(set(composition), set(mutator.operators),
                             msg=hom_id)

    def test_order_follows_the_composition_not_the_command_line(self):
        for hom_id, composition in hom.HOM_COMPOSITIONS.items():
            mutator = self.build(['--operator', hom_id])
            self.assertEqual(len(composition), mutator.hom_strategy.order,
                             msg=hom_id)

    def test_explicit_order_agreeing_with_the_composition_is_accepted(self):
        mutator = self.build(['--operator', 'XG1-01', '--order', '3'])
        self.assertEqual(3, mutator.hom_strategy.order)

    def test_explicit_order_contradicting_the_composition_is_refused(self):
        with self.assertRaises(SystemExit):
            self.build(['--operator', 'XG1-01', '--order', '2'])

    def test_two_compositions_in_one_run_are_refused(self):
        with self.assertRaises(SystemExit):
            self.build(['--operator', 'XG1-01', 'XG2-01'])

    def test_composition_mixed_with_first_order_operator_is_refused(self):
        with self.assertRaises(SystemExit):
            self.build(['--operator', 'XG1-01', 'MO-API1-01'])

    def test_first_order_selection_is_unaffected(self):
        mutator = self.build(['--operator', 'MO-API1-01'])
        self.assertIsInstance(mutator, controller.FirstOrderMutator)
        self.assertNotIsInstance(mutator, controller.HighOrderMutator)
