# -*- coding: utf-8 -*-
"""Code generator wrapper.

Historically delegated to ``astmonkey``. As of Python 3.9 the standard library
ships :func:`ast.unparse`, which is maintained alongside the AST module itself
and tracks every node introduced in newer Python versions. ``astmonkey`` is
unmaintained and breaks on modern AST shapes (e.g. ``ast.Constant`` instead of
``ast.Num``/``ast.Str``), so this module now delegates to ``ast.unparse``.
"""

import ast
import copy


def to_source(node, indent_with=' ' * 4):
    node = copy.deepcopy(node)
    ast.fix_missing_locations(node)
    return ast.unparse(node)


def add_line_numbers(source):
    lines = source.split('\n')
    n = 0
    digits_number = len(str(len(lines)))

    while n < len(lines):
        lines[n] = '{:>{}}: {}'.format(n + 1, digits_number + 1, lines[n])
        n += 1

    return '\n'.join(lines)


def remove_extra_lines(source):
    parts = source.split('\n')
    result = [part for part in parts if part.strip()]
    return '\n'.join(result)
