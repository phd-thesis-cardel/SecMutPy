# -*- coding: utf-8 -*-

import sys

from setuptools import setup

import mutpy

if sys.hexversion < 0x30C0000:
    print('SecMutPy requires Python 3.12 or newer.')
    sys.exit()

with open('requirements/production.txt') as f:
    requirements = f.read().splitlines()

with open('README.rst') as f:
    long_description = f.read()

setup(
    name='SecMutPy',
    version=mutpy.__version__,
    python_requires='>=3.12',
    description=('Security mutation testing for Python REST APIs: MutPy with '
                 'operators derived from the OWASP API Security Top 10 (2023).'),
    long_description_content_type='text/x-rst',
    long_description=long_description,
    author='Konrad Hałas (MutPy), Carlos A. Delgado S. (SecMutPy)',
    maintainer='Carlos A. Delgado S.',
    license='Apache-2.0',
    # Upstream MutPy is kept as a separate entry so the lineage stays visible
    # to anyone inspecting the installed package.
    url='https://github.com/phd-thesis-cardel/SecMutPy',
    download_url='https://github.com/phd-thesis-cardel/SecMutPy',
    project_urls={
        'Upstream project': 'https://github.com/mutpy/mutpy',
        'Source': 'https://github.com/phd-thesis-cardel/SecMutPy',
    },
    # mutpy.operators.security carries the OWASP API Security catalog. It was
    # missing here, so a non-editable ``pip install .`` produced a package with
    # no security operators at all; only the editable install used in CI and the
    # source-on-PYTHONPATH containers hid it.
    packages=['mutpy', 'mutpy.operators', 'mutpy.operators.security',
              'mutpy.test_runners'],
    package_data={'mutpy': ['templates/*.html']},
    scripts=['bin/mut.py'],
    install_requires=requirements,
    extras_require={
        'pytest': ["pytest>=3.0"]
    },
    test_suite='mutpy.test',
    classifiers=[
        'Programming Language :: Python :: 3.12',
        'Programming Language :: Python :: 3.13',
        'Programming Language :: Python :: 3.14',
        'Environment :: Console',
        'Intended Audience :: Developers',
        'Topic :: Software Development :: Testing',
        'License :: OSI Approved :: Apache Software License',
    ],
)
