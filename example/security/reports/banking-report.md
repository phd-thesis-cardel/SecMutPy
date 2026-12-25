# Mutation Testing Report

- **Generated**: 2026-04-29T16:25:18.673501+00:00
- **Targets**: example.security.app
- **Tests**: example.security.tests.test_security
- **Tests run before mutation**: 17
- **Total duration**: 0.722 s

## Summary

| Metric | Value |
| --- | --- |
| Total mutants | 17 |
| Killed | 17 |
| Survived | 0 |
| Incompetent | 0 |
| Timeout | 0 |
| Mutation Score (MS) | 100.0 % |
| Weighted Mutation Score (WMS) | 100.0 % |
| OWASP Coverage Breadth (OCB) | 0.5 (5/10 categories) |

## Per-operator breakdown

| Operator | Severity | Total | Killed | Survived | Incompetent | Timeout | Kill rate | Mean time (s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| MO-API1-01 | High | 7 | 7 | 0 | 0 | 0 | 100.0 % | 0.0125 |
| MO-API2-01 | Critical | 4 | 4 | 0 | 0 | 0 | 100.0 % | 0.0121 |
| MO-API4-01 | Medium | 1 | 1 | 0 | 0 | 0 | 100.0 % | 0.0108 |
| MO-API5-01 | High | 1 | 1 | 0 | 0 | 0 | 100.0 % | 0.0124 |
| MO-API8-01 | High | 4 | 4 | 0 | 0 | 0 | 100.0 % | 0.0117 |

## Per-module breakdown

| Module | Total | Killed | Survived | Incompetent | Timeout | Kill rate |
| --- | --- | --- | --- | --- | --- | --- |
| example.security.app | 17 | 17 | 0 | 0 | 0 | 100.0 % |

## Per-OWASP-category breakdown

| Category | Operators | Total | Killed | Incompetent | Kill rate |
| --- | --- | --- | --- | --- | --- |
| API1 | MO-API1-01 | 7 | 7 | 0 | 100.0 % |
| API2 | MO-API2-01 | 4 | 4 | 0 | 100.0 % |
| API4 | MO-API4-01 | 1 | 1 | 0 | 100.0 % |
| API5 | MO-API5-01 | 1 | 1 | 0 | 100.0 % |
| API8 | MO-API8-01 | 4 | 4 | 0 | 100.0 % |

## Surviving mutants

_None — every competent mutant was killed._

## Test effectiveness

| Test | Mutants killed |
| --- | --- |
| test_admin_without_token (example.security.tests.test_security.BrokenAuthenticationTest.test_admin_without_token) | 17 |

## Cost

| Metric | Value |
| --- | --- |
| Total duration (s) | 0.722 |
| Mean time per mutant (s) | 0.0121 |
| Median time per mutant (s) | 0.0122 |
| Max time per mutant (s) | 0.0134 |

