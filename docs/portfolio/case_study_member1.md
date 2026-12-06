# Case study: a deterministic security-analysis engine for an AI code auditor

**Project:** AI-Powered Code Refactoring and Security Compliance Auditor (4-person team, 10 weeks)
**My role:** analysis engine and baselines: parsing, call graphs, taint analysis, context packaging, and the Semgrep/Bandit baseline
**Stack:** Python, Tree-Sitter, networkx, pydantic, YAML rules, pytest; Bandit and Semgrep for comparison

## The problem
An LLM that audits code is only as good as what it is shown, and a plain static analyser either floods the reader with pattern
matches or misses flows that cross functions and files. The team's research question was whether structural context (syntax
trees, call graphs, data flow) improves LLM-based vulnerability detection. My job was the deterministic half: produce
trustworthy findings with evidence, and compact, structured context for the model, for Python and JavaScript.

## What I built
- **Parser and graphs:** Tree-Sitter extraction of functions, classes, imports and call sites; a cross-file call graph with import
  resolution (aliases, re-exports, inheritance, constructors); a module dependency graph with cycle detection.
- **Taint engine:** sources, sinks and sanitizers declared in YAML for six CWEs (SQL injection, command injection, path traversal,
  deserialization, code injection, hardcoded credentials). Function summaries are applied at call sites and iterated to a fixed
  point, so flows are followed across functions and files. Each finding carries its full source-to-sink path.
- **Three levels of evidence, kept apart:** proven flows, weaker pattern matches, and entry-point hints, so they can be scored separately.
- **Context packages:** the target function, its callers and callees, imports and taint path, trimmed to a hard token budget.
- **Integration:** one call per backend job with staged progress, safe to run from several threads; an incremental session that
  re-analyses only a changed file and its dependants (used to check whether a patch removes a finding).
- **Evaluation tooling:** a pinned, reproducible Bandit + Semgrep baseline; C2/C3 ablation inputs; a labelled development set; a
  one-command script that re-creates the reported numbers.

## Results (measured)
| | Result |
|---|---|
| Scale | Django, 560,000 lines in 3,050 files: 12 s to load, 38 s to analyse, about 540 MB (after optimisation: 2.6x faster, 3x less memory) |
| End to end on a real library | `click` (91 files, 30,484 lines) in 2.7 s (median of 6 runs, Windows laptop): about 0.09 s per 1,000 lines, comparable to Bandit and about 10x faster than Semgrep's scanning (Semgrep also spends 55 s loading its rules) |
| Incremental update | about 2.5 s to re-analyse one changed file on Django |
| Known vulnerable apps | found all 3 `eval` injections in NodeGoat, 4 vulnerabilities in DVNA and 2 in Vulnerable-Flask-App; 0 proven flows reported in the mature library `click` |
| Development set (68 hand-written cases) | F1 0.96, against Semgrep 0.77 and Bandit 0.48. A development set written by the analyser's author, so it favours the analyser: I report it as such |
| Engineering | about 160 tests, 91% line coverage, type-checked, reproducible from a clean clone |

## What running it on real code taught me
- A first version looked excellent on my own tests and was noisy on Django: hundreds of "hardcoded secret" hits in test files, and
  library methods flagged as "uncalled entry points". Measuring on a large real repo, then fixing the causes, cut Django to 14 meaningful findings.
- Pattern matching and data-flow analysis answer different questions. I added a lower-confidence tier for dangerous calls I
  cannot prove are reachable, because dropping them broke the backend's expectations and also hid real risk.
- Reproducibility is a feature: one install broke Semgrep through a transitive dependency conflict, a Windows-only line-ending
  assumption broke a test, and Semgrep's rules cannot legally be redistributed. Each became a pinned version, a test or a download script.

## Honest limits
No type inference (calls through variables are not followed); branches are merged, so an allow-list check does not clear taint;
JavaScript functions defined by assignment are only partly extracted; sanitizer and sink lists are maintained by hand.

## Resume bullets
- Built a Python/JavaScript taint-analysis engine (Tree-Sitter, cross-file call graphs, YAML-defined rules) that analyses a
  560,000-line codebase in 38 s using about 540 MB; reduced analysis time 2.6x and memory 3x through profiling.
- Designed incremental re-analysis (about 2.5 s per changed file, verified equal to full re-analysis) used to validate LLM-generated patches.
- Delivered a reproducible Bandit/Semgrep baseline with pinned rules and normalised output, and a one-command script that regenerates the paper's numbers.
- Wrote about 160 tests (91% coverage); found and fixed false positives by running the analyser on Django, NodeGoat and DVNA.

## Interview talking points
How a function summary works; why sanitizers are per CWE; why proven flows and pattern matches are reported separately;
what the dev-set result does and does not show; how incremental update stays correct; one bug you found by running on real code.
