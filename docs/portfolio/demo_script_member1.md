# Demo video: analysis segment (about 40 s of the 2-3 minute video)

Prepare: the backend and frontend running; NodeGoat (https://github.com/OWASP/NodeGoat) as the repo to upload.

| Time | On screen | Say |
|---|---|---|
| 0:00 | Submit the NodeGoat URL in the UI | "I give it a real, deliberately vulnerable app." |
| 0:07 | Progress bar: Reading, Scanning, Tracing data flow | "The engine parses Python and JavaScript, builds call graphs, and traces data flow." |
| 0:15 | Findings list sorted by severity | "Three critical code-injection findings. Each shows where the data came from." |
| 0:22 | Open one finding: evidence and taint path | "Evidence is the path from the request to the dangerous call, not just a pattern match." |
| 0:30 | Terminal: `python -m analysis_engine.figures <folder> --out figures`; open the taint-path PDF | "The same path as a figure for the paper." |
| 0:38 | Terminal: `python -m analysis_engine.reproduce` ending in PASS | "One command re-creates every number we report." |

Fallback if the UI is not ready: terminal only, `python -m analysis_engine.pipeline https://github.com/OWASP/NodeGoat --out analysis_nodegoat`.
