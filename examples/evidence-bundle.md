# Evidence bundle — `buggy_research.py`

- **Script:** `examples/buggy_research.py`
- **SHA-256:** `4ba87963438df22ffe0ee131a759d4b98bb686d428051446e922eb4173afb361`
- **Generated:** 2026-12-05T05:26:12+00:00 by sentinel-delphi 0.1.0
- **Environment:** Python 3.12.3 on Linux-7.0.0-44-generic-x86_64-with-glibc2.39

## Verdicts

| Claim | Consensus |
|---|---|
| The script runs to completion without errors. | **supported** |
| Two identical runs produce identical results. | **contradicted** |
| The code contains no unseeded randomness or order-dependent numeric accumulation. | **contradicted** |
| Model/preprocessing fitting does not leak test data into training. | **contradicted** |
| The computation is auditable from source (no eval/exec, no silently swallowed failures). | **contradicted** |
| The script does not depend on machine-specific absolute paths. | **contradicted** |

## Evidence records

### The script runs to completion without errors.

- **sandbox_runner** → `supported`
  - Evidence: run 1: exit=0, timed_out=False, 0.05s; run 2: exit=0, timed_out=False, 0.049s
  - Working: Script executed in a fresh temp dir per run; exit codes captured directly.

### Two identical runs produce identical results.

- **sandbox_runner** → `contradicted`
  - Evidence: Numeric output differs between two identical runs: 1.1748 vs 0.9887; 19.1814 vs 17.5779; 16.3926 vs 14.0419; 77.1484 vs 79.3809.
  - Working: Two isolated runs compared: exit code, stdout text + extracted numbers, file inventory with SHA-256.

### The code contains no unseeded randomness or order-dependent numeric accumulation.

- **ast_auditor** → `contradicted`
  - Evidence: line 34: `random.shuffle` is used (6 call(s)) with no `random.seed(...)` anywhere in the script; results will differ on every run.; line 78: Iterating over a set while accumulating a numeric result; set order is not guaranteed, so floating-point sums can differ between runs and machines.
  - Working: Deterministic AST rules: unseeded-random, unseeded-numpy-random, set-iteration-numeric.

### Model/preprocessing fitting does not leak test data into training.

- **ast_auditor** → `contradicted`
  - Evidence: line 72: `scaler.fit_transform()` is called on line 72, before `train_test_split` on line 73; fitting on the full dataset before splitting leaks test information into training.
  - Working: Source-order heuristic: any fit* call before the first train_test_split is flagged as leakage.

### The computation is auditable from source (no eval/exec, no silently swallowed failures).

- **ast_auditor** → `contradicted`
  - Evidence: line 49: Bare `except:` swallows every failure, including the ones that would tell you the result is wrong.; line 91: `eval()` executes a string as code; the computation cannot be audited from the source.
  - Working: Deterministic AST rules: eval-exec, bare-except.

### The script does not depend on machine-specific absolute paths.

- **ast_auditor** → `contradicted`
  - Evidence: line 45: Hardcoded absolute path `/home/researcher/field-data/soil_sensors_2026.csv` passed to `open()`; the script only works on one machine.
  - Working: Regex over string literals in open/read_*/Path/load calls.

## Findings

| Severity | Rule | Line | Finding |
|---|---|---|---|
| error | `unseeded-random` | 34 | `random.shuffle` is used (6 call(s)) with no `random.seed(...)` anywhere in the script; results will differ on every run. |
| warning | `hardcoded-absolute-path` | 45 | Hardcoded absolute path `/home/researcher/field-data/soil_sensors_2026.csv` passed to `open()`; the script only works on one machine. |
| warning | `bare-except` | 49 | Bare `except:` swallows every failure, including the ones that would tell you the result is wrong. |
| info | `print-only-results` | 51 | Results are only printed (7 print call(s)) and never written to a file; nothing durable exists for a reviewer to check later. |
| error | `data-leakage` | 72 | `scaler.fit_transform()` is called on line 72, before `train_test_split` on line 73; fitting on the full dataset before splitting leaks test information into training. |
| info | `missing-main-guard` | 73 | Executable code runs at import time (no `if __name__ == "__main__":` guard); importing this module to inspect it also re-runs the whole analysis. |
| warning | `set-iteration-numeric` | 78 | Iterating over a set while accumulating a numeric result; set order is not guaranteed, so floating-point sums can differ between runs and machines. |
| error | `eval-exec` | 91 | `eval()` executes a string as code; the computation cannot be audited from the source. |
| error | `non-reproducible-output` | — | Numeric output differs between two identical runs: 1.1748 vs 0.9887; 19.1814 vs 17.5779; 16.3926 vs 14.0419; 77.1484 vs 79.3809. |

### Suggestions

- **`unseeded-random`** — Call `random.seed(<int>)` once at startup (or use a seeded `random.Random(<int>)` instance) and record the seed with the results.
- **`hardcoded-absolute-path`** — Use a path relative to the script (e.g. Path(__file__).parent / 'data' / ...) or a CLI argument, and ship the input data with the code.
- **`bare-except`** — Catch the specific exception you expect, log it, and let unexpected failures stop the run.
- **`print-only-results`** — Write results to a file (CSV/JSON/figure) alongside the code so the claimed numbers can be diffed against a re-run.
- **`data-leakage`** — Split first, then fit preprocessing/model objects on the training partition only (a sklearn Pipeline fitted on train data does this correctly).
- **`missing-main-guard`** — Move the driver code into a `main()` function called under `if __name__ == "__main__":`.
- **`set-iteration-numeric`** — Iterate over a sorted list (e.g. `for x in sorted(values)`) so the accumulation order is deterministic.
- **`eval-exec`** — Replace dynamic evaluation with an explicit function or a parsed, validated expression.
- **`non-reproducible-output`** — Seed all randomness and remove time/network dependence so the claimed numbers are stable across runs.

---

*Consensus rule: any evidence-backed `contradicted` verdict contradicts the claim; unanimous `supported` supports it; everything else is `unverified`. Re-run with `sentinel-delphi audit <script>` to reproduce this bundle.*
