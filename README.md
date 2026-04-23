# CIS5370 Final Project

## Semgrep script

Can be found at security-static-analysis.mjs. Run with

```node security-static-analysis.mjs```

Or for more detail:

```node security-static-analysis.mjs --full```

The script runs semgrep on the codebase, showing warnings and errors within the code, categorizing them by vulnerability type and CWE. Note that --full mode will take 15-20 minutes to run.

## Results

Results can be found at .artifacts/security. The report automatically generates results in this markdown format. Results were analyzed (i.e. in the paper) based on manual review of the architecture and referenced files themselves. The results are also listed in the paper.
