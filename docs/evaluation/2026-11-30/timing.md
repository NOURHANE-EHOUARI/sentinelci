# Pipeline timing (B8)

**One pass of the gate's steps on this machine: p50 13.4 s, p95 14.0 s over 20 runs.**

A pull request scans its head and then its base, as the baseline (`sentinel-scan.yml`), so its scans run twice, and the comment and the upload come on top. SPEC section 3 asks for a PR feedback time with p95 <= 10 min. Twice this pass's p95 is about 28.0 s: met on this machine.

Each run does the gate's steps in order on demo-shop: the five scans `make eval` runs, then `sentinel evaluate` on their findings. Machine: linux-x86_64, 4 CPUs, Python 3.13.18. This is not a CI measurement: a CI job also checks out the repository, and pays for tool downloads, the Grype database and artifact uploads, on another machine. Percentiles are nearest-rank, so each is one measured run: p95 is run 19 of 20, sorted from fastest to slowest. Run 1 took 14.5 s. It is the coldest (tool caches, the page cache of the Grype database), as a CI job always is, and it is counted in the table.

| Step | p50 (s) | p95 (s) | min (s) | max (s) |
|---|---|---|---|---|
| gitleaks | 1.1 | 1.2 | 1.0 | 1.2 |
| trivy | 3.0 | 3.2 | 2.9 | 3.3 |
| zizmor | 0.4 | 0.4 | 0.4 | 0.5 |
| opengrep | 2.9 | 3.1 | 2.8 | 3.2 |
| grype | 5.4 | 5.8 | 5.3 | 6.4 |
| evaluate | 0.4 | 0.4 | 0.4 | 0.5 |
| **total** | 13.4 | 14.0 | 12.9 | 14.5 |

Tools: gitleaks 8.30.1, grype 0.121.0, opengrep 1.33.1, trivy 0.76.1, zizmor 1.32.0.
