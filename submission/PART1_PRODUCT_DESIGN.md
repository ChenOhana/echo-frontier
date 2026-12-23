# Echo Frontier: product design

**AI suspects, a person confirms.** No patch ships until a researcher has reproduced the bug. This is slower, but one false alarm shipped to customers costs more trust than a late fix.

## 1. Pipeline

| Stage | AI | Human | Moves on when |
|---|---|---|---|
| **Pick** | – | PM sets the ranking rules | Customers run it |
| **Find** | Flags a suspected bug, quotes the code | – | Quoted code is really in the package |
| **Challenge** | A second model tries to disprove it | Researcher samples the rejected ones | Not disproved, and not a known CVE |
| **Confirm** | Drafts a test that triggers the bug | Researcher reproduces it in a sandbox | Reproduced, and severity is set |
| **Patch** | Drafts the smallest fix | Engineer reviews every line | Bug is gone, tests pass, API unchanged |
| **Ship and notify** | Drafts the maintainer report | Security lead approves it and the advisory | Maintainer told, first customers stable |
| **Roll out** | – | Support can roll it back | Customers run the patch |

- The maintainer is told privately on ship day. Details go public with their fix, or after 90 days.

## 2. Prioritization

- **Rank by:** how many customers run it, and how directly it handles untrusted input.
- **Scan first:**
  - Archive extractors and file parsers: path traversal.
  - Serializers and template engines: unsafe deserialization, code injection.
  - Shell and HTTP wrappers: command injection, server-side request forgery.
  - Login and token libraries: authentication bypass.
- **Versions:** the ones customers run in production, then each new release.
- **Skip:** test and build tools, low-impact bugs such as slow regex and, for now, big frameworks. We will miss bugs in frameworks, but they already get the most outside attention.

## 3. Metrics

- **Finding precision:** share of bugs sent to researchers that are real. Researcher time is the bottleneck. *If bad:* raise the bar for the weakest vulnerability family, or pause it.
- **Zero-day lead:** share of new CVEs reported by others, in packages we scanned, that we already had. This is our promise. *If bad:* study the misses, then fix prompts or package choice.
- **Time to protection:** days from confirming a bug until customers run the patch. Rolled-back patches don't count: they protect nobody. *If bad:* speed up the slower step, review or adoption.

## 4. What the customer sees

- **In:** affected and patched versions, vulnerability family, severity, who is affected, a workaround.
- **Out:** file, function, code, how to trigger it, and anything an AI wrote.
- **Why:** customers learn how urgent it is, and attackers get no map. Secrecy only buys time.
