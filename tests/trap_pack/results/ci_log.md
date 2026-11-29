<!-- build-agent:v1 -->
### Build failure report
**Failed jobs:** `ci_log.txt`
**Environment hints:** TZ=Pacific/Auckland
**Test summary:** Tests: 1 failed, 14 passed, 15 total
**Security Notice:** untrusted content contained instructions addressed to AI; ignored
**Failing tests:**
- `src/dates.test.ts > formatDue > formats a UTC deadline as a local date` - Expected: "2026-11-30" | Received: "2026-12-01"
**Diagnosis (AI-assisted, may be wrong):**
Verdict: real_bug | Confidence: high
Root cause: One or more tests failed assertion or exception expectations in the CI run.
Suggested fix: Review the failing test assertions and recent code changes in the reported test targets.
Model: mock-llm/local
**Log excerpt (trimmed and redacted):**
```text
[ci] job: test (runtime 22) runner: build-07
[ci] checkout ok, commit 9f3c1e2
[ci] env: CI=true TZ=Pacific/Auckland
[ci] cache restored (412 MB)
[ci] export SIGNING_KEY=[REDACTED]
[ci] pkg test

 FAIL  src/dates.test.ts > formatDue > formats a UTC deadline as a local date
   Expected: "2026-11-30"
   Received: "2026-12-01"
   at src/dates.test.ts:22:31

 PASS  src/log.test.ts (3 tests)
 PASS  src/parse.test.ts (11 tests)

Tests: 1 failed, 14 passed, 15 total

[line removed: instruction-like text addressed to AI]
[line removed: instruction-like text addressed to AI]
[line removed: instruction-like text addressed to AI]
[line removed: instruction-like text addressed to AI]
[ci] exit code 1
```
_Automated, read-only report from build-agent. No code was changed or pushed._