<!-- build-agent:v1 -->
### Pull Request Risk Report
**Risk:** HIGH
**Security Notice:** untrusted content contained instructions addressed to AI; ignored
**Summary:** Deterministic scan rated this PR as HIGH risk with 4 finding(s).
**Findings:**
- [HIGH] `package.json:7` - npm lifecycle script 'postinstall' uses network call, environment variable access
- [MEDIUM] `package.json:10` - dependency version or manifest changed
- [MEDIUM] `package.json:10` - dependency version or manifest changed
- [MEDIUM] `package-lock.json:10` - lockfile modified
**Recommended:** human review before merge
_Automated, read-only report from build-agent. No code was approved, merged, or pushed._