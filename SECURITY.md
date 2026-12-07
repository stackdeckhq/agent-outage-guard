# Security

Report vulnerabilities privately in the [GitHub Security tab](https://github.com/stackdeckhq/agent-outage-guard/security). Select **Report a vulnerability** and include the version, how to reproduce the problem, and what you expected. We reply in the advisory.

## Hook safeguards

- The hook checks provider health only after a watched command fails.
- It fetches status feeds over HTTPS and accepts redirects only within the same domain.
- External incident titles stay out of agent context. Component names use a restricted character set and have a length limit.
- Cache directories use `0700`. Cache files and installer backups use `0600`.
- The hook keeps raw command text off disk and sends no telemetry.
