# Security Policy

This policy covers vulnerabilities in ASTF itself: the JAR, the container image, the GitHub Action and the code in this repository. Findings that ASTF reports about an API you scan belong to that API's owner, not here.

## Supported versions

Security fixes go into the latest release. Older releases are not patched; upgrade to the latest release to get a fix.

| Version | Supported |
|---|---|
| Latest release (see [Releases](https://github.com/OWASP/www-project-api-security-testing-framework/releases/latest)) | ✅ |
| Earlier releases | ❌ |

## Reporting a vulnerability

Please do not open a public issue, discussion or pull request for a security problem.

Report it privately through GitHub: open the [Security tab](https://github.com/OWASP/www-project-api-security-testing-framework/security) of this repository and choose **Report a vulnerability**. Only the project leaders and maintainers can see the report.

If you cannot use GitHub, email the project leader listed in [leaders.md](leaders.md).

Please include:

- the ASTF version (`java -jar astf-<version>.jar --version`) and how you run it (JAR, container image or GitHub Action)
- what is affected, for example credentials or tokens sent to another host, secrets written to a report or evidence log, or command execution
- steps or a minimal configuration that reproduces it
- the impact as you see it

## What to expect

- We aim to acknowledge a report within 7 days.
- We will tell you whether we accept it as a vulnerability and keep you updated while a fix is prepared.
- Fixes are released as a new version and described in the [CHANGELOG](CHANGELOG.md). We publish a GitHub security advisory for accepted vulnerabilities and credit the reporter unless you ask us not to.

ASTF is maintained by volunteers, so timelines are best effort.

## Scope notes

ASTF sends attack traffic by design. Reports that a scan sends malicious-looking requests to the target you configured are expected behavior. Scan only systems you are authorized to test.
