# Security policy

## Supported versions

None. AtenIA OS is pre-alpha and has no release. Nothing it contains is fit for
real data, and no part of its security model is implemented or tested yet. The
design is in [docs/architecture/OVERVIEW.md](docs/architecture/OVERVIEW.md),
section 7.

When releases exist, this section will list which ones receive security fixes.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security
problem.** Report it privately so it can be fixed before it is disclosed.

Reports go through GitHub's private vulnerability reporting:

1. Open the repository's **Security** tab.
2. Choose **Report a vulnerability**.
3. Fill in the form. Only you and the maintainers can see the report.

GitHub's instructions are at
<https://docs.github.com/en/code-security/security-advisories/guidance-on-reporting-and-writing-information-about-vulnerabilities/privately-reporting-a-security-vulnerability>.

While the repository is private, GitHub does not offer private vulnerability
reporting for it, so the button is not there yet. The maintainers will enable
it before the repository is made public. Until then, if you have access to the
repository and find a security problem, tell a maintainer listed in
[MAINTAINERS](MAINTAINERS) directly and privately, and do not write it in an
issue or pull request.

## What to include

- The component and the commit, package version or ISO build you tested.
- What an attacker can do, and what they need first (local user, crafted web
  page or document, malicious tool, network position).
- Steps to reproduce, ideally a minimal test or script.
- Whether you believe the problem is already public.

Remove personal data and secrets (yours or anyone's) from logs and screenshots
before you attach them.

## What is in scope

- Everything in this repository: services, tools, the installer, packaging, the
  ISO profile, build and CI scripts, and the documentation of the security
  model.
- Any way to make an agent act outside its task's grant, skip a required
  decision, read or send data it was not granted, or escape a tool sandbox, once
  the component that should prevent it exists.

Problems in upstream software (Arch Linux packages, the Linux kernel, llama.cpp,
model weights) should be reported to that project. If AtenIA OS makes an
upstream problem worse, for example through its configuration, that part is in
scope here.

## What happens next

The project is maintained by one person for now, so responses are best effort
and no response time is guaranteed. The process is:

1. The report is acknowledged and the maintainers try to reproduce it.
2. A fix is developed privately, with a test that fails without it.
3. The fix is released and a security advisory is published, crediting the
   reporter unless they ask not to be named.

The default is coordinated disclosure: please give the maintainers up to 90 days
from your report before you publish details, unless you agree on a different
date with them.
