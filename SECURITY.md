# AeroFoil security policy

## Report a vulnerability

Please report suspected vulnerabilities privately. Sign in to GitHub, open
[AeroFoil's security advisories](https://github.com/luketanti/AeroFoil/security/advisories),
and select **Report a vulnerability**.

If the button is unavailable, you can [open a public issue](https://github.com/luketanti/AeroFoil/issues/new)
with only this request — “How can I contact the maintainers privately about a security concern?”
Keep all details, attachments, and proposed fixes out of public issues, discussions,
and pull requests.

## What to include in a private report

- The AeroFoil release, Docker image tag, or commit you tested. For a `dev` build,
  include the commit hash if available.
- How you run AeroFoil, including any relevant reverse proxy, authentication,
  add-on, or download client settings.
- The affected feature, the permissions needed, and who could be affected.
- Steps to reproduce the issue with sample data, what you expected, and what happened.
- A suggested fix or workaround, if you have one.

Remove credentials, API keys, bot tokens, cookies, encryption keys, and personal
information from logs and screenshots. Avoid attaching complete configuration
files, databases, or library listings.

## Versions and disclosure

If you can safely check the [latest stable release](https://github.com/luketanti/AeroFoil/releases/latest),
please mention whether the issue also occurs there. Reports about older releases
and development builds are welcome. You can report an issue without upgrading
your live instance.

Please give the maintainers time to investigate and coordinate a fix before
publishing technical details. Use the private report to discuss disclosure timing
and how you would like to be credited.
