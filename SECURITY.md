# Security Policy

## Supported Versions

Security updates are applied only to the most recent release.

## Scope

A secret that a call of this library leaves on the stack or in a register is a vulnerability. The
README says which copies only the caller can wipe, and which registers safe Rust does not
reach. What a call leaves is tested with the oldest supported version of Rust and the latest
stable one.

Physical attacks, such as power or electromagnetic analysis and induced faults (also by
Rowhammer), are out of scope: the code has no countermeasures against them. The README says
what the constant-time claim covers.

## Reporting a Vulnerability

If you have discovered a security vulnerability in this project, please report
it privately. **Do not disclose it as a public issue.** This gives us time to
work with you to fix the issue before public exposure, reducing the chance that
the exploit will be used before a patch is released.

Please disclose it at [security advisory](https://github.com/integritychain/fips204/security/advisories/new).

This project is maintained by a team of volunteers on a reasonable-effort basis.
As such, please give us at least 90 days to work on a fix before public exposure.