# Security policy

## Reporting a vulnerability

Report it privately through GitHub:
[Report a vulnerability](https://github.com/EpicQuest-Studios/headless-auth/security/advisories/new).
Please don't open a public issue, discussion or pull request for it.

Tell us which version you use, what an attacker could do, and how to reproduce it. Test
only against your own installation, never against somebody else's, and leave out real
people's data.

## Supported versions

Only the latest release gets security fixes. They are listed in the
[release notes](CHANGELOG.md).

## Checking a download

Releases are signed. [Checking where a download came from](docs/security.md#checking-where-a-download-came-from)
shows how to verify the image, the SDK package and the CLI.

## What counts

In scope is what this repository publishes: the server and its container image, the
browser SDK and login element, and the `headlessauthctl` CLI.

Not in scope:

- weaknesses of your own app, proxy, database or email provider,
- the values and the setup in the examples and the development Compose files, which
  production startup refuses,
- anything that needs the operator token, the server's secrets or access to its host.
