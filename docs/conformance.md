# Conformance suite

The OpenID Foundation publishes a [test suite](https://gitlab.com/openid/conformance-suite) for its standards. `TestConformance` runs three
of its plans against symbolon. This isn't a certification.

## Last run

Suite v5.3.6 on 47f9971, 2026-12-27, the first without `zitadel/oidc`. The run before it, on 1e0f326 with that library, gave the same result for every module.

| Plan | Modules | Passed | Warnings | Skipped | For review | Failed |
| --- | --- | --- | --- | --- | --- | --- |
| `fapi2-security-profile-final-test-plan` | 53 | 46 | 1 | 3 | 3 | 0 |
| `oidcc-basic-certification-test-plan` | 35 | 21 | 6 | 4 | 4 | 0 |
| `oidcc-config-certification-test-plan` | 1 | 1 | 0 | 0 | 0 | 0 |

The first plan runs with `private_key_jwt`, DPoP and OpenID Connect, the second with discovery and apps that are set up beforehand.
[`conformance/results.txt`](../conformance/results.txt) has the result of each module.

- **Warnings:** the ID token holds the claims that the scopes allow, since some apps read only that. There's no `acr`, and no `claims`
  parameter.
- **Skipped:** the scopes `address` and `phone`, the `claims` parameter, request objects, RS256 for what apps sign, and mTLS.
- **For review:** the suite wants a person to look at a picture. The test uploads an empty one, and logs what the page said: 5 times it
  refused the request with a 400, and twice it asked for the passkey again.

## Running it

With only [mise](https://mise.jdx.dev) and podman, on Linux:

```sh
mise run conformance
```

- It builds the suite from a pinned commit, and starts it with MongoDB and the test in containers of their own. Nothing is installed on the machine, and its ports and `/etc/hosts` stay as they are.
- It takes about 10 minutes. Half of that is waiting for a pushed request to expire. The first run also builds the suite, which takes a few minutes more.
- `conformance/results.txt` then has a line for each module: its result, and the suite's checks that failed or warned. `git diff conformance/results.txt` compares it with the last run.
- `bin/conformance.md` has the table above, with the commit that last changed what's shipped.
- `MODULE=oidcc-server mise run conformance` runs one module, and saves nothing.

A module fails the run if the suite says it failed, or stops it. On GitHub, `gh workflow run conformance.yml` does the same, and shows the table and the comparison on the run's page.
