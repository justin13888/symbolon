# Changes

What each release changes for whoever runs symbolon. `release.yml` publishes a version's section as its release notes, and releases nothing without one that says what may **run beside** it and whether
**going back** is possible. A release candidate has the section of its version.

## v0.7.0

**Runs beside:** 0.6.1, on one database during a swap and as another server. Older versions go through 0.6.1 first: 0.7 refuses a database from before 0.6, and leaves it as it is.

**Going back:** possible, to 0.6.1, at any time and with the same database.

[The guide](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#swapping-versions) has the steps for both, in any order of servers. Nobody signs in again, no setting changes, and no new `baseline` is needed.

### Flaws fixed

- **A hostile server, or anyone who reached `:9443`, could keep servers from telling each other of a block,** by holding every connection. Each server now has places of its own.
- **Any app could use up another app's code,** or end that app's access with a used one. It couldn't get anything with either.
- **`symbolon approve` hid some changes.** A baseline now asks about every difference in a passkey, old and new have a line each, and letters that pass for others are escaped in emails and IDs. What a hostile portal
  sends can no longer keep it busy for minutes.
- **Blocking an admin left the changes they had asked for waiting.** Those now go too.
- **A new passkey's attestation is never read,** which takes away seven formats that anyone with a link could send. Only EdDSA, ES256 and RS256 are offered. Every existing passkey works.

### New

- **`symbolon check` tries an upgrade on a copy** of the database, and says yes or no. `serve` makes a snapshot before it changes the schema, and refuses a database that isn't its own or is too new.
- **`/readyz`** says whether to switch traffic to a server, and why not.
- **Servers and `symbolon approve` know each other's version,** and say which one to upgrade. A mismatch never stops anyone from signing in.
- **Signed lines of a later version are kept and passed over,** so 0.7 can run beside what comes next. An account keeps the fields that only such a version knows, unless a line that 0.7 can read says something else about it.
  [Use nothing new before the older version has stopped](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#versions-that-work-together).
- **Admins see each app's ID** first, then its name.
- **Less to audit:** what only 0.3 to 0.5 needed is gone, such as an old step of the schema that deleted every passkey and block. The guides for those versions are [those of 0.6.1](https://github.com/justin13888/symbolon/blob/v0.6.1/docs/deployment.md#from-05-to-06).
- **OpenID Connect is symbolon's own code now,** without `zitadel/oidc` and the 16 modules that only it needed. Apps get the same answers. What does differ:
  - A page that refuses a sign-in without sending anyone back to the app may word it differently.
  - The answer to a revocation, which is empty, no longer has a `Content-Type`.
  - A public app at `http://NAME.localhost`, which the configuration always accepted, can now sign in.
  - `symbolon_app_refusals_total` counts a few refusals of pushed requests as `invalid_request` instead of `other`, and a sign-in that failed because of this server the other way round.
- **Releases** need an approval, and an image is signed only if a second build gives the same binary. Their notes say how many lines there are to audit.
- **The OpenID Foundation's test suite** ran on this version, and anyone can [repeat that with one command](https://github.com/justin13888/symbolon/blob/master/docs/conformance.md#running-it).
- **[What symbolon promises](https://github.com/justin13888/symbolon/blob/master/docs/goals.md)** is written down, with what each promise leaves out and the tests that try to break it.
  [The standards](https://github.com/justin13888/symbolon/blob/master/docs/standards.md) now include WebAuthn, NIST's levels, the OpenSSF Baseline and signing out from an app, and what waits or was decided against.

### May need a change

An app that strays from the standards in one of two small ways is now refused, and a `dpop_jkt` in another case, once ignored, now binds the code to that key.
[The table](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#from-06-to-07) has all three.
