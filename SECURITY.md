# Security

## Report a vulnerability

**[Report it in private](https://github.com/justin13888/symbolon/security/advisories/new),** never as an issue, a pull request or a discussion. Only the maintainer and whoever they add can read it.

**Include a case that shows it:** a test, a script or exact steps that anyone can run against a server of their own, with the version or commit, and what an attacker gains. That goes for everyone, whoever or whatever
found it: a person, a scanner or an AI. A report without one is closed, and can come back with one.

Try things only on servers and accounts of your own. There's no bounty.

| A flaw | Not a flaw |
| --- | --- |
| Someone gets in, stays in after a block, or gets more than [the documentation](docs/deployment.md#who-is-trusted-with-what) says they can | What it says they can, a named [weaker choice](docs/deployment.md#principles) that someone turned on, or a [known limit](docs/deployment.md#known-limits) |
| A stranger stops a server with a few requests | A flood that [the proxy](docs/deployment.md#what-the-deployment-must-provide) should limit |
| An advisory for a dependency, with a way to reach it through symbolon | The advisory alone: a [daily scan](docs/deployment.md#updates-of-what-its-built-from) finds those |

## What happens then

1. **Within 3 days** you get a first answer: whether the case works here, or what's missing.
2. The fix is made in private, with a test that your case failed.
3. **The fix and the advisory come out together:** a release, and a [GitHub advisory](https://github.com/justin13888/symbolon/security/advisories) with a CVE, the versions it's in, what to do if you can't upgrade, and
   your name if you like.
4. **After 90 days** the advisory comes out even without a fix, or sooner if the flaw is already in use or public. You're free to publish then too.

To hear of advisories, choose Watch, Custom, Security alerts on the repository's page.

## Which versions get fixes

**Only the newest release.** [Upgrading to it from the minor version before, and going back, is supported](docs/deployment.md#versions-that-work-together), and each release's notes name the exceptions. A release candidate gets fixes only as the next one.
