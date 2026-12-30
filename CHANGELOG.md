# Changes

What each release changes for whoever runs symbolon. `release.yml` publishes a version's section as its release notes, and releases nothing without one that says what may **run beside** it and whether
**going back** is possible. A release candidate has the section of its version.

## v0.7.0

**Runs beside:** 0.6.1 and 0.7.0-rc.2, on one database during a swap and as another server. Older versions go through 0.6.1 first: 0.7 refuses a database from before 0.6, and leaves it as it is.

**Going back:** possible, to 0.6.1 and with the same database, until a machine's account first says where it calls from or which servers its secrets are for. 0.6.1 can't read such an account. `symbolon check` says whether there is one.
Going back to 0.7.0-rc.2 is always possible. Neither of the two knows the new setting `[trail]`, and 0.6.1 knows neither `backchannel_logout_uri` nor `[beta]`, so take those out of the configuration first. Devices and their names don't stand in the way: 0.6.1 leaves them as they are.
The audit trail doesn't either: it goes on once this version is back, and says that an older one ran. Meanwhile the other servers say `peer_silent`.

[The guide](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#swapping-versions) has the steps for both, in any order of servers. Nobody signs in again, no setting changes, and no new `baseline` is needed.

### New since 0.7.0-rc.2

- **An audit trail shows what someone did with a stolen passkey or device.** Each server keeps [what happened at it](https://github.com/justin13888/symbolon/blob/master/docs/trail.md) for a year, with the account, session, device, passkey, app and
  address, and nothing that lets anyone in. People see their own history in the portal, and admins everyone's. `symbolon audit` prints it, and says if an entry was changed or removed, also in a copy. It takes up to about 400 MB, which is a year of about 20 people, so make sure there's
  room, and alert on `trail_full`, `trail_failed` and [fast growth](https://github.com/justin13888/symbolon/blob/master/docs/trail.md#what-a-flood-can-hide). **It holds addresses and what people did,** so whoever tells them what's kept should say so.
  In [an exercise](https://github.com/justin13888/symbolon/blob/master/docs/exercise.md), investigators of our own, so no outside review, who had only the trails, the apps' logs and the alarms, found nearly all that an attacker did. The page says what they couldn't tell, and how to repeat it.
- **The audit trail survives a server that's taken over.** Servers tell each other how far their trails go, signed and without a word about people, and [notice](https://github.com/justin13888/symbolon/blob/master/docs/trail.md#between-servers) if one is written again,
  shortened or falls silent: alert on `peer_trail_changed` and `peer_silent`. The servers in the new setting `send_to` of `[trail]` also keep a copy of each entry, which takes up to about 500 MB there for each server that sends, and which `symbolon audit --server` reads.
  It's empty by default. Name none that you wouldn't show what people do. The command also shows what a server signed before its trail changed. A trail also has the changes, blocks and removals that its server learned from others.
- **The log line `session_ended` of a portal session that was idle has `reason=idle`,** in place of `by=idle`. Change what looks for that in your logs.

### Flaws fixed

- **A hostile server, or anyone who reached `:9443`, could keep servers from telling each other of a block,** by holding every connection. Each server now has places of its own.
- **A hostile server could keep a session on another one from being ended,** by listing it as its own: "End" in the portal then asked only the hostile server. It now asks the one that the row names. A portal page that's still open from
  before the upgrade must be reloaded for that. Blocking someone was never affected.
- **Any app could use up another app's code,** or end that app's access with a used one. It couldn't get anything with either.
- **`symbolon approve` hid some changes.** A baseline now asks about every difference in a passkey, old and new have a line each, and letters that pass for others are escaped in emails and IDs. What a hostile portal
  sends can no longer keep it busy for minutes.
- **Blocking an admin left the changes they had asked for waiting.** Those now go too.
- **A new passkey's attestation is never read,** which takes away seven formats that anyone with a link could send. Only EdDSA, ES256 and RS256 are offered. Every existing passkey works.
- **Adding a row to an account's form asked for a field elsewhere,** and Enter in that form could add or remove a row instead of saving. A new row can now be typed in at once, and Enter saves.
- **On a slow connection, "Use your passkey" could ask the browser too late.** Safari may then not offer its own passkeys. The button now says that it's loading until a click on it can go straight to the browser, and nothing else on a page
  waits for that. If the server doesn't answer within 10 seconds, the next click tries again and says so. On a page that was in view for more than four minutes, the first click may only get the button ready, and the page says to press again.
  Once the portal has signed out, its page stays signed out, however late an answer comes.

### New

- **An app can end its own session when someone is blocked or signs out.** Give it a `backchannel_logout_uri`, and symbolon [tells it within seconds](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#apps-with-sessions-of-their-own), and
  again for three days if it's down. Alert on the event `logout_missed`.
- **The portal groups sign-ins by device,** says which one is new, and ends all of them there at once. People can name their devices, for themselves alone. The event `signed_in` has `device` and `new_device`, and the portal shows where a
  sign-in came from. Nothing is joined by a guess, so [some browsers count more than once](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#devices), and after the upgrade every one is new at first.
- **Beta: the portal can show one browser as one device at every server,** by a client certificate that the proxy names in a header, or once its owner joins the two with a passkey at both. It's off unless
  [`[beta]` is configured](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#one-device-at-several-servers-beta), only shows things, and may change in any release. The event `device_joined` says who said yes to what, and `app_opened` has the `device`, with it and without.
- **ID tokens have a `sid`** that names the sign-in, another one for each app. [An app that logs it](https://github.com/justin13888/symbolon/blob/master/README.md#what-an-app-should-log) leaves a trail to the person and the passkey.
- **A machine can have a key in place of its secret,** and then gets only tokens that are bound to one, which a thief can't use. No server learns anything that works at another, so one account does for all. That takes 0.7 on every server and for
  `symbolon approve`, and an app that checks proofs. [How a machine asks](https://github.com/justin13888/symbolon/blob/master/README.md#machines), and [how to change one over](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#machines-from-07-on).
  Secrets stay for machines that can't: a new or changed account with them must say `legacy_without_dpop = true`, and each start names those machines.
- **A stolen secret of a machine's is worth less.** Machines that work today go on as they are, and are named at the start and by `symbolon check` until [their accounts are changed](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#machines-from-07-on).
  - A secret names the servers it works at, so one that's taken over can't use it at the others.
  - An account says where its machine calls from: addresses and networks, or `anywhere`. A new or changed one must say both, once every server has 0.7.
  - A new secret ends within 400 days, and starts with `symbolon_secret_`, [for scanners](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#finding-leaked-secrets).
  - The portal, a new gauge and the events say which secret was used, and when. `machine_refused` says why, and `machine_unknown` counts attempts that name no machine, which were part of it.
  - A machine can revoke its token, and `/oauth/introspect` says `"machine": true`.
- **A machine has at most 100 tokens at once** that haven't expired. `machine_tokens` changes that.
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
- **The sign-in page shows what the app learns** about whoever continues, such as their email and groups, and what other apps learn through it (`audience`), each time it's shown. It says so if the app and those others also hear of changes later (`offline_access`).
  Continuing takes no more clicks than before.
- **An app that signs someone in without a page (`prompt=none`) gets no more than pages have shown them.** One of their sign-ins in that browser must already have opened the app for every scope that it asks for, such as `email`. Otherwise it gets
  `login_required`, and its usual sign-in then shows the page. Before, it got everything. The app hears only of the person that it names (`id_token_hint`), or else of the one whose sign-in there is the newest that opened it and hasn't ended,
  even if it has revoked its token since. The newest five of their sign-ins that opened it count, also those from 0.6.1, unless the app revoked their tokens before the upgrade.
  While that newest sign-in lasts, someone else who continues on the page with an older one doesn't take its place. The app hears of them without a page only if it names them, or once they open it with a new use of their passkey.
  Once the app has revoked all that it got from a sign-in, or lost it because a code or a replaced refresh token was used again, that sign-in still says whose turn it is, but can't answer.
  An app that always asks for more this way than on the page needs that page again once the sign-in that showed it has ended, has lost its tokens like that, or is no longer among those five. Asking for all of it at first avoids that, except when the tokens are lost.
- **An app keeps its access from the newest 100 of the times that one sign-in opened it.** Once it has a token from more, the next opening [ends the oldest](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#known-limits). Renewing doesn't
  count, and openings that the app has no token from never end one that it has. The newest 100 of those stay too. What a page showed only at one that ended no longer counts for `prompt=none`. A scope that a request names twice counts once.
- **Every redirect on the public hosts is a 303,** as FAPI 2.0 and RFC 9700 advise, and no longer a 302. Browsers do the same with both. A script that compares the number needs the new one.
- **Releases** need an approval, and an image is signed only if a second build gives the same binary. Their notes say how many lines there are to audit.
- **The OpenID Foundation's test suite** ran on this version, and anyone can [repeat that with one command](https://github.com/justin13888/symbolon/blob/master/docs/conformance.md#running-it).
- **[What symbolon promises](https://github.com/justin13888/symbolon/blob/master/docs/goals.md)** is written down, with what each promise leaves out and the tests that try to break it.
  [The standards](https://github.com/justin13888/symbolon/blob/master/docs/standards.md) now include WebAuthn, NIST's levels, the OpenSSF Baseline and signing out from an app, and what waits or was decided against.

### May need a change

An app that strays from the standards in one of two small ways is now refused, one that asks for more without a page than with one gets `login_required`, and a `dpop_jkt` in another case, once ignored, now binds the code to that key.
[The table](https://github.com/justin13888/symbolon/blob/master/docs/deployment.md#from-06-to-07) has them all.

A machine that asks for more than 100 tokens within ten minutes needs a higher `machine_tokens`, or keeps each until it ends. `symbolon keygen secret --days` takes at most 400. If a machine's secrets are all for other servers,
`symbolon_machine_secret_expires_timestamp_seconds` isn't there for it.
