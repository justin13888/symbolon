# Deployment

What symbolon assumes, what it needs from where it runs, and what each failure costs.

## Principles

1. **Strict by default.** Each weaker option has its own named setting. `symbolon check` prints a warning for each one in
   use, and the server logs them when it starts.
2. **Nothing half-configured runs.** An unknown setting, a missing key or a malformed hash stops the server from starting.
3. **Apps and keys change only by a deploy, accounts only by signed lines.** The portal can add and remove passkeys, end
   sessions and block people. It can't create an account, change one or unblock one without a line.
4. **Secrets are stored as hashes,** so reading the configuration or the database lets nobody in. Only the key files are
   secret.

| Weaker choice | Set on | What it costs |
| --- | --- | --- |
| `secret_sha256`, in place of `keys` | one app | Whoever reads the secret at the app, or on its way, can act as the app |
| `legacy_without_par` | one app | The browser carries the request, so whoever controls it can read and change it |
| `legacy_without_dpop` | one app | A stolen access token works for whoever has it, for up to 10 minutes. At a public app, so does a stolen refresh token, until it's used twice |
| `id_token_algorithm = "RS256"` | one app | ID tokens are signed as OpenID Connect has always done, not as FAPI 2.0 asks. RSA keys and signatures are easier to get wrong |
| `legacy_without_pkce` | one app | A stolen code can be slipped into someone else's sign-in at that app. A `plain` challenge is refused even so |
| `public` | one app | Any program on a person's device can claim to be the app. The person still has to press Continue, every time |
| `allow_long_session`, for over 24h | one app, or all | A stolen session lasts as long |

An app with `keys` gets every protection unless it says otherwise. One without must say `true` or `false` for each `legacy_` setting but
the last, so that nobody finds out later what it goes without. [`standards.md`](standards.md) lists what all this adds up to.

**What a stolen proof is worth.** An app proves its key with a small signed text for each request (DPoP). Each works once, for one address,
and with one access token. If someone takes one before it arrives, they can use it once, for 60 seconds after it was signed, or 90
if the app's clock is 30 seconds fast. symbolon has no nonces, which would shorten that. Used proofs are in the database, so a
restart or a swap forgets none. Each server has its own, and takes none made for another.

The portal signs out after 15 minutes without use. The server and the page each do so without the other. It ends only the portal's
session: the sign-in for apps lasts as configured.

### When something fails

| What fails | What happens |
| --- | --- |
| The database | Sign-ins, renewals and token checks fail. Apps get a server error, not "this session has ended" |
| A flood of sign-ins | A few wait, and the rest get an error at once |
| The whole server | Apps keep the sessions they have until they next renew. Nobody new gets in |
| The replica, or the way to it | The portal works as before. Changes wait |
| The portal, or the way to the replica | The replica works from its last copy. Someone blocked since then still gets in there. With `max_staleness`, it refuses sign-ins, machines and renewals once its copy is older than that |
| What answers for the replica can't prove it | The portal sends nothing |

A replica takes no copy older than its last. If it took one while a clock was ahead, it refuses all later ones until that
time has passed, and with `max_staleness` it also refuses sign-ins. Correct the clock and wait, or start the replica with an empty
database: the next copy fills it, and people sign in there again.

`max_staleness` is off by default, since it turns a long portal outage into an outage of the replica. Without it, alert on
the copy's age.

## Who is trusted with what

| What an attacker gets | What they can do |
| --- | --- |
| **The line key** | Become anyone, through the portal. Keep it off every server |
| **The portal's host** | Become anyone at every app of both servers: it signs tokens for its own, and copies for the replica |
| **The replica's host** | Become anyone at the replica's apps, not at the portal's. They also see any machine secret that's sent there, so give a machine one account per server |
| **A signing key** | Make ID tokens for that server's apps, until it's replaced and the apps have fetched the new keys |
| **The proxy** | Use what passes through while they have it: cookies, codes, secrets. Not the keys |
| **The domain or its DNS** | Get a certificate and be the proxy. A passkey used there can be passed on to the real server |
| **Another name under `rp_id`** | No sign-in: only the server's own pages are accepted. It can get a browser to drop passkeys |
| **A copy of the database** | Read names, emails, groups, attributes and who was signed in. Nothing in it signs anyone in: cookies, codes, tokens and secrets are hashed, and session and request IDs work only with the browser's cookie |
| **A way to write the database** | Become anyone at that server's apps, and from the portal's, at the replica's too |
| **An app's key or secret** | Act as the app: use a code or refresh token stolen from it, and check machine tokens for it. It signs nobody in |
| **A machine's secret** | Be that machine, at both servers, until the secret ends |
| **This repository or GitHub's builds** | Everything. Deploy by digest, and read what you deploy |

## What the deployment must provide

- **A TLS proxy** that keeps the `Host` header. Use a hybrid post-quantum key exchange there: symbolon has no TLS of its own
  on this port.
- **A limit on requests per address**, also on any path that apps take around the proxy to `/oauth/token`. symbolon doesn't
  count attempts: secrets have 256 bits and passkeys can't be guessed, so a limit is about load.
- **An honest `X-Forwarded-For`.** Security events log the client's address. List the proxy in `trusted_proxies`, or the
  events show the proxy's. From a listed peer, the last address that isn't listed counts, so the proxy must add the one it
  sees at the end or replace the header. Never list a range that others can connect from.
- **Private ports.** The internal port (`:9090`) has no sign-in: only the monitor may reach it. Only the portal may reach the
  replica's `:9443`.
- **Random secrets.** `symbolon keygen secret` makes one. Its hash is a plain SHA-256, which is safe only for a random secret
  of 32 bytes or more.
- **Correct clocks, also at apps.** What an app signs is refused if it's more than 30 seconds ahead, or a proof if it's over a minute old. A line signed more than 5 seconds ahead of the portal's clock is refused, and so is a copy more than 2 minutes
  off the replica's. Lines count in the order they were signed, so a block made while the portal's clock was ahead holds lines
  off until then.
- **A local disk.** SQLite isn't safe on a network file system. One server uses one file, except during a swap.
- **Backups** of the database and the key files. Copy the database with a file system snapshot or SQLite's own backup, not
  file by file: the newest changes are in the `-wal` file beside it.

### After restoring a backup

A restored database brings back who could get in at that time: sessions that had ended, tokens that were used up, and
passkeys and accounts that were removed. Before anyone can reach it:

1. Stop the server, put the backup back, remove any `-wal` and `-shm` file that isn't the backup's own, and run
   `symbolon end-sessions --config FILE`. It ends every session and token on this server, so everyone signs in again.
2. Start it where only you can reach it. Repeat every block, `remove-account`, `start-over` and `set-account` since, and
   remove each passkey that was removed since. A person can do that only themselves, so use `start-over` if the passkey was
   stolen.
3. Wait until the lines signed since the backup have expired, at most 30 minutes: the server has forgotten which were used, and which of the apps' proofs.

A restored portal sends its accounts to the replica as soon as it starts, so stop the replica until step 2 is done. If it's the replica that was restored, do step 1 and wait for a
copy, which brings the rest up to date.

## Swapping versions

Two versions may share the database on one machine for the length of a swap:

1. Start the new one beside the old, and wait until its `/healthz` answers 200.
2. Point the proxy at it.
3. Stop the old one with SIGTERM. It answers for 5 more seconds, then has 10 to finish, so allow it 20.

**In containers, give both the same user ID and the same SELinux level.** By default each container gets a random level, and
a volume that's relabelled for the new one locks the old one out of the database while it still serves. `/healthz` then
answers 503, and the log says why. With Podman or Docker, set `--security-opt label=level:s0:c1,c2` on both, with a pair
of categories nothing else uses.

**To roll back,** start the older version with its own configuration: each refuses settings it doesn't know. A new version only
ever adds to the database, so an older one can use it.

**Check the new configuration before you swap,** above all where the old server stops first: one that's refused means no sign-ins until you
roll back. Run this with the new version's binary or image. It exits with an error for anything the server would refuse, but doesn't need the
key files, and prints which kinds of signing key the apps need:

```sh
symbolon check --without-keys --config FILE
```

| Upgrade | What people notice |
| --- | --- |
| 0.4 to 0.5 | Access tokens from the other version don't work, so an app may need to renew, and a sign-in during the swap may need a second try. Everyone stays signed in |
| 0.3 to 0.4 | Access tokens from the other version don't work, so a sign-in during the swap may need a second try. Portal sign-ins over 15 minutes old end; apps stay signed in |
| 0.4.0 to 0.4.1 | An app that asks for a fresh passkey (`prompt=login` or `max_age`) may ask for it twice during the swap. A `/line` page that was already open needs a reload |

Upgrading from 0.4.0-rc.5 or before signs people out of the portal if they signed in there over 15 minutes ago.

### Moving the portal to another name

Change `portal.url` to any other name under `rp_id`. Point DNS and the proxy at the new one first.

| Stays | Ends |
| --- | --- |
| Accounts, passkeys and blocks | Sign-ins to the portal. People sign in there again, with the same passkey |
| Sign-ins and tokens of every app | Lines signed for the old name. Sign with `--portal` and the new one |
| The replica's configuration, which doesn't name the portal | The old address: symbolon answers 421 there. The proxy can redirect it |

Apps' `redirect_uris` don't change either: those are the apps' own, and the issuer keeps its name.

### From 0.4 to 0.5

**Every app needs a decision,** or the server refuses to start and names the lines to add. To keep an app as it was:

```toml
legacy_without_par = true   # leave out for an app with `public = true`
legacy_without_dpop = true
id_token_algorithm = "RS256"
```

Then make apps strict one by one:

1. Add an Ed25519 key to `signing_keys`, from `symbolon keygen signing`. An RSA key stays for the apps with `id_token_algorithm = "RS256"`.
2. Give the app a key from `symbolon keygen app`, set `keys` in place of `secret_sha256`, and remove its `legacy_` lines.

| Changed | From | To |
| --- | --- | --- |
| New paths, if the proxy lists them | | `/oauth/par` and `/.well-known/oauth-authorization-server` |
| `http://localhost` in `redirect_uris` | Any app | Only one with `public = true`, or if the issuer is on localhost too |
| A setting written twice, in different case | One wins | The server doesn't start |
| A parameter sent twice to `/oauth/introspect`, `/oauth/revoke`, `/userinfo` or `/end_session` | The first counts | 400 |
| Anything in the address at `/oauth/introspect` or `/oauth/revoke` | Ignored | 400 |
| Many requests at once with one person's DPoP tokens | | 429 for some, with `Retry-After`. The same proof still works then |
| `/userinfo` with a token that ended | 401 or 403 | 401, with `WWW-Authenticate` |
| `symbolon keygen signing` | RSA | Ed25519, or RSA with `--algorithm RS256` |
| Published algorithms | RS256 | Those of the keys in `signing_keys`. Some apps pick from this list, so check one that isn't strict after adding the first Ed25519 key |

**0.4 doesn't start with the new settings,** so change the configuration together with the version, and take both back in a rollback.

**After a rollback to 0.4,** a refresh token that was bound to a key is refused, so whoever uses that app signs in to it again.

### From 0.3 to 0.4

**Apps' secrets.** The configuration now holds `secret_sha256` in place of a file. 0.3 ignored white space around the secret in
the file, such as a last line break, and a hash of the whole file doesn't. This does, and works for any secret without white
space inside:

```sh
tr -d '[:space:]' < FILE | sha256sum
```

**Two servers.** A 0.3 portal can't send to a 0.4 replica, nor a 0.4 portal to a 0.3 one, so the replica works from its last copy
until both are new:

1. Make a key for the replica, and write both new configurations. Open the replica's `:9443` to the portal.
2. Upgrade the replica, then the portal right after it. Expect `snapshot_failed` in between.
3. Check that `symbolon_delivery_result{result="delivered"}` is 1 and that both servers have the same `symbolon_state_info`.

Don't block or remove anyone in between if it can wait: the replica learns of it only once both are new. To roll back, roll back
both.

## Replacing signing keys

Nobody is signed out by this: sessions, refresh tokens and access tokens don't depend on these keys. Replace one kind at a time.

**Planned,** in three deploys:

1. Add the new key behind the old one of its kind. Wait a day, so that apps fetch it.
2. Put it first. It now signs. Wait a day, so that apps finish with what the old one signed.
3. Remove the old one.

**After a theft,** in one deploy:

1. Put a new key in place of the stolen one.
2. **Restart every app of that server.** Common libraries keep a key for as long as they run, even once it's no longer published, so an app would go on
   accepting what the thief signs.

A sign-in that's under way may fail once.

## Verifying an image

Deploy by digest, never by tag. Each release is built and attested by this repository's workflow:

```sh
gh attestation verify oci://ghcr.io/justin13888/symbolon@sha256:DIGEST --repo justin13888/symbolon \
  --signer-workflow justin13888/symbolon/.github/workflows/release.yml --source-ref refs/heads/master
```

This proves that the workflow built the image from a commit on `master`, not that the commit is harmless. The list of what's
inside comes with the image: `docker buildx imagetools inspect IMAGE --format '{{ json .SBOM }}'`.

## Monitoring

Scrape `/metrics` on the internal port.

| Metric | Means |
| --- | --- |
| `symbolon_build_info{version}` | The version that runs |
| `symbolon_config_info{sha256}` | The configuration it loaded. Compare it with `sha256sum config.toml` of what was deployed |
| `symbolon_signing_key_info{kid,alg}` | Each signing key it loaded |
| `symbolon_events_total{event}` | Security events since the start. Each is also a JSON log line with the account's ID and the client's address |
| `symbolon_machine_secret_expires_timestamp_seconds{account}` | When the machine's last secret ends |
| `symbolon_state_info{hash}` | Names the accounts, passkeys and blocks. Equal on both servers once a copy has arrived |
| `symbolon_state_changed_timestamp_seconds` | Portal: when they last changed |
| `symbolon_state_delivered_timestamp_seconds` | Portal: from when the last copy is that the replica took. If it's older than the last change, the replica is behind |
| `symbolon_state_applied_timestamp_seconds` | Replica: from when its copy is, by the portal's clock. `time()` minus this is its age, normally under a minute |
| `symbolon_delivery_attempt_timestamp_seconds` | Portal: when it last tried. If it stands still, the portal is what's broken |
| `symbolon_delivery_result{result}` | Portal: 1 for how that went, 0 for the rest |

| `result` | Look at |
| --- | --- |
| `delivered` | Nothing |
| `unreachable` | The network, the firewall, or whether the replica runs |
| `unproven` | The address and `replica_key`. If both are right, something else is answering for the replica |
| `refused` | The replica's log: the portal's key, the clocks or the issuer |
| `empty` | The portal has no accounts, so it sent nothing. Is this the right database? |
| `failed` | The portal's log |

Alert on any increase of these events:

| Event | Means |
| --- | --- |
| `refresh_reused` | An app's refresh token was used twice: it was copied, or the app lost an answer (see below) |
| `code_replayed` | A code was used twice |
| `proof_replayed` | Something an app signed, to prove itself or a key, arrived twice: it was copied, or the app sends the same one again |
| `line_refused` | Someone tried a whole line that's expired, used, forged or out of order. Text that isn't a line counts as `line_malformed`, which needs no alert: anyone can send it |
| `snapshot_refused` | Something other than the portal talks to the replica, or the clocks differ |
| `stale_replica` | The replica turned someone away for its old copy |
| `internal_error` | A fault of symbolon's or of its disk |

### What is really used

These count since the start, by app. An app is named only if it's configured, and a person never is.

| Metric | Counts |
| --- | --- |
| `symbolon_sign_ins_total{app,id_token_alg,pushed,pkce,bound}` | Sign-ins that an app finished, with the forms each took |
| `symbolon_id_tokens_total{app,alg}` | ID tokens, at sign-ins and renewals |
| `symbolon_access_tokens_total{app,bound}` | Access tokens, at sign-ins and renewals, bound to a key or not |
| `symbolon_app_authentications_total{app,method,alg}` | How the app proved itself: `key`, `secret`, or `none` for a public one |
| `symbolon_dpop_proofs_total{app,alg}` | Accepted proofs of a key |
| `symbolon_fallback_uses_total{app,fallback}` | Requests that really used a weaker choice, by the setting that allows it. It's listed for every setting that's on |
| `symbolon_fallback_used_timestamp_seconds{app,fallback}` | When that last happened, or 0 if not since the start |
| `symbolon_app_refusals_total{app,reason}` | What apps were refused. `app` is empty if the request named none that's configured |
| `symbolon_passkeys{alg}` | Registered passkeys, by what the device signs with |
| `symbolon_passkey_uses_total{alg}` | Passkeys used |

```promql
# Share of sign-ins by algorithm
sum by (id_token_alg) (increase(symbolon_sign_ins_total[30d])) / scalar(sum(increase(symbolon_sign_ins_total[30d])))

# Share of sign-ins with every protection
sum(increase(symbolon_sign_ins_total{id_token_alg!="RS256",pushed="yes",pkce="yes",bound="yes"}[30d])) / sum(increase(symbolon_sign_ins_total[30d]))

# Fallbacks still in use, by app
sum by (app, fallback) (increase(symbolon_fallback_uses_total[30d])) > 0

# Fallbacks that are allowed but weren't used, so the setting may go
sum by (app, fallback) (increase(symbolon_fallback_uses_total[30d])) == 0

# When each was last used, across restarts
max by (app, fallback) (max_over_time(symbolon_fallback_used_timestamp_seconds[90d])) > 0
```

An app that nobody used shows no fallback either. **The TLS key exchange isn't here:** the proxy ends TLS, so only its log says whether a connection was
post-quantum.

**Watch the keys from outside.** Fetch `/keys` through the public address, and compare the `kid`s and keys with those you deployed.
That shows a key, a proxy or a name that was swapped, which nothing on the server itself can be trusted to tell.

## Newer signature algorithms

OpenID Connect has nothing like TLS's negotiation. The server lists its algorithms in its metadata (Discovery, section 3), each app is
registered with one (`id_token_signed_response_alg`, Core section 3.1.3.7), and the server signs with that (Core section 10.1). So `id_token_algorithm` is set per
app, checked against `signing_keys` at the start, and never taken from a request or a token. `signing_keys` may hold several
types at once, and the first of each signs.

**Next would be a hybrid,** one signature that holds as long as either ML-DSA or an elliptic curve does. ML-DSA alone isn't planned. As of December 2026:

| Algorithm | State |
| --- | --- |
| ML-DSA in JOSE | [RFC 9964](https://www.rfc-editor.org/rfc/rfc9964.html), May 2026. `go-jose` 4.1.9 and `go-oidc` 3.22 have it |
| Hybrids of ML-DSA with ECDSA or Ed25519 in JOSE | A working group's draft, [revision 07](https://www.ietf.org/archive/id/draft-ietf-jose-pq-composite-sigs-07.html), November 2026. No name for them is registered, and none of these libraries has them |
| Ed25519 and Ed448 by their own names | [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864.html), October 2025. It deprecates the name `EdDSA`, but `go-oidc` 3.22 knows only that one, so it stays |

First the draft must become an RFC, then the libraries of symbolon and of one app must have it. Then it's a line in the table of algorithms, a case where keys are
read, and a setting on that app. FAPI 2.0 doesn't allow it yet, so such an app steps outside the profile.

**What 3 to 5 kB per signature would touch:**

| Where | Fits? |
| --- | --- |
| symbolon's database, answers, request limits (32 kB of headers, 64 kB of body) and published keys | Yes, and a test sends such sizes |
| symbolon's cookies | They hold no signature |
| `DPoP` headers: about 7 kB with the key in it, and again for each request | At many proxies only just. nginx allows 8 kB per header line by default, and HAProxy 16 kB for all of them |
| `id_token_hint` in an address, 5 to 7 kB | At many proxies only just. Apps can post it to `/end_session` in place of a link |
| An app that keeps its ID token in a cookie | No: browsers stop at 4 kB per cookie |

## Known limits

- **Signing out or blocking doesn't reach into apps.** symbolon's tokens end at once, but an app with its own session keeps it
  until it next renews. Choose apps that renew, or short sessions in them.
- **Machines' tokens are bearer tokens,** and machines prove themselves with a secret. Whoever steals a token can use it for up to 10 minutes.
- **An app that takes other apps' tokens must check their proofs itself.** `/oauth/introspect` says which key a token is bound to. A server that
  ignores that takes a stolen one.
- **A strict app's refresh token gives no alarm.** It's worth nothing without the app's key, so it isn't replaced each time, as FAPI 2.0
  asks, and `refresh_reused` never fires for it. If the key itself may be stolen, replace the key and end the sessions.
- **A lost answer to a renewal ends the app's access,** if it has `legacy_without_dpop`. Each refresh token works once. If an app uses one twice, because it
  never got the answer or sent two requests at once, that looks the same as a theft, and what the sign-in gave out ends. The
  person is sent back to symbolon, where one click continues if their sign-in there still lasts.
- **Signatures on ID tokens are classical** (EdDSA or RS256), as are proofs and most passkeys. They must hold only while in use, so a later quantum
  computer gains nothing from recorded ones. Lines and copies are signed with Ed25519 and ML-DSA-65 together.
- **Adding a passkey where one already is can replace it.** The device decides that, and symbolon isn't told, so the old one
  stays listed. Before creating it, the page says to choose another place. symbolon doesn't tell the browser which passkeys
  exist, because macOS then hides Apple Passwords.
- **A stolen browser cookie works** until the sign-in ends, at every app the person may use.

### Not yet

| Idea | Why it waits |
| --- | --- |
| Telling apps of a sign-out (back-channel logout) | Few self-hosted apps support it, and it's a lot of code |
| Keys in place of secrets for machines, and bound tokens | The same, at the apps that would check them |
| Keys in an HSM or TPM | It needs cgo and drivers. It stops a key from being copied, not from being used by whoever has the host |

### Decided against

| Idea | Why |
| --- | --- |
| ES256 | EdDSA does the same with less that can go wrong, and RS256 covers the apps that lack it |
| Nonces for proofs | A second request each time, to shorten a window of a minute in which a thief would have to be faster than the app |
| A signed list of signing keys | A server that can swap its keys can also sign with the real one, and only a monitor would read the list. Compare the keys from outside instead |
| A command that watches the servers | A monitor you already run does it, as above |
| Rate limits in symbolon | The proxy does it better, for every service |
| PROXY protocol | `X-Forwarded-For` does the same without a second parser in front of everything |
| Tying a line to one browser | Whoever makes it doesn't know the browser. It works once, and for 5 minutes if it lets someone in |
| Accepting a used refresh token for a while | A thief would get the same grace |
