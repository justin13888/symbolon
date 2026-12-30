# Deployment

What symbolon assumes, what it needs from where it runs, and what each failure costs. What it promises is in [`goals.md`](goals.md).

## Principles

1. **Strict by default.** Each weaker option has its own named setting. `symbolon check` prints a warning for each one in
   use, and the server logs them when it starts.
2. **Nothing half-configured runs.** An unknown setting, a missing key or a malformed hash stops the server from starting.
3. **Apps and keys change only by a deploy, accounts and passkeys only with the line key.** The portal can end sessions, block people and
   remove passkeys. It can ask for the rest, and only a signature by the line key makes it so.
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
| `legacy_without_dpop`, with `secrets` in place of `keys` | one machine's account | Whoever sees a secret can be the machine, and a stolen token works for whoever has it, for up to 10 minutes |
| `from = ["anywhere"]` | one machine's account | A stolen key or secret works from any address |

An app with `keys` gets every protection unless it says otherwise. One without must say `true` or `false` for each `legacy_` setting but
the last, so that nobody finds out later what it goes without. [`standards.md`](standards.md) lists what all this adds up to.

**What a stolen proof is worth.** An app proves its key with a small signed text for each request (DPoP). Each works once, for one address,
and with one access token. If someone takes one before it arrives, they can use it once, for 60 seconds after it was signed, or 90
if the app's clock is 30 seconds fast. symbolon has no nonces, which would shorten that. Used proofs are in the database, so a
restart or a swap forgets none. Each server has its own, and takes none made for another.

The portal signs out after 15 minutes without use. The server and the page each do so without the other. It ends only the portal's
session: the sign-in for apps lasts as configured.

### Apps with sessions of their own

symbolon's tokens end at once when someone is blocked or signs out. An app that has a session of its own goes on with it, for weeks at some, unless the app hears of it. **Give each app that can take it a `backchannel_logout_uri`**
(OpenID Connect Back-Channel Logout). The app's manual may call that back-channel logout or a logout URL for the provider.

| What happens | What the app is told |
| --- | --- |
| Someone signs out, in symbolon or from an app | That this sign-in ended, by its [`sid`](../README.md#what-an-app-should-log) |
| An admin or the person ends a session, at any server's portal, or one of theirs is a person's hundred-and-first | The same |
| The passkey that a sign-in began with is removed, or `symbolon end-sessions` runs | The same |
| **Someone is blocked, or their account is removed,** at any server | That all their sign-ins ended, also if symbolon's own had expired long ago. For one that hadn't, also the above |
| A sign-in expires | Nothing. Keep the app's own session as short as you'd have `session` be |
| The account loses this app | Nothing. The app finds out when it renews. Whoever must be out at once has to be blocked, or have their sessions ended |

- **Each server tells its own apps,** within a second or two of hearing about it itself.
- **An app that's down gets it later:** after 10 seconds, then less and less often, but at least every 5 minutes for 3 days. Then symbolon gives up, logs `logout_missed`, and that person's session at the app has to be ended there.
- **Only 200 and 204 count as a yes.** symbolon waits 5 seconds for an answer, reads none of it, and follows no redirect. The app's certificate must be valid, by the certificate authorities that symbolon's machine knows.
- **symbolon has to reach the app,** so allow connections from it to these addresses. It uses no `HTTPS_PROXY`.
- An app that only takes tokens with a `sid` refuses the one about all sign-ins. Its sessions from sign-ins that hadn't expired end even so. For the others `symbolon_logouts_total` counts `failed`, then `missed`.

### Devices

The portal groups sign-ins by device: when someone first signed in there, when they last used it, and which passkeys they used. "End" on a device ends every sign-in of that person there, and what those opened.
The event `signed_in` names the `device`, and `new_device` says whether that's the person's first sign-in on it. The portal says "New" for a week.

**A device is one browser at one site, known by its cookie.** Nothing else joins two sign-ins, however alike they look:

- The portal and the sign-in page are different sites, so each counts one browser as a device of its own. So does every server.
- Cleared cookies, a private window or another browser profile make a new device. So does an absence of 400 days.
- A sign-in at a version before 0.7.0-rc.2 has no device and is shown on its own, also one during a swap. After one, that browser is a new device.

**People who share a browser don't hear of each other.** Each has an ID, a first time and a name of their own for it. Others, also admins, never see the name, and other servers aren't told of it, nor of the address someone signed in from.
A passkey confirms a new name, so that nobody with an open page can give their own device the name of a trusted one.

**The cookie can be copied.** Whoever has a copy looks like that device until the next sign-in there, which renews it. Two cases leave the old cookie its device for as long as this server knows that, which is 400 days from the last sign-in on it:

- That next sign-in was at a version before 0.7.0-rc.2, as during a swap.
- Two tabs signed in at once. The cookie that the browser didn't keep still counts.

They still need a passkey to sign in, so a sign-in that you don't know is somebody else's even on a device that you do.
On another server, ending a device ends what this one has heard of. A sign-in from the last moment shows up again, to be ended too.

### One device at several servers (beta)

**This is beta: off unless `[beta]` is configured, and named at every start.** It only shows things. Who gets in or stays out is the same with it and without: if it fails, the log says so, and all else goes on. Its settings may change in any release. There are two ways, which work alone or together:

| Setting | The portal shows as one device | It takes |
| --- | --- | --- |
| `device_header = "X-Client-Cert-SHA256"` | Sign-ins with the same client certificate | A proxy that asks browsers for one, at each server |
| `device_join = true` | What the person joined with "Join" under "Devices" | Being signed in on that browser at both, and a passkey at both. Each server is joined by itself, the portal's own sign-in page too |

Set it on the portal's server, and on each server whose sign-ins it should recognise. The portal offers "Join" only for servers that said in their last answer that they have it on and know this portal. While an older version or a server with it off shares the database, joining can fail or be undone, so try again once the upgrade is done. Each place under a device keeps an "End" of its own. A place that only another server vouches for says so: a server can lie about its own sign-ins, but
[not about anyone else's](peers.md#who-can-do-what).

**The proxy must take the header out of what browsers send,** and set it itself on every request. symbolon believes it from every address in `trusted_proxies` and from no other, so a proxy that lets it through lets anyone pass for the device of another certificate,
though only among the sign-ins of the account whose passkey they have. A request with the header twice, or with something else than a SHA-256 in hex, has no certificate. In Caddy, `header_up` replaces what the browser sent:

```caddy
reverse_proxy symbolon:8080 {
	header_up X-Client-Cert-SHA256 {http.request.tls.client.fingerprint}
}
```

In HAProxy it's `http-request set-header X-Client-Cert-SHA256 %[ssl_c_der,sha2(256),hex]`. nginx's `$ssl_client_fingerprint` is a SHA-1, which symbolon doesn't take.

- A renewed certificate makes another device, from the next sign-in on. Whoever copies a certificate and its key passes for its device.
- A join lasts as long as both devices do. Joining the same two places again replaces it. Cleared cookies end it.
- **A join counts before a certificate.** A server that you join moves to the portal's device, away from others with the same certificate, unless the portal's device has that one too. Join those as well. Otherwise a server could claim both, and so join two devices that others saw.
- The event `device_joined` comes from each end by itself. The portal's says that someone came back with an answer, not that the other server confirms it. Only the portal's page shows that.
- Two portals can't be joined with each other, but a certificate is recognised at both.

**A certificate tells servers a little about people.** Each server with a portal and `device_header` hears a hash of the person's ID and the certificate with each sign-in at the others, and nobody is asked first. A server that has seen a certificate itself can make that hash for
anyone, so it can find out who else uses the same one elsewhere, such as two people at one computer. Leave `device_header` out where that matters. `device_join` tells nothing of the kind. A server that has a setting off is told nothing for it, and keeps nothing: what's there from before goes when it starts.

**To turn it off,** take `[beta]` out. The portal then shows each place on its own again, and the server empties the table `joins`. Leave the table itself in the database: the server doesn't start without it.

### When something fails

| What fails | What happens |
| --- | --- |
| The database | Sign-ins, renewals and token checks fail. Apps get a server error, not "this session has ended" |
| Writing [the audit trail](trail.md) | Nobody notices but the monitor: `trail_failed` or `trail_full`. While it's full, what happens is missing from it, and it says how much |
| A flood of sign-ins | A few wait, and the rest get an error at once |
| An app that's to be [told of a sign-out](#apps-with-sessions-of-their-own) | Its session goes on until the app is back and takes the token |
| The whole server | Apps keep the sessions they have until they next renew. Nobody new gets in |
| The other servers, or the way to them | Each works as before, and takes changes. Someone blocked elsewhere since then still gets in here |
| What answers for another server can't prove it | Nothing is sent to it |

A server that starts asks the others first, for up to 10 seconds. Alert on a server that's not in step for longer than an outage you know of.

## Who is trusted with what

| What an attacker gets | What they can do |
| --- | --- |
| **The line key** | Become anyone, everywhere. Keep it off every server |
| **One server's host** | Become anyone at that server's apps. At the others: lock people out, but let nobody in, with [three exceptions](goals.md#2-a-server-thats-taken-over-lets-nobody-in-elsewhere). They see any machine's secret that's sent there, so give a machine a key, or a secret of its own for each server. With a portal, they can show an admin a change that nobody asked for, or their own passkey as someone's new one, so approve only what the person behind it is asking for. They can hide who was removed from a server that starts new, empty or from a backup, so take theirs out of its list first. [`peers.md`](peers.md#who-can-do-what) has the whole list |
| **An admin's passkey, and what unlocks it** | Be that admin everywhere, and keep anyone out. They can only ask for a change of an account, a new passkey or the end of a block: those take the line key. [What to do](peers.md#who-can-do-what) |
| **An admin's open portal** | Read what's in it: people, groups, sign-ins, servers, and [everyone's history](trail.md). Ask for changes and cancel them. Everything that counts at once takes the passkey again, but for ending that admin's own sign-ins |
| **A signing key** | Make ID tokens for that server's apps, until it's replaced and the apps have fetched the new keys |
| **The proxy** | Use what passes through while they have it: cookies, codes, secrets. Not the keys |
| **The domain or its DNS** | Get a certificate and be the proxy. A passkey used there can be passed on to the real server |
| **Another name under `rp_id`** | No sign-in: only the server's own pages are accepted. It can get a browser to drop passkeys |
| **A copy of the database** | Read names, emails, groups, attributes, who was signed in from which address, what people call their devices, and [what everyone did](trail.md) for a year, also at servers that [send it copies](trail.md#between-servers). Nothing in it signs anyone in: cookies, codes, tokens and secrets are hashed, and session and request IDs work only with the browser's cookie |
| **A way to write the database** | The same as with that server's host, but for its signing keys |
| **An app's key or secret** | Act as the app: use a code or refresh token stolen from it, and check machine tokens for it. It signs nobody in |
| **A machine's key** | Be that machine until the key is removed from its account, from the addresses that the account lists. It's never sent, so no server and no proxy has it |
| **A machine's secret** | Be that machine until the secret ends, at the servers that it names and from the addresses that the account lists. One from before 0.7 names neither, so everywhere |
| **This repository or GitHub's builds** | Everything. Deploy by digest, and read what you deploy |

## What the deployment must provide

- **A TLS proxy** that keeps the `Host` header. Use a hybrid post-quantum key exchange there: symbolon has no TLS of its own
  on this port.
- **A limit on requests per address**, also on any path that apps take around the proxy to `/oauth/token`. symbolon doesn't
  count attempts: secrets have 256 bits and passkeys can't be guessed, so a limit is about load.
- **An honest `X-Forwarded-For`.** Security events log the client's address. List the proxy in `trusted_proxies`, or the
  events show the proxy's, and a machine whose account lists its addresses is refused. From a listed peer, the last address that isn't listed counts, so the proxy must add the one it
  sees at the end or replace the header. Never list a range that others can connect from.
- **Private ports.** The internal port (`:9090`) has no sign-in: only the monitor may reach it. Only the other servers may reach
  `:9443`.
- **Random secrets.** `symbolon keygen secret` makes one. Its hash is a plain SHA-256, which is safe only for a random secret
  of 32 bytes or more. [Scan for the ones that leak](#finding-leaked-secrets).
- **Correct clocks, also at apps.** What an app signs is refused if it's more than 30 seconds ahead, or a proof if it's over a minute old. Between
  servers, no clock decides anything. **The clock that signs a line decides until when it can be used:** its end is that clock's time plus its lifetime, which is 30 minutes unless `symbolon line` got a shorter `--valid`. If the clock is
  ahead, the line works for that much longer, and a server refuses it only if its end is more than 31 minutes away. So a line for 30 minutes is refused from a minute ahead on, but one for a minute works for 11 if the
  clock is 10 minutes ahead. If the clock is behind, the line ends that much earlier.
- **128 MiB of memory,** which is enough also under a flood from another server. symbolon sets Go's soft limit to 64 MiB for that; `GOMEMLIMIT` replaces it.
- **A local disk.** SQLite isn't safe on a network file system. One server uses one file, except during a swap.
- **Room for the audit trail,** about 400 MB with its [default limit](trail.md#how-much-is-kept), up to 500 MB for each other server that [sends its own](trail.md#between-servers), and as much again for each copy of the database that an upgrade makes.
- **Backups** of the database and the key files. Copy the database with a file system snapshot or SQLite's own backup, not
  file by file: the newest changes are in the `-wal` file beside it.

### After restoring a backup

A restored database brings back who could get in at that time: sessions that had ended, tokens that were used up, and
passkeys and accounts that were removed. Before anyone can reach it:

1. Stop the server, put the backup back, and remove any `-wal` and `-shm` file that isn't the backup's own. If other servers get its [trail](trail.md#between-servers), note the `end` in the last line of
   `symbolon audit --config FILE`. Then run `symbolon end-sessions --config FILE`. It ends every session and token on this server, so everyone signs in again.
2. Start it. If another server that you trust as much has the facts, it fetches all of them before it answers anyone, and it's done.
3. If there's no other, start it where only you can reach it. Repeat every block, removal and other change since. An account's owner removes their
   own passkeys, so use `start-over` if one was stolen.
   The others then say [`peer_trail_changed`](trail.md#what-the-others-notice) with `went_back` or `rewritten`, and those with copies then also `differs`. Its `was` must have the number after the `end` from step 1, or
   if there's no copy of that one, the next that there is. If it's lower, or if `differs` doesn't come though the copies went further, someone changed more than that.
4. Wait until the lines signed since the backup have expired, at most 30 minutes: the server has forgotten which links were made with one, and which of the apps' proofs were used.

**A backup from before an upgrade** has to be upgraded first: `end-sessions` says so, and changes nothing. Run it with the version that made the backup, or start this one where only you can reach it,
stop it again, and go on with step 1.

With several servers, an empty database is better than an old one: it fills itself from the others. **Do neither while a less trusted one is in the list:** it can hold back what was removed.
[Peers](peers.md#which-servers-get-a-portal) has the way.

### The snapshot before an upgrade

Before `symbolon serve` changes the schema, it puts a copy of the database beside it, as `symbolon.db.snapshot`. Only the server's own user can read it, and it takes the place of the last one. If there's no room
for it, the server stops, and nothing was changed. It's for a disk or an upgrade that goes wrong, since 0.6.1 can use the upgraded database too, [with one exception](#machines-from-07-on).

**Never use it to roll back.** It's a backup like any other: it brings back people who were blocked or removed since, and their sessions. If you need it, go through [After restoring a backup](#after-restoring-a-backup).
Delete it once the upgrade has proven itself, since it has everything that the database had.

### Finding leaked secrets

Every secret that 0.7 or later makes, for a machine or an app, matches this, and no other text is likely to:

```text
symbolon_secret_[A-Z2-7]{52}
```

Give it to whatever scans your code and logs, such as GitHub's custom patterns or gitleaks. Older ones are 52 such letters without the prefix, and work until they end. To see which one leaked, compare the start of its hash with the names in the
portal and the logs: `printf %s SECRET | sha256sum | cut -c1-12`.

## Swapping versions

Two versions may share the database on one machine for the length of a swap. Each step below has a command, and the answer that allows the next one. **With any other answer, stop there:** the old version still
runs, and nothing is lost. `symbolon` is the new version and `symbolon-old` the one that runs, each with a configuration that suits it. `localhost:9090` is the internal port of the server that was started last.
Go through one server after the other, and run each command as the user that the server runs as. CI follows this list with the last release, two servers and an approver.

### Up

1. Approve or cancel what waits. Then put the new version where you approve, and ask every server with it:

   ```sh
   symbolon approve --key line.key --server https://account.example.com --server https://account2.example.com --show
   ```

   Go on if it says only `[]`.
2. **On each server,** ask whether the new version can start on the database. It tries that on a copy, and says what changes, whether you can go back, and which version each other server has:

   ```sh
   symbolon check --config new.toml
   ```

   Go on if it says `yes: this version can start here`.
3. Start it beside the old one:

   ```sh
   symbolon serve --config new.toml
   ```

   Go on if it says `"msg":"listening"`.
4. Ask whether it may have the traffic:

   ```sh
   curl -s http://localhost:9090/readyz
   ```

   Go on if it says only `ready`.
5. **Point the proxy at it,** and what brings the other servers to `:9443`.
6. **Stop the old one** with SIGTERM. It answers for 5 more seconds, then has 10 to finish, so allow it 20.
7. Ask whether it shares everything with the others, before you go on to the next server:

   ```sh
   curl -s http://localhost:9090/metrics | grep symbolon_peer_in_step
   ```

   Go on once every line ends in `} 1`.

### Back

An older version can use the database as it is, so this takes no [snapshot](#the-snapshot-before-an-upgrade).

1. **On each server,** ask whether that's still so:

   ```sh
   symbolon check --config new.toml
   ```

   Go on if it says `can use the database afterwards`.
2. Start the old one beside it, with its own configuration, since each refuses settings it doesn't know, such as `[trail]`:

   ```sh
   symbolon-old serve --config old.toml
   ```

   Go on if it says `"msg":"listening"`.
3. Ask whether it takes the database for its own. 0.6 has no `/readyz` yet:

   ```sh
   curl -s http://localhost:9090/metrics | grep symbolon_waiting
   ```

   Go on if it says only `symbolon_waiting 0`.
4. **Point the proxy at it,** and what brings the other servers to `:9443`.
5. **Stop the new one** with SIGTERM.
6. Ask whether it shares everything with the others:

   ```sh
   curl -s http://localhost:9090/metrics | grep symbolon_peer_in_step
   ```

   Go on once every line ends in `} 1`.
7. **After the last server,** put the old version back where you approve:

   ```sh
   symbolon-old approve --key line.key --server https://account.example.com --server https://account2.example.com --show
   ```

   Go on if it says only `[]`.

### What the answers mean

| `symbolon check` or `serve` says | Do |
| --- | --- |
| `no: this server would wait for symbolon approve --baseline` | Expected after a new `line_key`: go on, and [sign one](peers.md#waiting-for-a-baseline) once every server has it. Otherwise something else wrote to the database: find out what |
| `no: upgrade auth2.example.com first` | Bring that server to the version in between |
| It isn't a database of symbolon's | Correct `database` in the configuration |
| It's from 0.5 or before | Nothing was changed. Go to 0.6.1 first, [by its own guide](https://github.com/justin13888/symbolon/blob/v0.6.1/docs/deployment.md#swapping-versions), up to the `baseline` at its end. From before 0.3, start with a new database: 0.6.1 deletes the passkeys and blocks in it |
| A newer version changed it | Start that version again. Such a version says so before it changes anything: `going back: NOT POSSIBLE` |
| There's no snapshot, or no room | Make room. Nothing was changed |
| Only `symbolon serve` upgrades it | Start the server first, then run the other command |

`/readyz` says every reason against switching traffic: the database, a wait for a baseline, or a server that refuses this one. One that's merely down is no reason. **It's for a swap only.** Another server can cause
a `no`, so whatever takes a running server out of use must ask `/healthz`, which says only whether the database answers.

**In containers, give both the same user ID and the same SELinux level.** By default each container gets a random level, and
a volume that's relabelled for the new one locks the old one out of the database while it still serves. `/healthz` then
answers 503, and the log says why. With Podman or Docker, set `--security-opt label=level:s0:c1,c2` on both, with a pair
of categories nothing else uses.

**Check the new configuration before the day of the swap,** above all where the old server has to stop first: one that's refused means no sign-ins until you go back. This needs neither the key files nor the database, and prints
which kinds of signing key the apps need. If the database is there, it's tried as above:

```sh
symbolon check --without-keys --config FILE
```

**Why `symbolon approve` comes first:** a newer one works with older servers. An older one signs nothing that a newer server says it can't read in full, and from 0.7 on it checks that itself too.

### Versions that work together

**One minor version apart is supported,** between servers, between them and `approve`, on one database during a swap, and for going back. Go through each minor version in between, and have every
server on it before any goes further.

| Versions | Between servers | `approve` with a server | On one database, and back |
| --- | --- | --- | --- |
| 0.6.1 and 0.7 | Yes. 0.6.1 doesn't say its version, so whatever is new waits for it | Yes, either way | Yes, until a machine's account says [where it may be used](#machines-from-07-on) |
| 0.7 and 0.8 | Yes. What only 0.8 can read waits until every server has it | 0.8's with both. 0.7's too, but for what only 0.8 can read | Yes. Once something new is used, see below |
| 0.6.1 and 0.8 | Unsupported: `outdated` | Unsupported | No: go through 0.7 |

**A mismatch never stops anyone from signing in.** It holds back what's new, and says what to upgrade:

- **The portal, the metrics and the log call a server `outdated`** if it can't read all that's shared, or is more than one minor version behind. It still gets every change and block.
- **The portal refuses a change that some server can't read yet,** and names those servers. So does `/line`.
- **After going back** with something new in use, the older version works, and keeps every line that it can't read. It calls itself outdated, and lets no admin change an account that has something it can't read. Blocks and
  removed passkeys work.

**Use nothing new on any server before the older version has stopped on each of them.** That's step 6 of [the way up](#up), and nothing checks for an older one on the same database. While the older one shares a database, or after going back, it goes by the
lines that it can read: an account can lose what's new about it, also what restricts it, or keep what was taken away since. A newer one beside it then does the same, until its next start or change.
[Goal 10](goals.md#10-an-upgrade-cant-be-got-wrong-quietly) has the details.

### Moving the portal to another name

Change `portal.url` to any other name under `rp_id`. Point DNS and the proxy at the new one first.

| Stays | Ends |
| --- | --- |
| Accounts, passkeys and blocks | Sign-ins to the portal. People sign in there again, with the same passkey |
| Sign-ins and tokens of every app | The old address: symbolon answers 421 there. The proxy can redirect it |
| Signed lines, which are for the `rp_id` | Links for new passkeys that weren't used yet |

Apps' `redirect_uris` don't change either: those are the apps' own, and the issuer keeps its name.

### From 0.6 to 0.7

Go through [the steps](#up), with the servers in any order. 0.6.1 itself has neither `/readyz` nor a `check` of the database, and the steps ask it for neither. No setting has to change, nobody signs in again, and no `baseline` is needed, neither now nor after going back to 0.6.1.
**Going back is possible until a machine's account first says where it may be used,** as below.

**0.7 is the first version that can run beside a newer one with something new in it.** It passes over [lines of a later version](peers.md#lines-of-a-later-version), and an account's new field starts no
wait. **0.6.1 can do neither:** it waits for a new `baseline` after a newer version gave an account a field that it doesn't know, and doesn't start on a database with a newer line. So upgrade every
server to 0.7 before any goes further. 0.7 holds back what's new until then: [Versions that work together](#versions-that-work-together).

**From 0.7.0-rc.2,** the same steps apply, in both directions and at any time. To go back, take `[trail]` out of the configuration, since no version before this one knows it: `symbolon check` says so too. The other servers say `peer_silent` until this version is back, and then get what they missed. For 0.6.1, take out `backchannel_logout_uri` and [`[beta]`](#one-device-at-several-servers-beta) too.
Reload portal pages that are still open from 0.7.0-rc.2. Until then, while another server has 0.6.1, such a page can't save a machine with secrets: the answer is "Upgrade first", and doesn't say to reload.
0.6.1 leaves [devices](#devices) and their names as they are, and neither shows nor makes any. Whoever is signed out while it runs alone is told to the apps once this
one runs again, within 3 days.

Only an app that strays from the standards, or signs people in without a page (`prompt=none`), may notice something:

| Changed | From | To |
| --- | --- | --- |
| A PKCE verifier that isn't 43 to 128 letters, digits or any of `-._~` | Taken | `invalid_grant` |
| An app with `public = true` that names another scheme, host or user on the device than in `redirect_uris` or `post_logout_redirect_uris`, such as `localhost` for `127.0.0.1` | Taken, if the path is the same | 400. Only the port may differ. Add the address it uses |
| `DPOP_JKT`, or `dpop_jkt` in any other case | Ignored | Binds the code to that key |
| An app that one sign-in opens more than 100 times | Keeps them all | The next opening leaves the newest 100 that the app has a refresh token or a working access token from, and the newest 100 of the others. The refresh token of an older one, or its code that still waits, gets `invalid_grant`, and what a page showed only there no longer counts for `prompt=none`. Renewing isn't opening: [Known limits](#known-limits) |
| `prompt=none` with a scope, such as `email`, when none of the person's newest five sign-ins that opened the app in that browser had opened it for all that it now asks for | Everything it asks for | `login_required`, and the app's usual sign-in shows the page. Sign-ins from before the upgrade count too. None can answer once the app has lost all that it got from it, as in the next row |
| `prompt=none` without `id_token_hint`, after the app lost all that it got from the newest sign-in that opened it in that browser: it revoked its token, or a code or a replaced refresh token was used again | Someone else, if they're signed in there and had opened the app | The same person, if an older sign-in of theirs will do, or else `login_required`. If the app lost it before the upgrade, it may still get someone else |
| `prompt=none` without `id_token_hint`, when the person of that newest sign-in may no longer use the app | Someone else, if they're signed in there and had opened the app | `login_required`, until that person's sign-ins there end or someone else opens the app with a newer one |

### Machines from 0.7 on

**Machines that work today go on as they are.** Each start of a server and `symbolon check` name those whose account says neither where the machine calls from nor which servers its secrets are for, those that have secrets in place of keys, and each secret that lasts longer than a new one may.

**Once every server has 0.7,** a new or changed account of a machine must say both, and the portal, `/line` and `approve` refuse one that doesn't, also [in a `baseline`](peers.md#waiting-for-a-baseline). Before that none can, and the form and `approve` name the servers to upgrade. A new secret ends within 400 days in either case.

**From then on a machine can have keys** in place of its secrets, which takes 0.7 of `approve` too. A new or changed account that keeps secrets must say `legacy_without_dpop = true`. The form does that if you tick that the machine can't use a key.

**The first such account ends the way back to 0.6.1,** which can't read it, and doesn't start on that database. `symbolon check` then says `going back: NOT POSSIBLE to 0.6`. 0.7.0-rc.2 can still use it. So change machines' accounts only once you won't go back. Then, for each one that's named:

1. If a proxy is in front, make sure that it's in `trusted_proxies`. The event `app_opened` has the address that the machine calls from, as symbolon sees it.
2. If the machine can [prove a key](../README.md#machines), and the app that it calls checks proofs, make one where the machine runs, with `symbolon keygen app`. In the portal, put the public half in the account in place of the secrets, and fill in where it calls from.
   An account never has both, so switch the machine over once that's approved. Until then it gets no new token, and those that its secrets got have ended.
3. If it can't, make a secret for each server that it uses, with `symbolon keygen secret`, and add them to the account in the portal, each with its server. Fill in where it calls from. Give the machine the new secrets. Once
   `symbolon_machine_secret_used_timestamp_seconds` of the old one stands still, on every server, remove that one.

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

## Emergencies with the line key or a link key

What to do when a key is stolen, or its algorithm no longer holds. **People keep their passkeys,** which have keys of their own. For everything else, prepare now: keep a backup of
the database from before, and know who your admins are without asking a server.

| What happened | What's lost | What stays |
| --- | --- | --- |
| Ed25519 or ML-DSA-65 is broken, but not both | Nothing: a signature counts only if both halves are right | Everything |
| Both are broken | Trust in every signature since: whoever breaks them can do all that the line key can, and pose as any server. Blocks that were lifted are back | Passkeys, accounts, blocks and removals, once you've looked through them |
| The line key is stolen | Trust in what was signed since the theft. Blocks that were lifted are back. Everyone signs in again, and whoever was given a passkey by the thief makes a new one | The same |
| A link key is stolen | What its thief blocked or removed, until you undo it. What servers told the thief: accounts, hashes of machines' secrets, and with a portal who is signed in | All accounts and passkeys. Nobody got in with it, unless a server started new, empty or from a backup meanwhile: the thief could hide from it who was removed |

**One half is broken.** Change nothing in a hurry. A release with another scheme will come with its own version of lines. Upgrade every server to it, then go on as with a planned
[new line key](peers.md#waiting-for-a-baseline). If it's ML-DSA-65, only quantum computers are no longer kept out.

**Both halves are broken.** A new key of the same kind doesn't help, so close every way in for a line until there's a release with another scheme:

1. Have the proxy answer nobody at the portals but you, or nobody at all. Close `:9443` between the servers. Signing in to apps goes on.
2. **Blocks no longer travel.** Block at each server's own portal. For a server without one, stop it if someone must be kept out there.
3. Look through every account and passkey for some you don't know, and block those accounts.
4. Once there's a release, install it on every server with new link keys too, and go through the steps for a stolen line key.

**The line key is stolen.** The thief can make anyone an admin, with a passkey of their own, at any server they can reach:

1. Make a new key with `symbolon keygen hybrid`, on a machine that the thief never had.
2. **If `symbolon_clashes` isn't 0, settle that first,** while the old key still counts. Have the proxies answer nobody at the portals but you. There, ask for another username and email for one of
   each two accounts, or for the removal of the thief's, and approve it with the old key. With the new key, neither account nor its passkeys are left, and only a [backup](#after-restoring-a-backup) has them.
3. Stop every server. One that goes on with the old key can still be told anything.
4. Put the public half in each one's `line_key`, and run `symbolon end-sessions --config FILE` on each, which ends the thief's sessions. Start them where only you can reach them. Each
   forgets what the old key signed, goes on with the accounts and passkeys it has, and waits.
5. **Those are also the thief's.** Go through them at a portal, and block each account that you don't know, or that has a passkey its owner doesn't. If too much is wrong, stop, and take a
   [backup](#after-restoring-a-backup) from before the theft in place of all this, with the new `line_key`.
6. Run `symbolon approve --baseline` with the new key, and read the whole list: groups, emails and who is an admin. Say no to what's wrong where it asks. What it lists counts from then on.
7. Correct what the thief changed, and remove the accounts that are the thief's. Someone with a passkey that isn't theirs starts over with a new one, which ends all their others. Unblock those
   who are blocked again because the old key had lifted it. Then let everyone in.

**A link key is stolen.** Its thief can pose as that server to the others. They can keep people out, and let nobody in, as long as no server starts new, empty or [from a backup](#after-restoring-a-backup) before step 1 is done:

1. Take that server's `[[peer]]` out of the others' configurations, but keep its `key`, and restart them. If the thief had the whole host, its signing keys are gone too: [replace those](#replacing-signing-keys).
2. Make a new key with `symbolon keygen hybrid`, put it in that server's `[link]`, and its public half in the `[[peer]]` that goes back to the others. The other servers' own keys stay.
3. Undo what the thief did: unblock people, and `start-over` for those whose passkeys were removed, since those never come back. Replace the secrets of machines that signed in at that server, if
   it was taken over: their hashes alone are worth nothing.
4. The thief could also say anything of that server's [audit trail](trail.md#what-the-others-notice), so the others may note an alarm once the real one is back. In `symbolon audit --server` there, what the old key signed is now `WRONG: not with the key in the
   configuration`. To check that too, put the old public key into a copy of the configuration, and run it again with `--config` for that: then only what the new key signed is wrong. After the theft, the old key's signature proves nothing.

A test replaces the line key by one of a made-up scheme, one server after the other: `TestAnotherScheme` in `internal/server/format_test.go`. It covers the steps and what stays, not
a signature of another size or a new version of lines, which the release with the real scheme brings and must test.

## Verifying an image

Deploy by digest, never by tag. Each release is built and attested by this repository's workflow:

```sh
gh attestation verify oci://ghcr.io/justin13888/symbolon@sha256:DIGEST --repo justin13888/symbolon \
  --signer-workflow justin13888/symbolon/.github/workflows/release.yml --source-ref refs/heads/master
```

This proves that the workflow built the image from a commit on `master`, not that the commit is harmless. The list of what's
inside comes with the image: `docker buildx imagetools inspect IMAGE --format '{{ json .SBOM }}'`.

**A release waits for the maintainer's approval,** and the workflow stops if the repository doesn't ask for one. So a stolen token that can only start workflows releases nothing. One that can also push to `master` could
change the workflow first, and whoever has the maintainer's whole account can approve: both leave a public commit or run, so read what you deploy. The
[release's notes](https://github.com/justin13888/symbolon/releases) say what changed, what it runs beside, and whether going back is possible, as [`CHANGELOG.md`](../CHANGELOG.md) does. They add how many lines and direct dependencies there are to audit, and the image's digest.

**The same source gives the same binary, byte for byte.** From 0.7 on, the workflow signs an image only once other machines have built its binaries again, without the container, and got the same. To
repeat that yourself, with [mise](https://mise.jdx.dev) and Docker or Podman:

```sh
git clone --branch VERSION https://github.com/justin13888/symbolon && cd symbolon
mise trust && mise install
IMAGE=ghcr.io/justin13888/symbolon@sha256:DIGEST VERSION=VERSION mise run reproduce
```

It prints both hashes, and fails if they differ. `ARCH=arm64` compares the other binary. This shows that GitHub's machines added nothing to the binary. It doesn't show that the source, Go, or a package that both
builds fetch is harmless.

## Updates of what it's built from

The maintainer of this repository sees to all of these. No update is merged by a machine.

| Update | When |
| --- | --- |
| One that fixes a known vulnerability in what's released, or in what builds it | At once, with a new release if the released version has it |
| Any other | Once it's a week old, so that others find a bad one first |

- **A scan runs every day,** without a push, over `master` and the last release. It turns red for a vulnerability in Go's standard library or a Go package that the code reaches, and for any in the packages that the pages
  use or are built with. It also turns red if it gets no answer.
- **Dependabot suggests the rest every week** as pull requests, for Go packages, the pages' packages, base images and GitHub's actions. They're only notices: the maintainer makes the same change as a commit on `master`, with
  `mise run ci` first, and Dependabot closes its own.
- **By hand, once a month:** the tools in `mise.toml`, from `mise outdated --bump`. Go, Node and pnpm are in the `Containerfile` too, and Go in `go.mod`. They change together, or the second build may differ.

**What the scan can't see** is a vulnerability in Node, pnpm, Go's compiler or a base image. None of those is in the released image, but each could change what's built.

GitHub stops the daily scan after 60 days without a commit, and writes to the maintainer first. **For your own servers,** watch the repository for security alerts, as [`SECURITY.md`](../SECURITY.md) says, and upgrade at once when one names your version.

## Monitoring

Scrape `/metrics` on the internal port. `/healthz` there says whether the database answers, and `/readyz` whether to [switch traffic](#what-the-answers-mean) to this server.

| Metric | Means |
| --- | --- |
| `symbolon_build_info{version}` | The version that runs |
| `symbolon_config_info{sha256}` | The configuration it loaded. Compare it with `sha256sum config.toml` of what was deployed |
| `symbolon_signing_key_info{kid,alg}` | Each signing key it loaded |
| `symbolon_logouts_total{app,result}` | What came of telling an app that a sign-in ended: `taken`, `failed` for each attempt that wasn't, or `missed` once symbolon gave up |
| `symbolon_events_total{event}` | Security events since the start. Each is also a JSON log line with the account's ID and the client's address |
| `symbolon_machine_secret_expires_timestamp_seconds{account}` | When the machine's last secret for this server ends. Not there if all its secrets are for others, or if it has keys |
| `symbolon_machine_key_used_timestamp_seconds{account,key}` | The same as the next, for a machine's key. `key` is its short name, the first 12 characters of its `x` |
| `symbolon_machine_secret_used_timestamp_seconds{account,secret}` | When the secret was last traded for a token at this server, or 0 if never. `secret` is its short name, the first 12 characters of its hash, as in the portal and the events |
| `symbolon_trail_entries`, `symbolon_trail_entries_limit` | How many entries [the audit trail](trail.md#how-much-is-kept) has, and may have |
| `symbolon_state_info{hash}` | Names what the server was told about accounts, passkeys and blocks. Equal on every server once they're in step |
| `symbolon_peer_in_step{peer}` | 1 if that server had the same when it last answered, and both can read all of it |
| `symbolon_peer_info{peer,version}` | The version that server says it runs. Empty for 0.6, or if it never answered |
| `symbolon_peer_attempt_timestamp_seconds{peer}` | When this one last tried. If it stands still, this server is what's broken |
| `symbolon_peer_trail_timestamp_seconds{peer}` | When it last said how far [its audit trail](trail.md#between-servers) goes, or 0 if never |
| `symbolon_peer_result{peer,result}` | 1 for how that went, 0 for the rest |
| `symbolon_waiting`, `symbolon_peer_waiting{peer}` | 1 if that server waits for `symbolon approve --baseline` |
| `symbolon_clashes` | Accounts that can't be used, since another has the same username or email. Change one of each |
| `symbolon_outdated` | 1 if this server has something that only a later version can read, in whatever line. Upgrade it |
| `symbolon_later_lines` | Signed lines that only a later version can read. If it isn't 0, [upgrade this server](peers.md#lines-of-a-later-version): what they say doesn't count here |

| `result` | Look at |
| --- | --- |
| `reached` | Nothing |
| `unreachable` | The network, the firewall, or whether that server runs |
| `unproven` | The address and `key` of that `[[peer]]`. If both are right, something else is answering for it |
| `refused` | The other server's log: this one's key or issuer |
| `outdated` | That server's version: upgrade it. All else went well. The event `peer_outdated` says so too |
| `failed` | This server's log. If the facts no longer fit in a message, sign a new `baseline` ([docs/peers.md](peers.md#how-servers-talk)). The other server then says `refused` |

Alert on any increase of these events:

| Event | Means |
| --- | --- |
| `refresh_reused` | An app's refresh token was used twice: it was copied, or the app lost an answer (see below) |
| `code_replayed` | A code was used twice |
| `proof_replayed` | Something an app signed, to prove itself or a key, arrived twice: it was copied, or the app sends the same one again |
| `logout_missed` | An app wasn't told in 3 days that someone's sign-in ended, or that all did if there's no `sid`. End their session at the app itself. Before that, `symbolon_logouts_total` counts `failed` |
| `machine_refused` | A machine got no token. The log has the short name of the secret or key if it's one of the account's, and the reason: `unknown`, `ended`, `for_another_server`, `from_another_address`, or for a machine with keys one that starts with `assertion_`, which are a machine that's set up wrong, a thief, or for `unknown` someone who guesses at its name, or [`too_many_tokens`](#known-limits). The machine is told only the last. An attempt that names no machine counts as `machine_unknown`, which needs no alert: anyone can make one up |
| `line_refused` | Someone tried a whole line that's expired, used, forged or out of order. Text that isn't a line counts as `line_malformed`, which needs no alert: anyone can send it |
| `peer_refused` | Something that isn't one of the other servers talks to this one as if it were, or one of them sends what no honest one would |
| `internal_error` | A fault of symbolon's or of its disk |
| `trail_full` | The [audit trail](trail.md#how-much-is-kept) takes no more until enough has expired. Raise its limit |
| `trail_failed` | It couldn't be written. The log says why, and it's tried again each second |
| `peer_trail_changed` | Another server's audit trail isn't what it was. If nobody restored a backup there, [take it for an attack](trail.md#what-the-others-notice) |
| `peer_silent` | Another server says nothing of its audit trail any more. It counts each minute |
| `peer_trail_full` | Another server's copies take [all their room](trail.md#what-it-cant-do). Raise `entries`, or ask why it has so many |

Alert too when the audit trail grows faster than people can use it, since [someone may be filling it](trail.md#what-a-flood-can-hide): `delta(symbolon_trail_entries[1d]) - delta(symbolon_trail_entries[1d] offset 1w) > 1000`. In the first week, and if Prometheus keeps less than that, compare with what you expect.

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

**For the line key and the link keys,** Ed25519 and ML-DSA-65 are in use together. Next is ML-DSA-87 with SLH-DSA as a third half, so that a flaw in lattices alone isn't enough. It waits until Go's
standard library has SLH-DSA: as of 1.27 it has only ML-DSA. It then comes as a new scheme with a new version of lines, and nobody makes a new passkey for it.

**What 3 to 5 kB per signature would touch:**

| Where | Fits? |
| --- | --- |
| symbolon's database, answers, request limits (32 kB of headers, 64 kB of body) and published keys | Yes, and a test sends such sizes |
| symbolon's cookies | They hold no signature |
| `DPoP` headers: about 7 kB with the key in it, and again for each request | At many proxies only just. nginx allows 8 kB per header line by default, and HAProxy 16 kB for all of them |
| `id_token_hint` in an address, 5 to 7 kB | At many proxies only just. Posting it to `/end_session` doesn't help: the answer sends the browser on to an address with it. Without it, people choose on symbolon's page whom to sign out |
| An app that keeps its ID token in a cookie | No: browsers stop at 4 kB per cookie |

## Known limits

- **Signing out or blocking reaches into an app only if the app takes part.** symbolon's tokens end at once, but an app with its own session keeps it
  until it next renews, unless it has a [`backchannel_logout_uri`](#apps-with-sessions-of-their-own). For any other, choose apps that renew, or short sessions in them.
- **Machines' tokens are bearer tokens if the machine has a secret** in place of keys, also if it sends a DPoP proof. Whoever steals one can use it for up to 10 minutes. A machine with keys only gets tokens that are bound to a key.
- **The addresses of a machine count when its token is made,** not when an app asks about it. After a change of that list, tokens from before go on until they end. A block ends them at once.
- **A machine gets no more than 100 tokens at once,** or what `machine_tokens` says, on each server. One that asks for a token for each call should keep it for its 10 minutes, or revoke it at `/oauth/revoke`.
- **An app keeps its access from the newest 100 of the times that one sign-in opened it.** That counts only those that it still has a refresh token or a working access token from. Once it has more, the next opening ends the oldest of them, as if the app
  had revoked its tokens, so its refresh token gets `invalid_grant`. The sign-in goes on, other apps and sign-ins lose nothing, and the app still hears when it ends. Renewing isn't opening, so an app that uses only what it got last in a browser loses nothing that it uses.
  Openings that it has no token from, as when another site sent the browser and the app didn't exchange the code, never end one that it has. The newest 100 of those stay too, so a code that waits for its app ends early only if 100 more openings come first. The person then has to open the app again.
  What a page showed only at an opening that ended no longer counts for `prompt=none`. Older versions keep them all, and the next opening at this one ends those past the limits.
- **Continuing on the page doesn't change whom `prompt=none` is about.** Without `id_token_hint`, that's the person of the newest sign-in in that browser that opened the app, for as long as it can be used there, even if the app has revoked its token.
  When someone else continues with an older sign-in, the page signs them in to the app, but its next `prompt=none` may get the person of the newest one instead, or `login_required`.
  So an app should name the person it has with `id_token_hint`, or at least refuse an answer with another `sub`. Opening it with a new use of a passkey makes that sign-in the newest.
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
- **A copied cookie passes for its device** in the portal until the next sign-in there, and in two cases for longer, [as "Devices" says](#devices). No browser but Chromium has a key for this that can't be copied.

### Not yet

[`standards.md`](standards.md#waiting) has the standards that wait, and those [decided against](standards.md#decided-against).

| Idea | Why it waits |
| --- | --- |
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
