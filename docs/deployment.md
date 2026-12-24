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
| `legacy_without_pkce` | one app | A stolen code can be slipped into someone else's sign-in at that app. A `plain` challenge is refused even so |
| `public` | one app | Any program on a person's device can claim to be the app. The person still has to press Continue, every time |
| `allow_long_session`, for over 24h | one app, or all | A stolen session lasts as long |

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
| **An app's secret** | Act as the app: use a code or refresh token stolen from it, and check machine tokens for it. It signs nobody in |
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
- **Correct clocks.** A line signed more than 5 seconds ahead of the portal's clock is refused, and so is a copy more than 2 minutes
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
3. Wait until the lines signed since the backup have expired, at most 30 minutes: the server has forgotten which were used.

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

| Upgrade | What people notice |
| --- | --- |
| 0.3 to 0.4 | Access tokens from the other version don't work, so a sign-in during the swap may need a second try. Portal sign-ins over 15 minutes old end; apps stay signed in |
| 0.4.0 to 0.4.1 | An app that asks for a fresh passkey (`prompt=login` or `max_age`) may ask for it twice during the swap. A `/line` page that was already open needs a reload |

Upgrading from 0.4.0-rc.5 or before signs people out of the portal if they signed in there over 15 minutes ago.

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
| `symbolon_signing_key_info{kid}` | Each signing key it loaded |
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
| `line_refused` | Someone tried a whole line that's expired, used, forged or out of order. Text that isn't a line counts as `line_malformed`, which needs no alert: anyone can send it |
| `snapshot_refused` | Something other than the portal talks to the replica, or the clocks differ |
| `stale_replica` | The replica turned someone away for its old copy |
| `internal_error` | A fault of symbolon's or of its disk |

**Watch the keys from outside.** Fetch `/keys` through the public address, and compare the `kid`s and keys with those you deployed.
That shows a key, a proxy or a name that was swapped, which nothing on the server itself can be trusted to tell.

## Known limits

- **Signing out or blocking doesn't reach into apps.** symbolon's tokens end at once, but an app with its own session keeps it
  until it next renews. Choose apps that renew, or short sessions in them.
- **A lost answer to a renewal ends the app's access.** Each refresh token works once. If an app uses one twice, because it
  never got the answer or sent two requests at once, that looks the same as a theft, and what the sign-in gave out ends. The
  person is sent back to symbolon, where one click continues if their sign-in there still lasts.
- **Signatures on ID tokens are classical** (RS256), as are most passkeys. They must hold only while in use, so a later quantum
  computer gains nothing from recorded ones. Lines and copies are signed with Ed25519 and ML-DSA-65 together.
- **Adding a passkey where one already is can replace it.** The device decides that, and symbolon isn't told, so the old one
  stays listed. Before creating it, the page says to choose another place. symbolon doesn't tell the browser which passkeys
  exist, because macOS then hides Apple Passwords.
- **A stolen browser cookie works** until the sign-in ends, at every app the person may use.

### Not yet

| Idea | Why it waits |
| --- | --- |
| Apps that sign in with a key (`private_key_jwt`) | Few self-hosted apps support it, and it's a lot of code |
| Telling apps of a sign-out (back-channel logout) | The same |
| Keys in an HSM or TPM | It needs cgo and drivers. It stops a key from being copied, not from being used by whoever has the host |

### Decided against

| Idea | Why |
| --- | --- |
| ES256 by default, or per app | RSA-3072 isn't the weak point, ES256 is no more post-quantum, and OpenID Connect requires RS256 |
| A signed list of signing keys | A server that can swap its keys can also sign with the real one, and only a monitor would read the list. Compare the keys from outside instead |
| A command that watches the servers | A monitor you already run does it, as above |
| Rate limits in symbolon | The proxy does it better, for every service |
| PROXY protocol | `X-Forwarded-For` does the same without a second parser in front of everything |
| Tying a line to one browser | Whoever makes it doesn't know the browser. It works once, and for 5 minutes if it lets someone in |
| Accepting a used refresh token for a while | A thief would get the same grace |
