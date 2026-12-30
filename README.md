# symbolon

[![HAI Scale: A1 — Mostly automated](https://haiscale.amolven.com/badge/A1.svg)](https://haiscale.amolven.com/A1/)

> A small OpenID Connect provider where people sign in with passkeys only.

![Signing in to an app, and the portal](docs/screenshot.jpg)

What stands out:

- **The key that lets people in is on no server.** Every account and passkey needs its signature, and no server can make a valid one.
- **An admin approves what a change says, on another machine.** They fill in a form in the portal, and `symbolon approve` shows it beside what was signed before, whose signatures it checks itself, asks, and signs exactly that.
- **Servers share people without a shared database, and without trust.** Each works alone. One that's taken over can lock people out everywhere, but lets nobody in elsewhere, [with three exceptions](docs/goals.md#2-a-server-thats-taken-over-lets-nobody-in-elsewhere):
  a machine's secret for several servers that was sent to it, an admin who approves what it made up, and a new or restored server that has only its word for who was removed.
- **Two kinds of cryptography at the root.** Each such signature is Ed25519 and ML-DSA-65 together, so whoever forges one has broken both.
- **FAPI 2.0 by default.** Apps prove themselves with a key, push their requests and bind their tokens to a key. One that can't needs a named exception. [Each standard is listed rule by rule](docs/standards.md): what it does, with a test that shows it, and what it doesn't.

[`docs/goals.md`](docs/goals.md) has all it promises, each with its exceptions and the tests that try to break it.

It also has **a portal,** for people to manage their passkeys and sessions, and for admins to edit accounts and block someone. **Apps come from a file,** and nothing at runtime can add one. **Machines** get short tokens for one app,
which work only with a key.

## Run

```sh
docker run -p 8080:8080 -v ./config:/etc/symbolon:ro -v symbolon:/data ghcr.io/justin13888/symbolon:VERSION
```

Without a command, the image runs `symbolon serve --config /etc/symbolon/config.toml`. `symbolon check` finds
what's wrong with a configuration and warns about each weaker choice in it, and `symbolon --help` lists the rest.

[`config.example.toml`](config.example.toml) describes every setting, and [`docs/standards.md`](docs/standards.md) lists what it does of each
standard.

## Deploy

[`docs/deployment.md`](docs/deployment.md) says what symbolon needs around it, such as a TLS proxy that limits requests,
whom it trusts with what, how to swap versions, how to verify an image, and what to monitor. Read it first.

**Found a vulnerability?** [`SECURITY.md`](SECURITY.md) says how to report it in private. [`CHANGELOG.md`](CHANGELOG.md) has what each release changes.

## Accounts

An admin changes, adds or removes an account in the portal. That changes nothing yet: it waits there for 30 minutes. Then, on a
machine that has the line key:

```sh
symbolon approve --key line.key --server https://account.example.com
```

It fetches what waits at the portal, or at each one if you give more, shows each change beside what was signed before, whose signatures it checks itself, asks about it, and sends what
it signed back. Servers without a portal get it from the others. The portal's page then goes on by itself. **What's new in a change, and who asked for it, is the portal's word:** approve only what that admin wants. **A new passkey needs
this too.** Approve one only while that person is asking you: whoever holds it can be them.

| Option | For |
| --- | --- |
| `--key -` | Reading the key from standard input |
| `--server https://account.example.com=http://localhost:8080` | A portal that's reached in another way, such as a tunnel |
| `--show`, then `--approve HASH` | A program that asks in a dialog of its own |
| `--request FILE` | A request that was copied from the portal, if it can't be reached. Prints the line to paste at `/line` |
| `--baseline https://account.example.com` | Signing every account and passkey at once, with a new line key or for a server that waits |

**With no account yet, or nobody who can sign in,** sign a line and paste it at the portal's `/line` within 30 minutes:

```sh
symbolon line --key line.key --rp-id example.com set-account ada.toml        # like account.example.toml
symbolon line --key line.key --rp-id example.com invite ada@example.com      # lets them make a passkey, which then waits for approval
```

`invite --start-over` replaces all their passkeys and lifts a block, and `remove-account` takes an account's ID.

## Secrets

`symbolon keygen app` makes a key for an app or a machine, and prints the public half to configure. The app or machine signs with the private half,
which the server never needs.

`symbolon keygen secret` makes a secret for one that can't use a key, and prints the hash to configure. The server never needs
the secret itself. Don't choose one yourself: the hash protects only a random one. Each starts with `symbolon_secret_`, so that [scanners](docs/deployment.md#finding-leaked-secrets) can find one that leaked.

## What an app should log

Each ID token has a `sid`, which names the sign-in to that app. It stays the same when the app renews, and each app gets another one, so two apps can't tell by it that they have the same person.

**Write it into the app's own log,** with every sign-in and every change that someone makes, and the address that it came from. If something went wrong there, that one value leads to who it was, on which device and with which passkey: symbolon's log has it in the event `app_opened`, beside the
account's ID, the session, the [device](docs/deployment.md#devices), and the passkey, named by the first 16 characters of the SHA-256 of its ID.

```sh
grep '"sid":"SID"' symbolon.log
symbolon audit --config config.toml --session SID
```

**Except where a version before 0.7.0-rc.2 opened the app,** also one that ran beside this one during a swap. Once such a sign-in is renewed, its ID tokens have a `sid` that no line has. Go by their `sub`, the account's ID, and the time instead,
until the person opens the app again.

**When someone is blocked or signs out,** symbolon tells each app that has a [`backchannel_logout_uri`](docs/deployment.md#apps-with-sessions-of-their-own), by the same `sid`.

**symbolon keeps this for a year,** also after the sign-in has ended, in [an audit trail](docs/trail.md) of all that happened. The second command above reads it, and shows if anyone changed it. If the app's log is kept for longer, keep symbolon's too.

## Machines

A machine has an account with its public key, and gets tokens that last 10 minutes and work at one app. It proves itself like an app with `keys` does,
so a library for that does it. The request goes to `/oauth/token`, and has:

- `grant_type=client_credentials`, and `audience` with the ID of the app;
- a `client_assertion` ([RFC 7523](docs/standards.md#rfc-7523-jwts-that-prove-an-app)), signed with the key. Its `iss` and `sub` are the machine's username, and its `aud` is the issuer, such as `https://auth.example.com`.
  So a server can't use at another what it was sent, and one key does for all servers;
- a DPoP proof ([RFC 9449](docs/standards.md#rfc-9449-dpop)). The token works only with that proof's key, which can be the same or one that the machine makes at each start.

Two keys can overlap while they change over.

**The account says where the machine calls from:** its addresses or networks, or `anywhere` if that can't be said. A stolen key or secret is worth nothing from another address. Behind a proxy, that takes [`trusted_proxies`](docs/deployment.md#what-the-deployment-must-provide).

**The app checks the token** at `/oauth/introspect`, with its own credentials. The answer holds the account's ID, username, groups and attributes, and `"machine": true`, or only `"active": false`. With `"token_type": "DPoP"`, the app must also
check the request's proof against the key that `cnf` names. [One that doesn't takes a stolen token](docs/deployment.md#known-limits).

A machine that's done early ends its token at `/oauth/revoke`, and proves itself there in the same way.

### Machines that can't use a key

Such a machine has a secret in place of keys, never both, and its account says `legacy_without_dpop = true`. Whoever sees the secret can be the machine, and its tokens work for whoever steals them.

- **A secret names the servers it works at,** and ends within 400 days. Two can overlap while it changes over: the portal and [a gauge](docs/deployment.md#monitoring) say when each was last used. Give each server a secret of its own, since
  each learns the ones that it's sent.

```sh
curl -u backup:SECRET -d grant_type=client_credentials -d audience=notes https://auth.example.com/oauth/token
```

## Apps on people's devices

A mail client can't keep a secret. With `public = true` it proves itself with PKCE alone, unless it also uses DPoP, and may name the server its tokens
are for as its `audience`. That server asks `/oauth/introspect` about each token, as above, and is told whose it is and
what for. To any other app that asks, the token is worth nothing. Whoever holds one can read `/userinfo` with it, and end a
public app's access at `/oauth/revoke`, which is where an app gives up its own.

## Several servers

Each has its own name, signing keys, apps and sessions, and the same `rp_id` and `line_key`. They tell each other about accounts, passkeys and blocks
at once, and check on each other every minute. Everyone signed in sees whether each server answers and has every change.
[`docs/peers.md`](docs/peers.md) has the rules, and what an attacker can do with each part.

- **Both ends prove who they are,** by signing the connection with a key that the other's configuration names. Until then nothing is sent.
- **Each checks the line key's signature** on whatever lets someone in, whoever passed it on. A block or a removed passkey needs none, and wins.

Both signatures are Ed25519 and ML-DSA-65 together, and the link is TLS 1.3 with X25519MLKEM768 only. It uses no
certificate authority: its certificate is a throwaway, classical, and trusted by neither side. Anyone who can reach
the port can get a proof of who the server is, but nothing else, so open it to the other servers only.

```sh
symbolon keygen hybrid > link.key   # on each server, its own
symbolon public --key link.key      # goes in the others' configurations
```

## Develop

| Command | Does |
| --- | --- |
| `mise install` | Install the tools and git hooks |
| `mise run build` | Build the pages and `bin/symbolon` |
| `mise run test` | Run the tests |
| `mise run exercise` | Play an attacker among ordinary use, for [someone to investigate](docs/exercise.md) |
| `mise run last-release` | Run the last release beside this version. Needs `gh`, and Docker or Podman |
| `mise run last-candidate` | The same with the last release candidate, built again from its commit. Needs Docker or Podman |
| `IMAGE=… VERSION=… mise run reproduce` | Build an image's binary again and compare. Needs Docker or Podman |
| `mise run fuzz` | Search for input that breaks what strangers send, for `FUZZTIME` (10s) each |
| `mise run vuln` | Look for known vulnerabilities. GitHub does so every day |
| `mise run api` | Update `ui/openapi.json` after changing the API |
| `mise run screenshot` | Retake the picture above |
| `mise run ci` | Everything CI runs |

**`master` isn't a release:** a schema step may change until a release has it, and a start on a database that had the old one is then refused with "this isn't a database of symbolon's", so go back to
[the snapshot from before that upgrade](docs/deployment.md#the-snapshot-before-an-upgrade), with the steps for [a restored backup](docs/deployment.md#after-restoring-a-backup).

| Package | Holds |
| --- | --- |
| `accounts` | What an account is |
| `config` | The server and its apps |
| `hybrid` | Ed25519 and ML-DSA-65 signatures, both required |
| `facts` | Signed lines, what only keeps people out, and what they come to together |
| `approve` | What `symbolon approve` fetches, checks, shows and signs |
| `store` | SQLite: accounts, passkeys, sessions, grants |
| `passkey` | WebAuthn ceremonies |
| `provider` | OpenID Connect, on `go-jose`, and tokens for machines |
| `peers` | What servers tell each other, and the link it takes |
| `web` | The pages' API, on `huma` |
| `server` | All of these put together, and what listens where |
| `telemetry` | Metrics and security events |
| `testkit` | People, keys and virtual passkeys for the tests. No binary has it |

`docs/standards` holds the standards as published. A test fails if one changes, or if [`docs/goals.md`](docs/goals.md) or [`docs/standards.md`](docs/standards.md) names a test that isn't there.
[`docs/conformance.md`](docs/conformance.md) has the results of the OpenID Foundation's test suite, and how to run it.

`ui` holds the pages: plain TypeScript, with types generated from the API's description.

## Contribute

**Open an issue,** with one of the forms. There are no pull requests: changes go straight to `master` as small commits. GitHub tests the last one of each push, unless the next push comes first, and a release needs a run that passed on its own commit. [`CLAUDE.md`](CLAUDE.md) has the rules
for a change, which hold for people too.

**There's one maintainer,** [@justin13888](https://github.com/justin13888). Nobody else can change this repository, read what's reported in private, or approve a release.

## License

[Apache-2.0](LICENSE)
