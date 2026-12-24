# symbolon

> A small OpenID Connect provider where people sign in with passkeys only.

![Signing in to an app, and the portal](docs/screenshot.jpg)

- **Apps come from a file.** Nothing at runtime can add one.
- **Accounts change by signed lines.** Each is made offline, pasted into the portal, and works once, for minutes. The
  server can't make a valid one, and an old one can't undo a later change.
- **One portal** for people to manage their passkeys and sessions, and for admins to block someone.
- **Machines** get short tokens for one app, in return for a secret that ends.
- **Apps prove themselves with a key,** push their requests and bind their tokens to a key, as [FAPI 2.0](docs/standards.md) asks. One
  that can't needs a named exception.
- **A second server** can get a signed copy of the accounts. It can't change them, and has its own signing key.
- **Passkeys can't differ between servers:** only the portal adds or removes them. The second server has no portal, and
  each copy replaces the last one whole, so it can be behind but never different.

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

## Accounts

Whoever holds the line key signs each change, on any machine. Paste the line into the portal's `/line` page.

```sh
symbolon line --key line.key --portal https://account.example.com set-account ada.toml
symbolon line --key line.key --portal https://account.example.com add-passkey ada@example.com
```

| Command | The line |
| --- | --- |
| `set-account` | Saves an account, new or changed, from a file like [`account.example.toml`](account.example.toml) |
| `add-passkey` | Adds a passkey: the first one, or after losing one |
| `start-over` | Replaces every passkey with a new one, and lifts a block: after a theft |
| `unblock` | Lifts a block |
| `remove-account` | Removes an account with everything it has |

A line that lets someone in, `add-passkey` or `start-over`, works for 5 minutes, and the others for 30. `--valid` sets
another time, up to 30 minutes.

## Secrets

`symbolon keygen app` makes a key for an app, and prints the public half to configure. The app signs with the private half, which
the server never needs.

`symbolon keygen secret` makes a secret for a machine, or for an app that can't use a key, and prints the hash to configure. The server never needs
the secret itself. Don't choose one yourself: the hash protects only a random one.

## Machines

A machine has an account with the hash of its secret. The machine trades it for a token that
lasts 10 minutes and works at one app. Use one account per server: a secret works at both.

```sh
curl -u backup:SECRET -d grant_type=client_credentials -d audience=notes https://auth.example.com/oauth/token
```

The app checks the token at `/oauth/introspect` with its own ID and secret. The answer holds the account's ID,
username, groups and attributes, or only `"active": false`.

## Apps on people's devices

A mail client can't keep a secret. With `public = true` it proves itself with PKCE alone, unless it also uses DPoP, and may name the server its tokens
are for as its `audience`. That server asks `/oauth/introspect` about each token, as above, and is told whose it is and
what for. To any other app that asks, the token is worth nothing. Whoever holds one can read `/userinfo` with it, and end a
public app's access at `/oauth/revoke`, which is where an app gives up its own.

## Second server

The portal sends the copy on every change and once a minute, and shows everyone signed in whether the second server answers
and has every change. First, each side proves who it is:

- **The replica** signs the connection with its own key, which the portal's configuration names. Until then the portal
  sends nothing, so a wrong address, a redirected name or someone in between learns nothing.
- **The portal** signs the connection the same way, and each copy for that one replica. The replica takes nothing from
  anyone else, and refuses an older copy.

Both signatures are Ed25519 and ML-DSA-65 together, and the link is TLS 1.3 with X25519MLKEM768 only. It uses no
certificate authority: its certificate is a throwaway, classical, and trusted by neither side. Anyone who can reach
the replica's port can get a proof of who it is, but nothing else, so open it to the portal only.

```sh
symbolon keygen hybrid > own.key   # on each server, its own
symbolon public --key own.key      # goes in the other server's configuration
```

## Develop

| Command | Does |
| --- | --- |
| `mise install` | Install the tools and git hooks |
| `mise run build` | Build the pages and `bin/symbolon` |
| `mise run test` | Run the tests |
| `mise run api` | Update `ui/openapi.json` after changing the API |
| `mise run screenshot` | Retake the picture above |
| `mise run ci` | Everything CI runs |

| Package | Holds |
| --- | --- |
| `accounts` | What an account is |
| `config` | The server and its apps |
| `hybrid` | Ed25519 and ML-DSA-65 signatures, both required |
| `line` | Signed lines |
| `store` | SQLite: accounts, passkeys, sessions, grants |
| `passkey` | WebAuthn ceremonies |
| `provider` | OpenID Connect, on `zitadel/oidc`, and tokens for machines |
| `snapshot` | The copy to the second server, and the link it takes |
| `web` | The pages' API, on `huma` |

`docs/standards` holds the standards as published. A test fails if one changes, or if `docs/standards.md` names a test that isn't there.
[`docs/conformance.md`](docs/conformance.md) has the results of the OpenID Foundation's test suite, and how to run it.

`ui` holds the pages: plain TypeScript, with types generated from the API's description.

## License

[Apache-2.0](LICENSE)
