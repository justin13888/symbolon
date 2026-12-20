# symbolon

A small OpenID Connect provider where people sign in with passkeys only.

![Signing in to an app, and the portal](docs/screenshot.jpg)

- **Apps come from a file.** Nothing at runtime can add one.
- **Accounts change by signed lines.** Each is made offline, pasted into the portal, and works once for 30 minutes. A
  server that's broken into can't make a valid one, and an old one can't undo a later change.
- **One portal** for people to manage their passkeys and sessions, and for admins to block someone.
- **Machines** get short tokens for one app, in return for a secret that ends.
- **A second server** can get a signed copy of the accounts. It can't change them, and has its own signing key.
- **Passkeys can't differ between servers:** only the portal adds or removes them. The second server has no portal, and
  each copy replaces the last one whole, so it can be behind but never different.

## Run

```sh
docker run -p 8080:8080 -v ./config:/etc/symbolon:ro -v symbolon:/data ghcr.io/justin13888/symbolon:VERSION
```

Without a command, the image runs `symbolon serve --config /etc/symbolon/config.toml`. `symbolon check` finds
what's wrong with a configuration, and `symbolon --help` lists the rest.

[`config.example.toml`](config.example.toml) describes every setting.
Put a TLS proxy in front that keeps the `Host` header and limits requests per address.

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

## Machines

`symbolon keygen secret` prints a secret, and the entry its account needs. The machine trades it for a token that
lasts 10 minutes and works at one app. Use one account per server: a secret works at both.

```sh
curl -u backup:SECRET -d grant_type=client_credentials -d audience=notes https://auth.example.com/oauth/token
```

The app checks the token at `/oauth/introspect` with its own ID and secret. The answer holds the account's ID,
username, groups and attributes, or only `"active": false`.

## Second server

The portal sends the copy on every change and once a minute. First, each side proves who it is:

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

## Operate

The internal port serves `/healthz` and `/metrics`. Every security event is a JSON log line and a count in
`symbolon_events_total`; accounts appear by ID only. `symbolon_machine_secret_expires_timestamp_seconds` says when each
machine needs a new secret.

Keep the clocks right on both servers and where lines are signed. Lines count in the order they were signed, so one
more than 5 seconds ahead is refused, and a block made while the portal's clock is ahead holds lines off until then.

All state, accounts included, is in one SQLite file: back it up. A restored copy also
brings back whatever was blocked or removed since, so repeat those changes. Run one server on it; a new version can start beside it before the old one stops,
on the same machine. SQLite isn't safe over a network file system.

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

`ui` holds the pages: plain TypeScript, with types generated from the API's description.

## License

[Apache-2.0](LICENSE)
