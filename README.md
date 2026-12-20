# symbolon

A small OpenID Connect provider where people sign in with passkeys only.

- **Apps and people come from files.** Nothing at runtime can add either.
- **One portal** for people to manage their passkeys and sessions, and for admins to block someone.
- **A second server** can get a signed copy of the passkeys. It can't change them, and has its own signing key.
- **Recovery** is one signed line of text, made offline, that works once for 30 minutes.

## Run

```sh
mise run build
bin/symbolon check -config config.toml
bin/symbolon serve -config config.toml
```

[`config.example.toml`](config.example.toml) and [`people.example.toml`](people.example.toml) describe every setting.
Put a TLS proxy in front that keeps the `Host` header and limits requests per address.

## Recover

A person's first passkey, a lost one and a lifted block all take a line from whoever holds the recovery key:

```sh
bin/symbolon recover -key recovery.key -portal https://account.example.com -email ada@example.com
bin/symbolon recover -key recovery.key -portal https://account.example.com -email ada@example.com -purpose unblock
```

They paste it into the portal's `/recover` page.

## Operate

The internal port serves `/healthz` and `/metrics`. Every security event is a JSON log line and a count in
`symbolon_events_total`; people appear by ID only.

Two versions can run on one database, so a new one can start before the old one stops.

## Develop

| Command | Does |
| --- | --- |
| `mise install` | Install the tools and git hooks |
| `mise run test` | Run the tests |
| `mise run ci` | Everything CI runs |

| Package | Holds |
| --- | --- |
| `config` | The server, app and people files |
| `hybrid` | Ed25519 and ML-DSA-65 signatures, both required |
| `recovery` | Recovery lines |
| `store` | SQLite: passkeys, sessions, grants |
| `passkey` | WebAuthn ceremonies |
| `provider` | OpenID Connect, on `zitadel/oidc` |
| `snapshot` | The copy to the second server |
| `web` | The pages |
