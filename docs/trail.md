# The audit trail

Each server writes down what happens at it: every sign-in, every app someone opens, every token, every change, and what was refused. It's for after something was stolen: what did they do with it, from when on, and with whose session?

It's in the server's own database, apart from the sessions, and outlives them. People see their own history in the portal, and admins everyone's. That an admin looked is in it too.

## Reading and checking it

```sh
symbolon audit --config config.toml > trail.jsonl            # everything, while the server runs
symbolon audit --copy trail.jsonl --account 1                # from that copy, anywhere, without a server
symbolon audit --config config.toml --device ID --since 2026-10-01T00:00:00Z
```

It prints one entry in each line, as JSON, oldest first. That's plain ASCII, so nothing that a stranger's browser calls itself can change what a terminal shows. `--account`, `--device`, `--passkey`, `--session`, `--address`, `--since` and `--until` choose, and can be combined. `--session` also takes the `sid` from an app's log.

**It always checks the whole trail,** whatever it prints. Each entry has the hash of the one before, so one that was changed, removed or put in between shows, and so do missing ones at the end. The command then says `WRONG:` and fails. A copy can be
checked if it was printed without a filter: its last line says where it must end.

**This doesn't stop whoever owns the server.** They can write a new trail from the start, hashes and all. So copy it elsewhere, often: an older copy shows what was changed since. That other servers notice by themselves
[comes next](https://github.com/justin13888/symbolon/issues/23).

## Following something stolen

| What happened | Start with |
| --- | --- |
| Someone used a synced passkey on a machine of theirs | `--account`, and look for `signed_in` with `new_device`. Then `--device` with that one's has all they did, apart from the owner's own |
| An unlocked device was stolen | End its sessions, then `--device` and `--since` the theft. Apps that go on by themselves show as `token_renewed` and `token_used`, whose `last` is there once the session has ended, or within a day |
| A cookie was copied | `--session`: one session then has two addresses in `client`, or two browsers in `agent` |
| Someone tries to get in | `sign_in_failed` has the `reason`, and `app_refused` who has no access to the app. A `passkey_asked` with nothing after it was abandoned |
| Someone changed things with a stolen session | `--session`. `change_asked` and `account_saved` for the same change have the same `change`, so without the second, nobody approved it |
| An app's log shows something odd | `--session` with its `sid`. `app_opened` there has the session, the device and the passkey |

## What an entry has

`number`, `before` (the hash of the entry with the number before), `id`, `time` and `server`, then what's known of:

| Field | Means |
| --- | --- |
| `event`, `cause` | What happened, and the `id` of the first entry from the same request |
| `person`, `by` | Whose account it's about, by ID, and who did it if that's not the same: an account, an app, or `idle` |
| `unknown` | There was no such account or app at the time, so whoever sent it may have made that up |
| `session`, `device`, `new_device`, `portal` | In which session, on which [device](deployment.md#devices), whether that was its first sign-in, and whether it was at the portal |
| `passkey`, `synced`, `verified` | Which passkey was used for it, or began the session: the first 16 characters of the SHA-256 of its ID. Whether it can be on other devices too, and whether its device checked who holds it |
| `app`, `sid`, `request`, `redirect` | The app, what it calls the session, its sign-in request, and where that leads |
| `secret`, `key` | The short name of a machine's, as in the logs |
| `client`, `agent` | The address it came from, or with `times` maybe only its IPv6 network, and what the program there calls itself. For a token, that's the app's own server |
| `peer` | Another server |
| `purpose`, `reason` | What a passkey or line was for, and why something was refused, as in [`symbolon_app_refusals_total`](deployment.md#what-is-really-used) |
| `target` | The session, device, passkey or person that it was done to. One that was only asked for isn't there, since it can be made up |
| `change`, `was`, `is` | Names the change of an account, and what differs before and after |
| `times`, `first`, `last` | It stands for so many more that weren't listed, alike in all that it has. `cause` was the first of them |
| `version` | Which version started or stopped |

**No token, code, cookie, link or key is ever in it,** nor a hash of one. It does have names, emails and attributes from changed accounts, and addresses.

## Events

Those with a CAEP or RISC name mean the same as [that event](https://openid.net/specs/openid-caep-1_0-final.html) of the OpenID Foundation's.

| Event | Means | CAEP or RISC |
| --- | --- | --- |
| `passkey_asked` | A prompt was shown | |
| `signed_in` | A passkey began a session | `session-established` |
| `sign_in_failed` | An answer was refused: `prompt_gone`, `other_prompt`, `unreadable`, `unknown_passkey`, `wrong_answer` or `blocked`. Only for the last is it proven who it was. Also for a passkey that should confirm something in the portal | |
| `sign_in_canceled` | Someone went back to the app instead | |
| `app_opened` | A session signed in to an app, or a machine got a token for it | `session-presented` |
| `app_refused` | Someone signed in, but may not use the app | |
| `portal_used` | Someone opened the portal, or with `purpose` `history`, an admin read a history | `session-presented` |
| `token_issued`, `token_renewed`, `token_used`, `token_revoked` | An app traded a code or refresh token, asked symbolon about a token, or gave its access up. Without asking, an app can use a token until it ends, and only the app knows | |
| `app_request_refused` | An app's request, token or proof was refused | |
| `code_replayed`, `refresh_reused`, `proof_replayed` | Something that works once came again | |
| `machine_refused`, `machine_unknown` | Someone named a machine and didn't prove to be it, or named none | |
| `session_ended` | Someone asked for the end of a session, or of a device's or browser's | |
| `session_closed` | A session is gone before its time, whatever ended it | `session-revoked` |
| `everything_ended` | `symbolon end-sessions` ran | |
| `logout_taken`, `logout_missed` | An app was told that a session ended, or never took it | |
| `change_asked`, `change_canceled` | A change of an account, a passkey or a link was asked for, or withdrawn | |
| `line_used`, `line_refused`, `line_malformed`, `approver_refused` | A signed line was entered or refused, or someone who isn't the approver asked as if | |
| `account_saved` | An account was approved | `token-claims-change` |
| `account_removed` | | `account-purged` |
| `person_blocked`, `person_unblocked` | | `account-disabled`, `account-enabled` |
| `passkey_added`, `passkey_removed`, `passkey_renamed` | | `credential-change` |
| `device_renamed` | The names of devices are for their owner alone, so they aren't here | |
| `peer_refused`, `peer_failed`, `peer_outdated` | As in [Monitoring](deployment.md#monitoring) | |
| `internal_error` | A fault of this server's. The log says which | |
| `server_started`, `server_stopped` | A start without a stop before it was a crash, which loses the last second and what was only counted since | |
| `older_version` | [A version without a trail](#beside-an-older-version) had the database, started, or changed an account | |
| `trail_shortened`, `trail_full`, `trail_missed`, `trail_failed` | [What happened to the trail itself](#how-much-is-kept) | |

## How much is kept

An entry stays for a year, and up to a day longer. What it says of a person goes with it, not with their account. There may be 500,000, which take about 400 MB. That's enough for about 20 people for a year, if each opens five apps every day on two devices, and the apps renew and ask all day long: such a
person makes about 60 entries a day. If strangers try things all year too, it's enough for half as many. A machine that gets a token every hour makes 9,000 a year. [`config.example.toml`](../config.example.toml) has the settings for both, under `[trail]`.

**Once it's full, it takes no more until a hundredth has expired.** Nothing is deleted before its time, and everyone still signs in. The event `trail_full` says so: raise `entries`. `symbolon_trail_entries` shows it coming.

**The trail never keeps anyone out.** Entries wait in memory and are written once a second, all in one go. If that fails, `trail_failed` says so, and they're tried again. Up to 1,000 can wait. Beyond that they're lost, as is what's new while 10,000 different entries are remembered. `trail_missed` says how many events that were.

**Nobody can fill it quickly.** If exactly the same happens again within an hour, one entry at its end says how often. For `token_used` and `token_renewed` that's a day, or until the session is closed. The same goes for what's beyond a limit:

- **Someone signed in** can cause 100 different entries of each event within an hour. After that, only what comes from another session, device, address, app or passkey is listed, or is done to another target or person. For IPv6, the first 48 bits
  count as the address. After 400 of those too, which takes a passkey or hundreds of networks, still each app is, and each reason of a refusal.
- **Strangers** can cause 30 of each event, all together. From half full on, only the first is listed.

So a flood can hide which attempts a stranger made, but not how many. With a stolen session alone, nobody can hide which apps they opened, or in which session, and hiding from where takes hundreds of networks. What exactly they asked for can be hidden, by
asking for a hundred other changes of the same account first, but not what was approved.

## Beside an older version

0.7.0-rc.1 and 0.6.1 know nothing of the trail, also when they share the database during a swap or after going back. It stays whole, and what they do is a gap in it. The database itself notes when one ran, and which sessions ended before their time.
That gets in once this version runs again.

| `older_version` | Means |
| --- | --- |
| Right after an upgrade | One had this database until then. It may still run, and nothing more says so, until it's stopped |
| Later | One started then, or changed an account, a passkey or a block |

**The gap lasts from there until that version was stopped,** which only its own log says. If this version was stopped meanwhile, it lasted at most until the next `server_started`. What happened at the older version is unknown but for its log: who signed in,
which apps they opened, and what it refused.
