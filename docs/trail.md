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
| `person`, `by` | Whose account it's about, by ID, and who did it if that's not the same: an account, an app or whoever has its token, or `idle` |
| `unknown` | There was no such account or app at the time, so whoever sent it may have made that up |
| `session`, `device`, `new_device`, `portal` | In which session, on which [device](deployment.md#devices), whether that was its first sign-in, and whether it was at the portal |
| `passkey`, `synced`, `verified` | Which passkey was used for it, or began the session: the first 16 characters of the SHA-256 of its ID. Whether it can be on other devices too, and whether its device checked who holds it |
| `app`, `sid`, `request`, `redirect` | The app, what it calls the session, its sign-in request, and where that leads |
| `secret`, `key` | The short name of a machine's, as in the logs |
| `client`, `agent` | The address it came from, or with `times` maybe only its IPv6 network, and what the program there calls itself. For a token, that's the app's own server |
| `peer` | Another server, or the one at the other end of a join |
| `purpose`, `reason` | What a passkey or line was for, and why something was refused, as in [`symbolon_app_refusals_total`](deployment.md#what-is-really-used) |
| `target` | The session, device, passkey or person that it was done to, or the server of a join. One that was only asked for isn't there, since it can be made up |
| `change`, `was`, `is` | Names the change of an account, and what differs before and after |
| `times`, `first`, `last` | It stands for so many more that weren't listed, alike in all that it has. `cause` is an entry like them |
| `version` | Which version started or stopped |

**No token, code, cookie, link or key is ever in it,** nor a hash of one. It does have names, emails and attributes from changed accounts, the names that people give their passkeys, and addresses.

## Events

Those with a CAEP or RISC name mean the same as [that event](https://openid.net/specs/openid-caep-1_0-final.html) of the OpenID Foundation's.

| Event | Means | CAEP or RISC |
| --- | --- | --- |
| `passkey_asked` | A prompt was shown | |
| `signed_in` | A passkey began a session | `session-established` |
| `sign_in_failed` | An answer was refused: `prompt_gone`, `other_prompt`, `unreadable`, `unknown_passkey`, `wrong_answer`, `blocked` or `another_account`. Only for `blocked` is it proven whose account it was. Also for a passkey that should confirm something: `person` is then who is signed in, and `another_account` means that the passkey is right, but not theirs | |
| `sign_in_canceled` | Someone went back to the app instead | |
| `app_opened` | A session signed in to an app, or a machine got a token for it. With `by`, the app asked for that without a page | `session-presented` |
| `app_refused` | Someone signed in, but may not use the app | |
| `portal_used` | Someone opened the portal, or with `purpose` `history`, an admin read a history | `session-presented` |
| `token_issued`, `token_renewed`, `token_used`, `token_revoked` | An app traded a code or refresh token, asked symbolon about a token, or gave its access up, or a machine did. Without asking, an app can use a token until it ends, and only the app knows | |
| `app_request_refused` | An app's request, token or proof was refused | |
| `code_replayed`, `refresh_reused`, `proof_replayed` | Something that works once came again | |
| `machine_refused`, `machine_unknown` | Someone named a machine and didn't prove to be it, or named none. With `secret` or `key`, what they sent was right, but not for now, here or their address | |
| `session_ended` | Someone asked for the end of a session, or of a device's or browser's | |
| `device_joined` | Someone's passkey said that two devices are the [same browser](deployment.md#one-device-at-several-servers-beta). There's one at each end, and `peer` is the other | |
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
| `server_started`, `server_stopped` | A start without a stop before it was a crash, which loses what waited to be written and what was only counted since | |
| `older_version` | [A version without a trail](#beside-an-older-version) had the database, started, or changed an account | |
| `trail_shortened`, `trail_full`, `trail_missed`, `trail_failed` | [What happened to the trail itself](#how-much-is-kept) | |

## How much is kept

An entry stays for a year, and up to a day longer. What it says of a person goes with it, not with their account. There may be 500,000, which take about 400 MB. That's enough for about 20 people for a year, if each opens five apps every day on two devices, and the apps renew and ask all day long: such a
person makes about 60 entries a day. If strangers try things all year too, it's enough for half as many. A machine that gets a token every hour makes 9,000 a year. [`config.example.toml`](../config.example.toml) has the settings for both, under `[trail]`.

**Once it's full, it takes no more until a hundredth has expired.** Nothing is deleted before its time, and everyone still signs in. The event `trail_full` says so: raise `entries`. `symbolon_trail_entries` shows it coming.

**The trail never keeps anyone out.** Entries wait in memory and are written once a second, about 1,000 at a time. If that fails, `trail_failed` says so, and they're tried again. A full trail takes none, and `trail_missed` says later how many events that were.

**Each person has a room of their own** for what waits, what's remembered, and what may be listed a day. So nothing that one person does, and no number of people, takes away from another's. Strangers and the server itself share one more. It takes
about 40 KiB of memory for each person, and up to 4 MiB for one who does all they can while nothing can be written, so the number of accounts bounds it: 300 people take about 12 MiB.

**An entry is listed if something about it is new to that person's room.** What isn't is counted: one entry says a day later how often it was, or once the session is closed. For what strangers do, that's an hour later. What's new has five kinds, and none uses up
the room of another:

| New is | Listed |
| --- | --- |
| The first time a day that someone does it at all, with this app and passkey, to this account or passkey | Always. There's only so much that exists |
| The first time that a session does it, or that it's done to a session or device | 500 a day. One session has as many only with dozens of apps, or if it's an admin's, about 70 accounts |
| The first time that it comes from a network | 30 a day for each event. For IPv6, a network is the first 48 bits of an address |
| The first time that it comes with a browser | 30 a day for each event |
| Any other difference, such as the request, the change, the hour if it isn't `token_used` or `token_renewed`, or an account, app or passkey that doesn't exist | 30 a day for each event |

**A limit belongs to whoever causes the event.** What an app does with someone's token, or whoever has that token, uses up limits of that app with that person: 10 in place of 30, and 50 in place of 500, for all of its events together. So does
what another server does, and whoever has a link. A signed line has limits of its own too, as large as a person's, so that what was approved shows. An app that signs in someone without a page counts as the app too.

**Strangers** can cause 30 entries of each event an hour, all together. From half full on, only the first is listed.

### What a flood can hide

A flood hides only what the same person or the same app with that person does, or what strangers do, and leaves more entries behind than anyone makes by themselves.

| Who | Can hide | By |
| --- | --- | --- |
| A stranger | Which attempts strangers made, but not how many | 30 attempts an hour |
| Whoever has a stolen session | When exactly and by which request it did the same thing again, but not how often, nor the first and last time | 30 times that day |
| | What was asked for in a change of the same account, but not that something was, nor what was approved | 30 changes that day |
| | From where, or with which browser, it did the same thing again | 30 networks that day, or 30 browsers. Any IPv6 range of /43 or larger has more than that, and many providers hand out larger ones |
| | That a second stolen session of that person's did, from the same network and with the same browser, what it had already done that day | 30 times that day |
| Whoever has a passkey | Which session and device did what that person had already done that day. Another app, account, passkey, network or browser still shows | About 125 sign-ins that day, each with an app and signing out. 500 of their entries are there |
| An app, or whoever has a token of its | When, from where, with which program and by which request that app did the same thing again for the same person. Not what another app did, nor what the person did themselves | 10 times that day |
| | Which of the person's sessions that app did it for | 50 sessions that day |

**Nobody can fill it quickly.** If someone does all that they can every day, room for 500,000 lasts for:

| Who | If there are 5 apps |
| --- | --- |
| A stolen session | 340 days, with 1,500 a day |
| A stolen session of an admin's, who can ask for changes of every account and read its history | 174 days with 100 accounts, 88 with 300 |
| A passkey | 138 days, with 3,700 a day |
| One app that has tokens of everyone | 76 days with 100 people, 25 with 300 |
| Strangers | 14 days for the first half, and they get little of the rest |

An admin's session adds about 14 entries a day for each account, and an app about 65 for each person. Several at once take less. So alert when `symbolon_trail_entries` grows by 1,000 a day more than a week before, as [Monitoring](deployment.md#monitoring) says.
There's time to end the sessions, take the app out of the configuration, or raise `entries`.

## Beside an older version

0.7.0-rc.2 and older versions know nothing of the trail, also when they share the database during a swap or after going back. It stays whole, and what they do is a gap in it. The database itself notes when one ran, and which sessions ended before their time: 1,000 for each person, and how many more.
That gets in once this version runs again.

| `older_version` | Means |
| --- | --- |
| Right after an upgrade | One had this database until then. It may still run, and nothing more says so, until it's stopped |
| Later | One started then, or changed an account, a passkey or a block |

**The gap lasts from there until that version was stopped,** which only its own log says. If this version was stopped meanwhile, it lasted at most until the next `server_started`. What happened at the older version is unknown but for its log: who signed in,
which apps they opened, and what it refused.
