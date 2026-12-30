# The audit trail

Each server writes down what happens at it: every sign-in, every app someone opens, every token, every change, and what was refused. It's for after something was stolen: what did they do with it, from when on, and with whose session?

It's in the server's own database, apart from the sessions, and outlives them. People see their own history in the portal, and admins everyone's. That an admin looked is in it too.

## Reading and checking it

```sh
symbolon audit --config config.toml > trail.jsonl            # everything, while the server runs
symbolon audit --copy trail.jsonl --account 1                # from that copy, anywhere, without a server
symbolon audit --config config.toml --device ID --since 2026-10-01T00:00:00Z
```

It prints one entry in each line, as JSON, oldest first. That's plain ASCII, so nothing that a stranger's browser calls itself can change what a terminal shows. `--account`, `--device`, `--passkey`, `--session`, `--address`, `--since` and `--until` choose, and can be combined. `--session` also takes the `sid` from an app's log. The command says how many entries fit: it takes only whole IDs.

**It always checks the whole trail,** whatever it prints. Each entry has the hash of the one before, so one that was changed, removed or put in between shows, and so do missing ones at the end. The command then says `WRONG:` and fails. A copy can be
checked if it was printed without a filter: its last line says where it must end.

**This doesn't stop whoever owns the server.** They can write a new trail from the start, hashes and all. An older copy shows what was changed since, and [the other servers notice](#between-servers).

## Between servers

Once a minute, each server tells the others how far its trail goes. It signs that with its link key, with the hash of the entry up to which the other one had followed it. So it shows if the trail was cut short, or written again from any entry on. If one in the middle was changed and those after it left as they are, that hash stays the same: this shows only in that server's own check, or [when you compare](#what-the-others-notice). **That says nothing about people,** only how busy a server is.

**To also keep what happened,** name the servers that get a copy of every entry:

```toml
[trail]
send_to = ["auth2.example.com"]
```

They get it within seconds, and hold it apart from their own trail, for as long as their own `keep` says. **A copy has all that an entry has,** so name only servers that you trust with it, and not a more exposed one. An exposed server should send its own to one that's trusted: what someone does after taking it over can be a lie, but what came before stays.
Copies start with the oldest entry that there is if the other server never heard from this one, and otherwise when the setting is turned on. After an alarm, all of it comes again.

```sh
symbolon audit --server auth.example.com --config config.toml   # at auth2: what it has of auth's, and what auth signed
```

### What the others notice

An alarm isn't proof of an attack: [restoring a backup](deployment.md#after-restoring-a-backup) looks the same as hiding what came after it.

| Event | `reason` | Means |
| --- | --- | --- |
| `peer_trail_changed` | `rewritten` | The entry that it had followed is another one now |
| | `went_back` | The trail ends or begins earlier than it did: its end was removed, or an older database put back |
| | `missing` | Entries are gone that can't have expired yet, by what it said of its `keep` before. Expected if you change that while the servers can't reach each other, or while an old and a new process run beside each other. Also long after this server's clock was ahead, if it heard nothing from there for more than about an hour when that was put right |
| | `differs` | After one of these three, a server with copies gets everything again. This is the first entry that has a copy and isn't the same. Expected once after a restore, if `was` has the number after [the backup's last entry](deployment.md#after-restoring-a-backup), or the first after it that there's a copy of. If that's lower, someone used the restore to change more. **If it never comes** though the copies went further than the backup, take that for an attack too |
| | `broken` | Its own check, once an hour and at each start, found one that was changed or removed. That's said again each day until the check finds nothing, since more may be changed by then. Or what it sent doesn't fit together, and then none of that message's entries, at most 1,000, is copied |
| | `keeps_less` | No alarm, and only here: its `keep` is shorter now, so more may expire. If you didn't change that, take it for one |
| | `withheld` | It no longer sends its entries. Expected once if you took a server out of `send_to` |
| | `expired` | No alarm, and only here: entries expired before this server saw them, since it was away for long |
| `peer_silent` | | It said something of its trail before, and nothing for 10 minutes, in which this server ran. It's down, cut off, runs 0.7.0-rc.2 or older, or was told to say nothing |
| `peer_trail_full` | | Its copies take all the room that they get, so new ones are left out |

`was` and `is` are the number and hash of the last entry that this server had followed, and of the one that it was told of now. For `differs`, `was` is a copy of that entry, whichever if there are several. Both versions of an entry stay, if there's room.

**If one of these isn't yours,** run `symbolon audit --server` at the server that noticed, and `symbolon audit` at the other one, and compare: an entry in both must be the same. The first also prints what the other one signed: `signed last`, and for `rewritten`, `went_back` and `missing` what it `signed` before the alarm `but then signed` at it.
Such a pair stays for as long as an entry, but only the first 16. Whoever has this server's database and configuration can check the signatures too, so that server can't say that it was accused falsely:

| `reason` | What shows it |
| --- | --- |
| `rewritten` | The second statement has another `hash` for the number and hash in the first one's `end`. In that server's trail now, the entry with the next number has it as `before`, or if there's none, the last line as `end`. If that's the hash from the first, only the entry itself was changed, and that server's own `symbolon audit` says `WRONG:`, or else the trail was put right again |
| `went_back` | `first`, `last` or the number in `end` is lower in the second. If the trail goes further again by now, look up the first one's `end` as above |
| `missing` | `first` is higher in the second. If it's also more than one above the first one's `last`, what's gone was written after the first one's `time`, so less than its `keep` ago. Otherwise the copies with a lower number say in `time` when it was. Without them, this server only goes by what it heard before, which proves nothing to others |
| `differs` | Both versions of the entry with the number in `was` are in the copy. The one that came later is further down |
| `broken` | That server's own `symbolon audit` says what's wrong, unless someone has put it right since. Then only the copies show it, or if what was sent didn't fit together, just a gap in them: `symbolon audit --server` says that entries are missing |
| `keeps_less`, `withheld` | That server's configuration, `keep` and `send_to`. The last statement has its `keep` now |

After any alarm, `--server` says `WRONG:`, since both versions are there. It also does if a copy has an entry from another server, or if the key in the configuration didn't sign a statement. That's so for older ones after [a link key was replaced](deployment.md#emergencies-with-the-line-key-or-a-link-key).

### What it can't do

- **Whoever took a server over can have it lie from then on,** or stop its check, and then a change in the middle shows only when you compare a copy. Only what others had before is safe: not the last seconds, nor without copies the last minute.
- **Entries can go a little before their time.** With `keep` at a year, nobody notices that for the last 10 hours of it: a thousandth, and an hour for clocks that differ. Whoever has no copies only knows that an entry came after what it heard before, so if it was away for a week, make that a week more.
  And of what was there before it first heard of the trail, it doesn't know how old that is. If its own clock was ever ahead or behind, that can also be as much earlier. And copies that came while it was behind are deleted as much too soon: right away, if that's more than its own `keep`.
- **Whoever took a server over can also shorten its `keep`,** and then remove what's older. The others note `keeps_less` before that, and copies stay.
- A server that isn't in `send_to` sees that something was changed, but not what. If they couldn't reach each other for as long as its `keep`, the other one believes that what it missed has expired, and notes `expired`.
- If every server is taken over, nothing shows. Then only what's stored elsewhere helps: a scheduled `symbolon audit`, or one more symbolon that nobody signs in to, named in `send_to`.
- Copies of one server take at most 1,000 bytes for each of the receiver's `entries`, so about 500 MB. One that sends lies can fill its own room, but nobody else's.
- After a long absence, or an alarm, 1,000 entries a minute arrive. Until then, those that nobody has a copy of can still be changed. A server that someone took over can also send them so slowly that `differs` never comes. `symbolon audit --server` then says that not all is there.
- **Copies can stay a few days longer than `keep`,** if a server sent very many that expire at once: 1,000 are deleted a minute.
- **After a restore that you expected, a server without copies can't tell** whether what came before the backup is still the same.

## Following something stolen

**Look for all that's theirs, not only where it began.** In [the exercise](exercise.md), these took luck to find:

- **Someone has a new device in each browser, at each server, and at each portal.** So go on with each `new_device`, and with each address, passkey and session that turns up, at [every server](#look-at-every-server). `device_joined` says which are one browser. `--address` also finds what names nobody, such as a prompt that they left, and `--passkey` a passkey they added, whose name is the `target` of its `change_asked`.
- **One session at two addresses may just be a laptop that was taken home, or a phone on another network.** Then the browser is the same, and often the address comes back on other days or has a sign-in with a passkey. If it was there only once, neither says anything: it stays open until its owner says where they were. Another `agent` is a stronger sign.
- **A new device may be its owner's new one.** Then it comes back from where they usually are, or with a passkey that they made later. If neither, ask them.
- **What they did in an app is only in that app's log,** under the `sid`. Whoever copied a cookie has the same `sid` as its owner, so there only the address tells them apart, and for what the app renews by itself, nothing does. What they set in an app, such as where mail is forwarded, stays after a block.
- **An entry with `times` stands where it was written,** up to a day after what it counts, and has only what all of those have in common. If it has no `client`, it may have come from elsewhere than the entry in its `cause`: the app's log says from where. With a copied cookie, it may also count what the owner did.

| What happened | Start with |
| --- | --- |
| Someone used a synced passkey on a machine of theirs | `--account`, and look for `signed_in` with `new_device`. Then `--device` with each that isn't the owner's |
| An unlocked device was stolen | End its sessions, then `--device` and `--since` the theft, and the same with its other devices. Apps that go on by themselves show as `token_renewed` and `token_used`, whose `last` is there once the session has ended, or within a day. From the address where its owner last used it, nothing tells the two apart |
| A cookie was copied | `--account`, and look for a `session` with two addresses in `client`, or two browsers in `agent`. A browser has one for the portal and one for apps, so look for both, with `--address` |
| Someone tries to get in | `sign_in_failed` has the `reason`, and `app_refused` who has no access to the app. A `passkey_asked` with nothing after it was abandoned. `unknown_passkey` may be one that was removed: `--passkey` has whose it was |
| Someone tried what only admins may | `portal_refused`. It doesn't say whom or what it was about: asking to remove an account looks the same as asking to change one |
| Someone changed things with a stolen session | `--session`, for each `change_asked`. Its approval is a `line_used` without a session, with the same `change`, or for a new passkey the same `target`. A link, with `purpose` `invite`, needs none. The passkey made with it does, and is another `change_asked` for that `person`, without a session. If this trail has no approval, [look at every server](#look-at-every-server) before you say that there was none |
| An approved change wasn't meant | The other way round: `--account`, for the `line_used`, then the `change_asked` with the same `change`, whose `by` and `session` asked. If there's none, it's in one of about that time with `times`: [a flood](#what-a-flood-can-hide) hides which change was asked for, but not that one more was asked for than `change_canceled` and `line_used` account for |
| A machine's secret or key was copied | `--account` with the machine's, and look for another `client`, also in the apps' logs. A `machine_refused` with `secret` or `key` also means that someone has the right one |
| A server was taken over | `symbolon audit --server` at the others, as [above](#what-the-others-notice). What's only in a copy was removed, and what differs was changed, maybe to put it down to someone else. Don't believe what that server says after the first alarm, such as a `person_blocked` with neither `session` nor `peer`: an admin's has a session. Without a copy, look for a `cause` that's no entry's `id`, though the trail goes back two days further, or for a `token_issued` whose `request` is in no `app_opened`, if none with `times` may stand for it: an entry was removed, or lost in a crash. The apps' logs may say what it was. Then replace its keys, and the secrets of machines that it knows |
| An app's log shows something odd | `--session` with its `sid`. `app_opened` there has the session, the device and the passkey |

**What looks odd, and isn't:** once a session has ended, each app that had it tries to renew its access once more. That's an `app_request_refused` with `invalid_grant`, and names nobody, since what it had is gone.

### Look at every server

A trail has what happened at its own server, and what that server learned from the others, and so has the history in the portal. With `peer`, a `line_used` is a change or `baseline` that this server heard of from there, and a `person_blocked` or `passkey_removed` is a block or removal. `change` and `target` are the same in every trail.
Any server passes on what it heard, so `peer` needn't be where it was done, and `time` is when it was learned. **Who did it, from where, and what was there before is only in the trail of the server where it was done.** And one trail doesn't show:

- **What a line did.** `account_saved`, `account_removed` or `person_unblocked` follow only where it was entered, unless that server was waiting for a baseline: then they're missing, though blocks were lifted at once. A `start-over` only has `passkey_added`, but also ends the person's other passkeys and lifts their blocks.
- **What a baseline did.** It can add, change or remove any account or passkey, and give effect to lines from while the server waited. But for the sessions that this ended, it only leaves a `line_used` with `purpose` `baseline`. That has no `person`, `was` or `is`, and no `change_asked` has its `change`.
- **More than a few at once.** After 10 a day for the same person from the same server, only their number is there, so a hostile one [can hide which they were](#what-a-flood-can-hide). A change that a later one replaced before this server heard isn't there at all.
- **What this server can't read,** since it's from a later version.
- **What it learned while it was 0.7.0-rc.2 or older,** before an upgrade or [beside this version](#beside-an-older-version). It isn't learned again.

Run `symbolon audit` for each server, or with [`--server`](#between-servers) where there are copies, and look for the same `change`, `target` or `person`, and for any baseline, which `--account` leaves out. If there's nothing, it may still have happened:

- longer ago than the year that [entries stay](#how-much-is-kept), or while a full trail took no more
- in the last second before a crash, or in a flood a few more: a `server_started` without a `server_stopped` before it
- in [a gap](#beside-an-older-version), while an older version ran
- by the hand of a server's owner, who can change its database and write its trail again. Look for [`peer_trail_changed`](#what-the-others-notice) at the others

## What an entry has

`number`, `before` (the hash of the entry with the number before), `id`, `time` and `server`, then what's known of:

| Field | Means |
| --- | --- |
| `event`, `cause` | What happened, and the `id` of the first entry from the same request |
| `person`, `by` | Whose account it's about, by ID, and who did it if that's not the same: an account, or an app or whoever has its token. It's always an ID, and an app's if there's an `app` |
| `unknown` | There was no such account or app at the time, so whoever sent it may have made that up |
| `session`, `device`, `new_device`, `portal` | In which session, on which [device](deployment.md#devices), whether that was its first sign-in, and whether it was at the portal |
| `passkey`, `synced`, `verified` | Which passkey was used for it, or began the session: the first 16 characters of the SHA-256 of its ID. Whether it can be on other devices too, and whether its device checked who holds it |
| `app`, `sid`, `request`, `redirect` | The app, what it calls the session, its sign-in request, and where that leads |
| `secret`, `key` | The short name of a machine's, as in the logs |
| `client`, `agent` | The address it came from, or with `times` maybe only its IPv6 network, and what the program there calls itself. For a token, that's the app's own server, and with `peer` maybe the other server, whose trail then has who it was |
| `peer` | Another server: the one that [this was learned from](#look-at-every-server), that it's about or that asked for it, or the one at the other end of a join |
| `purpose`, `reason` | What a passkey, line or link was for, and why something was refused, as in [`symbolon_app_refusals_total`](deployment.md#what-is-really-used), or ended: `idle` |
| `target` | The session, device, passkey or person that it was done to, or the server of a join. One that was only asked for isn't there, since it can be made up |
| `change`, `was`, `is` | Names the change of an account, and what differs before and after. An `account_saved` or `account_removed` with neither `was` nor `is` changed nothing here: the server had the line already, maybe from another server, or the account was like that, or gone, already. `person_unblocked` and `passkey_added` never have them, and may also be of a line brought again, which changes nothing |
| `times`, `first`, `last` | It stands for so many more that weren't listed, alike in all that it has. `cause` is an entry like them |
| `version` | Which version started or stopped |

**No token, code, cookie, link or private key is ever in it,** nor a hash of one. Of a machine's secret it has only the short name, the first 12 characters of its hash. `was` and `is` have a machine's whole public key, which is no secret. It does have names, emails and attributes from changed accounts, the names that people give their passkeys, and addresses.

## Events

Those with a CAEP or RISC name mean the same as [that event](https://openid.net/specs/openid-caep-1_0-final.html) of the OpenID Foundation's.

**By** says who can cause it, and so whose [limits](#how-much-is-kept) it uses: whoever has the `session`, or also the `passkey`, an `admin` with someone else's account, an `app` that proved itself or whoever has a token of its, a `machine`, a `server`
that proved itself, whoever brings a signed `line` or a `link` that works, a `stranger`, or this server `itself`. A `copy` is something that was used before or comes without its key, so whoever has it may not be the one it was made by.

| Event | Means | CAEP or RISC | By |
| --- | --- | --- | --- |
| `passkey_asked` | A prompt was shown | | session, stranger |
| `signed_in` | A passkey began a session | `session-established` | passkey |
| `sign_in_failed` | An answer was refused: `prompt_gone`, `other_prompt`, `unreadable`, `unknown_passkey`, `wrong_answer`, `blocked` or `another_account`. Only for `blocked` is it proven whose account it was. Also for a passkey that should confirm something: `person` is then who is signed in, and `another_account` means that the passkey is right, but not theirs | | session, passkey, link, stranger |
| `sign_in_canceled` | Someone went back to the app instead | | stranger |
| `app_opened` | A session signed in to an app, or a machine got a token for it. With `by`, the app asked for that without a page | `session-presented` | session, app, machine |
| `app_refused` | Someone signed in, but may not use the app | | session, app, machine |
| `portal_used` | Someone opened the portal, or with `purpose` `history`, an admin read a history | `session-presented` | session |
| `portal_refused` | Someone who's no admin asked the portal for what only admins may do. The page doesn't offer it. `purpose` says what, such as `changes/suggest`, and nothing says about whom | | session |
| `token_issued`, `token_renewed`, `token_used` | An app traded a code or refresh token, or asked symbolon about a token. Without asking, an app can use a token until it ends, and only the app knows | | app |
| `token_revoked` | An app gave its access up, or a machine did | | app, machine |
| `app_request_refused` | An app's request, token or proof was refused | | app, copy, machine, stranger |
| `code_replayed`, `refresh_reused`, `proof_replayed` | Something that works once came again | | copy |
| `machine_refused` | Someone named a machine and didn't prove to be it. With `secret` or `key`, what they sent was right, but not for now, here or their address | | machine, copy, stranger |
| `machine_unknown` | They named none that there is | | stranger |
| `session_ended` | Someone asked for the end of a session, or of a device's or browser's, or came back to a portal that was `idle`. With `peer`, it was asked of that server or by it, whose trail has the other half | | session, admin, app, server |
| `device_joined` | Someone's passkey said that two devices are the [same browser](deployment.md#one-device-at-several-servers-beta). There's one at each end, and `peer` is the other | | passkey |
| `session_closed` | A session is gone before its time, whatever ended it | `session-revoked` | passkey |
| `everything_ended` | `symbolon end-sessions` ran | | itself |
| `logout_taken`, `logout_missed` | An app was told that a session ended, or never took it | | app |
| `change_asked` | A change of an account, a passkey or a link was asked for | | session, admin, link |
| `change_canceled` | It was withdrawn | | session, admin |
| `line_used` | A signed line was entered, or with `peer` [learned from that server](#look-at-every-server) | | line, server |
| `line_refused` | One wasn't, since it was used before, or isn't for now or here | | line, stranger |
| `line_malformed`, `approver_refused` | What came is no signed line, or someone who isn't the approver asked as if | | stranger |
| `account_saved` | An account was approved | `token-claims-change` | line |
| `account_removed` | | `account-purged` | line |
| `person_blocked` | With `peer`, that server said so | `account-disabled` | admin, server |
| `person_unblocked` | | `account-enabled` | line |
| `passkey_added` | | `credential-change` | line |
| `passkey_removed` | With `peer`, that server said so | `credential-change` | passkey, server |
| `passkey_renamed` | | `credential-change` | passkey |
| `device_renamed` | The names of devices are for their owner alone, so they aren't here | | passkey |
| `peer_refused` | As in [Monitoring](deployment.md#monitoring) | | server, stranger |
| `peer_failed`, `peer_outdated` | The same | | server |
| `peer_trail_changed`, `peer_silent`, `peer_trail_full` | [What another server says of its trail](#what-the-others-notice) | | server |
| `internal_error` | A fault of this server's. The log says which | | session, app, machine, line, stranger |
| `server_started`, `server_stopped` | A start without a stop before it was a crash, which loses what waited to be written and what was only counted since | | itself |
| `older_version` | [A version without a trail](#beside-an-older-version) had the database, started, or changed an account | | itself |
| `trail_shortened`, `trail_full`, `trail_missed`, `trail_failed` | [What happened to the trail itself](#how-much-is-kept) | | itself |

## How much is kept

An entry stays for a year after it was written, and up to a day longer. What it says of a person goes with it, not with their account. There may be 500,000, which take about 400 MB. That's enough for about 20 people for a year, if each opens five apps every day on two devices, and the apps renew and ask all day long: such a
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
| The first time that a session does it, or that it's done to a session or device | 500 a day. One session has as many only with dozens of apps, or if it's an admin's, about 71 accounts |
| The first time that it comes from a network | 30 a day for each event. For IPv6, a network is the first 48 bits of an address |
| The first time that it comes with a browser | 30 a day for each event |
| Any other difference, such as the request, the change, the hour if it isn't `token_used` or `token_renewed`, or an account, app or passkey that doesn't exist | 30 a day for each event |

**A limit belongs to whoever causes the event.** What an app does with someone's token, or whoever has that token, uses up limits of that app with that person: 10 in place of 30, and 50 in place of 500, for all of its events together. An app that
signs in someone without a page counts as the app too, also if it needn't push its requests and something else sent the browser. And what an app that proved itself does about nobody, such as asking about a token that has ended, uses up limits of that app alone. These have limits of their own too, just as small:

- another server, also for [what's learned from it](#look-at-every-server)
- whoever has a link that works
- whoever brings a signed line, since anyone can. Each time that one saves an account differently or removes it is always listed all the same, also if the same change was made before. An unblock like one before it that day may only be counted, also if it's newly signed. If a server has the line already, that changes nothing
- whoever has a copy of something that was used before, or that lacks its key: a code, a token, a proof, or what an app or machine proves itself with

A copy that still works counts as the one it was made by, since nothing tells them apart.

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
| An app, or whoever has a token of its | When, from where, with which program and by which request that app did the same thing again for the same person, or for nobody. Not what another app did, nor what the person did themselves | 10 times that day |
| | Which of the person's sessions that app did it for | 50 sessions that day |
| Another server | Which changes, blocks or removals of a person it told this one of, after the first of each kind that day. Not what's learned from a third, nor what was done here. Also the numbers in alarms about its own trail, but not their reasons | 10 times that day |
| Whoever has a signed line, or a copy of something that was used or lacks its key | When, from where and with which program such a one was brought again. Not what was approved, nor what the app, the machine or the person did | 10 times that day |

**To look behind one,** compare the `times` between `first` and `last` with the logs of all apps, under the same `sid`: they have each address, also one that the trail has nowhere.

**Nobody can fill it quickly.** If someone does all that they can every day, room for 500,000 lasts for:

| Who | If there are 5 apps |
| --- | --- |
| A stolen session | 234 days, with 2,200 a day |
| A stolen session of an admin's, who can ask for changes of every account and read its history, but can't use the passkey | 141 days with 100 accounts, 78 with 300 |
| A passkey | 118 days, with 4,300 a day |
| An admin's passkey | 90 days with 100 accounts, 63 with 300 |
| A machine's secret or key | 580 days, with 900 a day |
| One app that has tokens of everyone, each on two devices | 24 days with 100 people, 8 with 300 |
| Strangers | 15 days for the first half, and they get little of the rest |

An admin's session adds about 14 entries a day for each account, and an app about 199 for each person. A line, a link or another server adds less than an app. Several at once take less time. So alert when `symbolon_trail_entries`
grows by 1,000 a day more than a week before, as [Monitoring](deployment.md#monitoring) says.
There's time to end the sessions, take the app out of the configuration, or raise `entries`.

## Beside an older version

0.7.0-rc.2 and older versions know nothing of the trail, also when they share the database during a swap or after going back. It stays whole, and what they do is a gap in it. The database itself notes when one ran, and which sessions ended before their time: 1,000 for each person, and how many more.
That gets in once this version runs again. If the servers [watch each other's trails](#between-servers), the others say `peer_silent` meanwhile, and catch up later.

| `older_version` | Means |
| --- | --- |
| Right after an upgrade | One had this database until then. It may still run, and nothing more says so, until it's stopped |
| Later | One started then, or changed an account, a passkey or a block |

**The gap lasts from there until that version was stopped,** which only its own log says. If this version was stopped meanwhile, it lasted at most until the next `server_started`. What happened at the older version is unknown but for its log: who signed in,
which apps they opened, and what it refused.
