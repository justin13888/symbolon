# The exercise

Can someone who only has [the audit trail](trail.md) and the apps' logs say what an attacker did? `TestExercise` plays an attacker among ordinary use, and an investigator who doesn't know the answer looks into it.

**This is no outside review,** and the investigators are neither outsiders nor experts. The attacks, the trail, its guide and the investigations all come from the work of the same maintainer. Each investigator got a case where something had happened, and was asked for all of it. So it shows what can be found by someone who looks thoroughly, not that
anyone would notice, and nothing of an attack that nobody here thought of.

## What's played

Five days in the life of six people, two servers and three apps, with passkeys, sessions, tokens and signed lines that are real, on a clock that runs fast. People work from an office and from home, their phones change networks, and they get new laptops, add passkeys and leave at prompts, and strangers try things. Names, addresses, times and the order of the cases differ in each run.

| Case | The attacker | What looks alike |
| --- | --- | --- |
| A passkey leaks | Has a copy of a synced one: opens apps, tries one that they may not use, adds a passkey of their own, which gets approved, ends the owner's session, and comes back after a block and after a start-over | The owner's new laptop, and someone else's second passkey |
| A phone is stolen, and a cookie copied | Uses the unlocked phone, whose browser was joined at both servers, first from where its owner was. Then uses someone else's cookies, and asks for what only admins may | The owner's new phone, and a laptop that's taken home |
| The more exposed server is taken over | Uses a copied cookie and a machine's secret, removes that from the trail, puts it down to someone else, blocks a person as if an admin did, silences the server, and has it keep less and send no copies. The other server has copies | A new baseline, which also takes an app from someone |
| An admin's cookie is copied, and the trusted server taken over | Hides one change behind 45 others, and an address behind 40 networks. Then uses a machine's key, and removes that from the trail. Nobody has copies | The admin's own approval |

## Result

Once the exercise, its check and the guide were final, each case was played anew, for an investigator who hadn't seen any before. They used [the guide](trail.md) as of `da63cf2`.

| Case | What the attacker did | Found | As maybe |
| --- | --- | --- | --- |
| A passkey leaks | 16 | 16 | |
| A phone is stolen, and a cookie copied | 14 | 12 | 2 |
| The more exposed server is taken over | 9 | 9 | |
| An admin's cookie is copied, and the trusted server taken over | 10 | 10, one only in words, since it has no entry | |

That's without what the apps then went on doing by themselves, which [nobody can tell apart](#what-the-trail-cant-tell). **Nothing that a person did was put down to the attacker,** of about 240 things in each case. Five were left open, and so was what strangers tried. The check had one objection, to an answer that's right: it named someone's
sign-in, whose address the attacker had forged.

**Four earlier rounds missed one thing:** that someone who's no admin asked for what only admins may, which had no entry in the first. They also had the server's silence only as maybe, twice. Not every round had all cases, and in the first the passkey's had one thing fewer. **Until the last of the four, the check was too lenient:** it passed an answer that put
people's entries down to the attacker beside the attacker's own. Phones also kept one address until then, and in that one the investigators saw titles of changes to this repository, which hint at the exercise. What they found by luck or with scripts of their own is in the guide now.

**No token, code, cookie, link or private key showed.** Each run looks for all that it used, in the servers' own log and in every file that the investigator gets, but for the program and the guide, which are the same for everyone: also for the line key, link keys, signing keys, apps' keys, token-binding keys and passkeys' private keys. It looks for the first and last 20 characters of each and of its SHA-256, as they are, in hex and in base64.

## What the trail can't tell

- **Whether it was the thief or the owner,** if both use the same browser from the same address. Those are the 2 maybes: the thief first used the phone where it was stolen. Nor does an address that comes only once say who it was.
- **What a refused request was about.** A removal that was refused looks like an edit.
- **Why a server said nothing for a while.** It was silenced, but it may as well have been down.
- **For whom an app renewed its access,** once a cookie was copied, since both have the same session.
- **What was done inside an app.** Only the app's log says so, by the `sid` and the address. So [log both](../README.md#what-an-app-should-log).
- **Which change was asked for behind a flood.** That one was, and what was approved, does show.
- **What a baseline changed,** and what a server says after it was taken over.
- **What was removed from a trail that nobody has a copy of.** That something was does show at the others. The investigators could say what it was, but only since the attacker did it twice and an app's log had it.
- **When something was stolen, and how.** It shows only once it's used.

## Doing it again

```sh
mise run exercise
```

`bin/exercise/seen` then has a directory for each case, with what an admin would have: each server's trail and copies, what `symbolon audit` says of them, metrics and alarms, the apps' logs, who can do what, a short report of what someone noticed, and [the guide](trail.md). `bin/exercise/solution` has who did what, when, from where, with which result, and in which entries, and the servers' own log. `SEED=…` in front plays the same names, places and times again; each run logs its own.

**Give someone who hasn't read this page, the test or the solution one of the directories, and nothing else.** Have them write `answer.json` into it, with the `id` of each entry and log line that a thing left:

```json
{"attacker": [{"what": "opened mail with a copied cookie", "entries": ["ID", "ID"]}], "person": [], "unsure": []}
```

Each item is for one thing, or the same thing again: opening an app is one, and what's done in it another. `person` is for what looks alike, but was someone's own. Then compare:

```sh
EXERCISE=$PWD/bin/exercise mise exec -- go test ./internal/server -run TestExerciseAnswers -count 1
```

It fails for each thing that wasn't found, or only in one with others, and for each entry that's put down to the wrong one. With `-v` it also lists what was left open, items without entries, and entries that nobody made by themselves. Read those: what left none shows only in words.

`mise run test` plays three days of each case, and checks that all of it is where this page says, and no secret anywhere.
