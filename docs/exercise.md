# The exercise

Can someone who only has [the audit trail](trail.md) and the apps' logs say what an attacker did? `TestExercise` plays an attacker among ordinary use, and an investigator who doesn't know the answer looks into it.

**This is no outside review.** The attacks, the trail, its guide and the investigations all come from the work of the same maintainer. The investigators knew nothing of the attacks beyond their files, but each was given a case where something had happened, and was asked for all of it. So it shows what can be found by someone who looks thoroughly, not that
anyone would notice, and nothing of an attack that nobody here thought of.

## What's played

Five days in the life of six people, two servers and three apps, with passkeys, sessions, tokens and signed lines that are real, on a clock that runs fast. People work from an office and from home, get new laptops, add passkeys and leave at prompts, and strangers try things. Names, addresses, times and the order of the cases differ in each run.

| Case | The attacker | What looks alike |
| --- | --- | --- |
| A passkey leaks | Has a copy of a synced one: opens apps, tries one that they may not use, adds a passkey of their own, which gets approved, ends the owner's session, and comes back after a block and after a start-over | The owner's new laptop, and someone else's second passkey |
| A phone is stolen, and a cookie copied | Uses the unlocked phone, whose browser was joined at both servers, first from where its owner was. Then uses someone else's cookies, and asks for what only admins may | The owner's new phone, and a laptop that's taken home |
| The more exposed server is taken over | Uses a copied cookie and a machine's secret, removes that from the trail, puts it down to someone else, blocks a person as if an admin did, silences the server, and has it keep less and send no copies. The other server has copies | A new baseline, which also takes an app from someone |
| An admin's cookie is copied, and the trusted server taken over | Hides one change behind 45 others, and an address behind 40 networks. Then uses a machine's key, and removes that from the trail. Nobody has copies | The admin's own approval |

## Result

The first round had one investigator for each case. After the changes below, another three tried the last three cases again, with other names, places and times.

| Case | What the attacker did | Found in the first round | In the second |
| --- | --- | --- | --- |
| A passkey leaks | 15 | 15 | |
| A phone is stolen, and a cookie copied | 14 | 11, and 2 as maybe | 12, and 2 as maybe |
| The more exposed server is taken over | 9 | 8, and 1 as maybe | 8, and 1 as maybe |
| An admin's cookie is copied, and the trusted server taken over | 10 | 10 | 10 |

That's without what the apps then went on doing by themselves, which [nobody can tell apart](#what-the-trail-cant-tell). Nothing that a person did was put down to the attacker in either round, of more than 600 things in each case.

**What the first round missed:** that someone who's no admin asked for what only admins may. It was refused, and the trail had no word of it. Now that's a `portal_refused`.

**What it found, but by luck or with scripts of its own,** so that the [guide](trail.md#following-something-stolen) now says it:

- The guide began with a session or a device that one had to know already, and with one of them. The attacker had up to five.
- One session at two addresses was called a sign of a copied cookie. Most were laptops that were taken home.
- It said nothing of a copied machine's secret, a server that was taken over, or how to get from an approval back to who asked for it.
- What was hidden behind a flood, or removed from a trail, was only found by comparing with the apps' logs, or by what the rest of the trail still named.
- `symbolon audit` with an ID that was cut short looked as if nothing had happened. Now it says how many entries fit, and which is the oldest.

**No token, code, cookie, link or key showed anywhere.** Each run looks for every one that it used, and for its hash, in all trails, copies and logs.

The exercise itself had faults too. In both rounds the servers told each other only every six hours of what they do within seconds, so investigators wondered about a sign-out that came late at the other server. And in the first case, the report spoke of something in the mail that hadn't happened. Both are put right, but nobody has investigated the exercise since.

## What the trail can't tell

- **Whether it was the thief or the owner,** if both use the same browser from the same address. Those are the 2 maybes: the thief first used the phone where it was stolen.
- **Why a server said nothing for a while.** That's the other maybe: it was silenced, but it may as well have been down.
- **For whom an app renewed its access,** once a cookie was copied, since both have the same session.
- **What was done inside an app.** Only the app's log says so, by the `sid` and the address. So [log both](../README.md#what-an-app-should-log).
- **Which change was asked for behind a flood.** That one was, and what was approved, does show.
- **What a baseline changed,** and what a server says after it was taken over.
- **What was removed from a trail that nobody has a copy of.** That something was does show at the others. In both rounds, the investigator could still say what it was, but only since the attacker used it a second time and an app's log had it.
- **When something was stolen, and how.** It shows only once it's used.

## Doing it again

```sh
mise run exercise
```

`bin/exercise/seen` then has a directory for each case, with what an admin would have: each server's trail and copies, what `symbolon audit` says of them, metrics and alarms, the apps' logs, who can do what, a short report of what someone noticed, and [the guide](trail.md). `bin/exercise/solution` has who did what, when, from where, with which result, and in which entries. `SEED=…` in front plays the same names, places and times again; each run logs its own.

**Give someone who hasn't read this page, the test or the solution one of the directories, and nothing else.** Have them write `answer.json` into it, with the `id` of each entry and log line that something rests on:

```json
{"attacker": [{"what": "opened mail with a copied cookie", "entries": ["ID", "ID"]}], "person": [], "unsure": []}
```

`person` is for what looks alike, but was someone's own. Then compare:

```sh
EXERCISE=$PWD/bin/exercise mise exec -- go test ./internal/server -run TestExerciseAnswers -count 1
```

It fails for each thing that wasn't found, or was put down to the wrong one. Read those: some leave no entry of their own, so only the words can say that they were found.

`mise run test` plays three days of each case, and checks that all of it is where this page says, and no secret anywhere.
