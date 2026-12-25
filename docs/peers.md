# Peers: a design

> **Not built yet.** This describes the version after 0.5. It replaces the portal and its replica with servers that are all alike, and lets an
> admin edit accounts in the portal, with each change approved on another machine.

## What it's for

- **Each server works alone.** It takes changes and signs people in while the others are gone, for any length of time.
- **No server believes another.** One that's taken over can lock people out everywhere. It can't let anyone in at another server, or change an
  account there.
- **One command approves.** It shows what would change, asks, signs and sends. The key never leaves the machine it runs on.

**The line key decides who gets in.** Today a server believes the portal that a passkey is someone's. From now on each server checks the line key's
signature on it.

## What the servers share

A set of facts, of two kinds. Two servers that hold the same facts always come to the same accounts, passkeys and blocks, in whatever order they learned them.

| Fact | Says | Needs the line key |
| --- | --- | --- |
| `set-account` | The whole account | Yes |
| `remove-account` | The account is gone | Yes |
| `add-passkey` | This public key, with this ID and name, is this account's | Yes |
| `start-over` | The same, and it's the account's only one so far. Names the blocks it lifts | Yes |
| `unblock` | Names the blocks it lifts | Yes |
| `adopt` | What was here before facts were signed is now signed or gone | Yes |
| Removed passkey | This passkey's ID is gone for good | No |
| Block | A random ID, and whom it keeps out | No |

Facts that let someone in are signed, and each server checks the signature itself. Facts that only keep someone out aren't, so a server can always act at
once. Sessions, tokens, codes and signing keys are no facts: they stay on their server. So does the name that someone gives a passkey later.

## The rules

1. **Together, not replaced.** A server adds what it learns to what it has. It takes nothing away because another server doesn't have it.
2. **For an account, the newest signed fact counts,** by the time that the signing machine wrote into it. Of two with the same time, the one with the
   higher ID. No server's clock plays a part.
3. **A passkey counts** if a signed fact gives it to an account that exists, unless its ID was removed, or that account has a later `start-over` or
   `remove-account`.
4. **A removed passkey never comes back.** Not by an older fact, and not by a newer one: a person makes a new passkey, which has another ID.
5. **Someone is blocked while any block isn't lifted by its ID.** An `unblock` lifts only the blocks that it names, so one made elsewhere at the same
   time stays, whatever the clocks say.
6. **A block ends what's there when a server first learns of it,** also if it's lifted by then. A removed passkey or account does the same for its sessions.
7. **Two accounts with one username or email:** the one whose fact is older keeps it. The other can't be used until it's changed, and the portal says so.
8. **A signed fact is taken twice without harm.** It changes nothing the second time, so no server has to know what was used at another.
9. **A person's fact works for 30 minutes from its signing; between servers it has no end,** since a server may have been away for weeks.

**What an unsigned fact may be about** is bounded, so that a hostile server can't fill the others' disks: a removed passkey only if the
passkey is known, by its own fact or one that came with it, and at most 16 blocks at once for each known account. Someone with 16 is blocked anyway, and the server that has the 17th offers it again.

**What's old is forgotten** only where forgetting changes nothing: a server keeps the newest `set-account`, `remove-account` and `start-over` of each account, every
`unblock`, and each passkey's fact together with its removal.

**Sign counters** aren't kept today, since passkeys that are synced between devices have none. Nothing changes: a copied hardware key isn't noticed, on one server or several.

**Issuers stay apart.** Each server has its own name, signing keys, apps and sessions. An ID token of one is worth nothing at an app of another. A passkey's answer counts only
at the server whose page asked for it.

## How a change is made

**In the portal,** an admin fills in a form and saves. That makes a pending change, on that server only, for 30 minutes. It's shown to every admin with the time that's left
and a Cancel. A second change of the same kind for the same account replaces the first. Nothing else has changed yet.

**A new passkey** is made first and approved after, since the fact holds its public key:

| Who | How it starts |
| --- | --- |
| Someone signed in | "Add a passkey", confirmed with one they have |
| Someone without one | A link that works once, for 30 minutes. An admin makes it in the portal, confirmed with their passkey |
| Nobody can sign in | `symbolon line add-passkey` or `start-over`, signed and pasted at `/line`, as today. It allows making a passkey, and no longer lets anyone in by itself |

The page then waits, and goes on by itself once it's approved.

**`symbolon approve`** takes the line key on standard input and the portal's address:

1. **Fetch.** It signs a request with the time and that address. The server answers only to a signature by the line key that's less than a minute old, and names it.
   Everything else gets the same refusal, whether something is pending or not.
2. **Check.** For the old side it gets the account's present fact, and checks the signature itself. If there's none, or it's wrong, it says so.
3. **Show.** Old and new, side by side, each account in full with what changes marked. The words are the command's own. Values are quoted, with
   everything that isn't a visible character escaped, so none can hide or imitate a line.
4. **Ask,** for each change by itself.
5. **Sign and send** the very bytes that were shown. The server takes them only if that change is still pending, unless they're pasted.

So a change that's swapped after it was shown isn't what gets signed, and one approval can't land on another change: the signature covers the content,
not a number.

**For a dialog,** the question can be asked by another program: `--show` prints the changes, each with the SHA-256 of what would be signed, and `--approve HASH` fetches again and signs only what has
that hash.

**Without a way to the server,** `/line` gives the pending change as text, `symbolon approve --request FILE` prints the signed line, and it's pasted at `/line`. `symbolon line set-account` and
`remove-account` need no pending change, as today.

## How servers talk

Each has a list of the others, with their public keys. The link stays as it is: TLS 1.3 with a hybrid key exchange, on which both ends prove their key by signing a value that only this
connection has.

Once a minute, and after each change, a server sends each other one the hash of its facts. If the other's hash differs, both send all their facts. The answer also has the other's sessions, for the portal
to show, and the request names those to end. Any server passes on what it learned from another, so one that's gone is no loss, and one in the middle can't
keep two others apart if they also know each other. **Connect every pair.**

A server that starts asks the others first, for at most 10 seconds, so that one that was off for weeks doesn't let in someone who was removed meanwhile.

**The portal lists every server by name, in lexical order,** its own among them: whether it answered, and whether it has the same facts.

**`max_silence`,** off unless set, stops sign-ins once no other server was heard from for that long. It trades working alone for certainty about blocks.

**A server without `[portal]`** has no portal. That leaves less to attack there, and no more: someone who takes over the server can still send the others whatever they like. What protects
those is that they check every signature.

**A new server** starts empty, with the others in its list and itself in theirs. It has everything after one exchange. **One that's given up** is taken out of the lists. What it removed or
blocked stays.

## Who can do what

| An attacker has, or does | Elsewhere they can | They can't, because |
| --- | --- | --- |
| **One server** | Block everyone, remove every passkey, end every session, on all servers. Read everything that's shared, and who is signed in where | Add or change an account or passkey elsewhere, or lift a block: it needs the line key (each server checks) |
| It lies about the time | Nothing | Rules 2 and 5 use no server's clock |
| It sends old facts again | Nothing | Rules 1 to 5 give the same result |
| It holds back a removal or block | Let that person in at its own apps, where it could anyway | The others get it from each other |
| It holds back an approved change | The same. The change may also appear elsewhere late | A newer fact about that account wins, and a removal always does |
| It shows the approver an old account as the present one | Have an admin sign that old account again, if they don't look | The command shows the whole account, not only what changed |
| **It shows its own passkey as someone's new one** | **Get in as that person, everywhere, if an admin approves it** | Only by an approval. No server can prove whose passkey it is, so approve one only while that person is asking. If a server is in doubt, use another's portal |
| It floods the others | Use the space for 16 blocks an account | Unsigned facts are bounded |
| **A way to write one database** | The same as that server | The same |
| **An admin's open portal** | Make pending changes, and links for new passkeys that wait for approval | Nothing counts without the approver |
| **The network, or the name in DNS** | Refuse service. With a certificate for the name: read a pending change while it's fetched, or show another | It has no signature. What's signed is what was shown |
| **A stranger at the portal** | Nothing | Pending changes are for admins and the line key |
| **A line that was signed and never used** | Use it, if they have it: at a server within 30 minutes, from a server they hold at any time | It says what an admin once approved. A newer one undoes it |
| **The line key** | Everything | |

Being locked out by a hostile server is the price of a block that works at once. After taking it out of the lists: `unblock` for those it blocked, and `start-over`, with
a new passkey, for those whose passkeys it removed.

**A passkey's confirmation isn't shown to the approver.** It would look like proof, but a hostile server can have someone confirm anything while they sign in there.

## From 0.5, and back

The new version adds tables and changes none. It keeps the present ones filled, as the result of the facts, so an older version can use them.

**Up:**

1. Upgrade both servers, each with its new configuration: `line_key` on both, the other in each one's list. What a 0.5 server holds has no signature, and goes on working where it is. The two
   versions don't exchange anything, so do both within `max_staleness`.
2. The portal shows one pending change: everything that has no signature yet. `symbolon approve` lists each account and how many passkeys it has, asks once, and signs a fact for each, then `adopt`.
3. The other server gets them, and drops whatever unsigned remains. **Nobody makes a new passkey, and nobody is signed out.**

Those facts carry the time at which the passkey was made, and accounts the oldest time there is. So any change signed since then, on either server, is newer.

**Back:** the older version and its configuration, on both. Everyone and everything is as it was. On the way up again, what 0.5 took away stays away, and what it added needs
approval before it counts.

**Another line key** works the same way: facts by the old one count as unsigned, wait for one approval with the new one, and work where they are until then. After a theft, look at that list closely.

## What goes

- The replica's setup, its signed copies and `max_staleness`.
- The list of used lines, and the times that kept an old line from undoing a block.
- "Copy" of an account's TOML in the portal.
- Lines of the old format: they name one portal, and other servers couldn't check them.
