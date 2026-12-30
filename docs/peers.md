# Peers

How servers for the same people share accounts, passkeys and blocks without believing each other, and how a change is approved.

## What it's for

- **Each server works alone.** It takes changes and signs people in while the others are gone, for any length of time.
- **No server believes another.** One that's taken over can lock people out everywhere. It can't let anyone in at another server, or change an
  account there, with [three exceptions](goals.md#2-a-server-thats-taken-over-lets-nobody-in-elsewhere): a machine's secret for several servers that was sent to it, an admin who approves what it made up, and a server that starts new, empty or
  from a backup and has only its word for who was removed.
- **One command approves.** It shows what would change, asks, signs and sends. The key never leaves the machine it runs on.

**The line key decides who gets in.** Each server checks its signature on every account and passkey.

## What the servers share

A set of facts, of two kinds. Two servers that hold the same facts come to the same accounts, passkeys and blocks, in whatever order they learned them.

| Fact | Says | Needs the line key |
| --- | --- | --- |
| `set-account` | The whole account | Yes |
| `remove-account` | The account is gone | Yes |
| `add-passkey` | This passkey is this account's: its ID, public key and what else checking it needs | Yes |
| `start-over` | The same, and that it's the account's only one so far. Names the blocks of that account it lifts | Yes |
| `unblock` | Names the blocks of one account that it lifts | Yes |
| `baseline` | Every account and passkey there is. Takes the place of what was signed about them before | Yes |
| Removed passkey | This account's passkey with this ID and public key is gone for good | No |
| Block | This account is kept out, by the block with this random ID | No |

Facts that let someone in are signed, and each server checks the signature itself. Each names the deployment's `rp_id`, so another deployment with the same key can't use it, and names accounts by their ID.
Facts that only keep someone out aren't signed, so a server can always act at once. Sessions, tokens, codes and signing keys are no facts: they stay on their server. So does the
name that someone gives a passkey later: its first one goes with it.

## The rules

1. **Together, not replaced.** A server adds what it learns to what it has. It takes nothing away because another server doesn't have it.
2. **For an account, the newest signed fact counts,** by the time in it. At the same time, a removal comes before the rest, and then the higher ID. That time comes from the signing machine, and is
   always later than what the servers already have about the account, so its clock may be slow. A line that isn't later, since it was signed without asking them, is refused at `/line`. `approve` refuses if that clock is more than a minute from that of every server that answers. No server's clock plays a part.
3. **A passkey counts** if a signed fact gives it to an account that exists, unless it was removed, or that account has another `start-over` or `remove-account` that isn't older.
4. **A removed passkey never comes back,** by an older fact or a newer one. A person makes a new passkey, which is another one.
5. **Someone is blocked while any block of theirs isn't lifted.** A fact lifts only the blocks it names, and only those of its own account. So a block that was made elsewhere at the same time stays,
   whatever the clocks say.
6. **A server that first learns of a block ends what that account has there,** also if the block is lifted by then. It does the same for the sessions of a passkey or account that's gone.
7. **Only the newest `baseline` counts. No older signed fact gives anyone an account or passkey.** What a baseline lists counts as signed at its time. It neither lifts a block nor brings back a removed
   passkey, and blocks that a signed fact lifted before it stay lifted.
8. **Two accounts with one username or email: neither can be used, nor their passkeys,** until one is changed. A passkey ID that two accounts claim belongs to the one that was signed first.
9. **A signed fact is taken twice without harm.** It changes nothing the second time, so no server has to know what was used at another.
10. **A person can use a signed fact for 30 minutes; between servers it has no end,** since a server may have been away for weeks.

**Unsigned facts are bounded,** so that a hostile server can't fill the others' disks. A removed passkey is taken only if the server knows that passkey, or its signed fact came with it. For each known account a
server keeps 16 blocks that aren't lifted. When there are more, it makes one of its own that stands for the rest, which the portal calls "and more", and a new one if that was lifted and there are
still more. So none is dropped without an admin lifting that one knowingly. An `unblock` names what all servers have, so one is mostly enough.

**What's forgotten** changes nothing: a `set-account` that has a newer one, and what a `baseline` replaced, but for the blocks it lifted.

**Sign counters** aren't kept, since passkeys that are synced between devices have none. A copied hardware key isn't noticed, on one server or several.

**Issuers stay apart.** Each server has its own name, signing keys, apps and sessions. An ID token of one is worth nothing at an app of another. A passkey's answer counts only
at the server whose page asked for it.

## How a change is made

**In the portal,** an admin fills in a form and saves. That makes a pending change, on that server only, for 30 minutes. Every admin sees it with the time that's left
and a Cancel. There's at most one for each account, and another has to wait until it's cancelled. Nothing else has changed yet. A new account gets a random ID, so that two servers never give out the same one.

**A new passkey** is made first and approved after, since the fact holds its public key:

| Who | How it starts |
| --- | --- |
| Someone signed in | "Add a passkey", confirmed with one they have |
| Someone without one | A link that works once, for 30 minutes. An admin makes it in the portal, confirmed with their passkey |
| Nobody can sign in | `symbolon line invite`, signed and pasted at `/line`. It allows making a passkey, as the link does, and lets nobody in by itself |

The page then waits, and goes on by itself once it's approved. The pending passkey goes away if its account is blocked, or if the passkey that allowed it is removed.

**Blocking an admin takes back what they asked for,** on every server that learns of the block: each change of theirs that waits, whoever it's about. While they're blocked they can't ask for another.

**`symbolon approve`** takes the line key on standard input, and the address of every server's portal:

1. **Fetch,** from each. It signs a request with the time and that address. A server answers only to a signature by the line key that's less than a minute old, and names it.
   Everything else gets the same refusal, whether something is pending or not.
2. **Check.** The old side is the newest signed fact that any of them has. It checks each signature itself. It says which servers didn't answer.
3. **Show.** Each account in full, with what changes marked, and when the old side was signed. Old and new have a line each, so that text that runs from right to left can't swap them. For an `unblock`, how many blocks and
   when each was made. The words are the command's own. Values are quoted, with everything that isn't a visible character escaped, so none can hide or imitate a line. In IDs, usernames, emails, groups and
   the names of apps, attributes and servers, so is everything outside ASCII, since a letter of another script can look like one of ours. People's names, passkeys' names and the values of attributes stay readable.
4. **Ask,** for each change by itself.
5. **Sign** what was shown, with a time and a random ID.
6. **Send it to every server,** and say which took it. One that has the pending change drops it. One that didn't answer gets it from the others.

**What a portal sends is bounded.** An answer has at most 8 MiB and 400,000 commas, and one with more than 100 pending changes, which is all that a server lets wait, counts as none: the command says so and goes on with the others.
How long the command takes grows with what's sent, not with its square.

**It signs nothing that it can't read in full,** since signing an account replaces all of it. It says in each request which version it is and what it can read. A server withholds a change or list that
this one would sign without a part, and says why. The command also checks by itself, whatever the server says: a change, account or passkey with something unknown is refused. Once a server holds a line that the
line key signed and the command can't read in full, it signs nothing until it's updated.

So a change that's swapped after it was shown isn't what gets signed, and one approval can't land on another change: the signature covers the content, not a number. And one server can't keep an approved
change from the others.

**For a dialog,** another program can ask the question: `--show` prints the changes, each with the SHA-256 of its kind, old side and new side. If there's something to warn of, such as a
server that didn't answer, lines that don't count or a change that can't be approved, each change has it in `warnings`. With no change left, the list is empty, and standard error has the warnings as always. `--approve HASH` fetches again, and signs only what has
that hash.

**Without a way to a server,** the portal gives the pending change as text, `symbolon approve --request FILE` prints the signed line, and it's pasted at `/line`, on any server. A request has what was signed about its account. If that's
in a `baseline`, which has every account, only an admin's request does. The command then says "unknown" to whoever brings that of a link, as it does for all that a request leaves out: also how many passkeys someone has. `symbolon line` still signs `set-account` and
`remove-account` with no pending change.

**A block or a removed passkey needs no approval,** so it goes only to the server it was made on, and from there to the others. If that server may be hostile, look at another's portal too.

## How servers talk

Each has a list of the others, with their public keys. The link is TLS 1.3 with a hybrid key exchange, on which both ends prove their key by signing a value that only this
connection has.

Once a minute, and after each change, a server sends each other one the hash of its facts, without unsigned ones about what it doesn't know. If the other's hash differs, both send all their facts. The answer also has the other's sessions, for the portal
to show, and the request names those to end. Any server passes on what it learned from another, so one that's gone is no loss. **Connect every pair,** so that none in the middle can keep two others apart.

**There's always room for the others.** A connection that hasn't proven a server's key is a stranger's. There are 64 of those at most, and a new one takes the place of the oldest. A server that has proven itself has 6 places
of its own, which nobody else can use up, and is refused a seventh. Every connection ends after 20 seconds, or after 5 in which it's silent between requests.

A server that starts asks the others first, for at most 10 seconds, so that one that was off for weeks doesn't let in someone who was removed meanwhile. If none answers, it works alone.

**All facts must fit in a message of 2 MiB.** A signed line has about 6 kB, so that's an account and two passkeys each for over 100 people, or for about 700 right after a `baseline`, which is one line. Each `unblock` and each removed passkey
stays, too. Once it's too much, the servers no longer hear of anything from each other, blocks included, though each still works alone. The log says that the facts no longer fit, `symbolon_peer_result` is `failed` or `refused`, and the portal shows it. **Sign a
new `baseline`** then, which drops every earlier line but an `unblock`.

**The names in a message's objects have at most 512 KiB together,** as sent and with their quotes, known or not. A message with more is refused, as one with over 40,000 commas is. The most that this version sends is about half of that.

**It has at most 13,334 refusals,** which are blocks and removed passkeys. This version writes three fields of each, so the limit on commas leaves room for fewer. A message with more is refused, since one that's passed over in silence could be a block.

A later version may add fields, but must stay within all four limits, since a server that can't read a message hears of no block in it.

**On a connection of its own, a server tells the others how far its audit trail goes,** and sends the entries to those that it's told to: [between servers](trail.md#between-servers). Each kind of message is read apart, one at a time from each server, so no fact waits for that, however slowly it arrives. Nothing of it changes who gets in. These are no facts, so nobody passes them on.

**The portal lists every server by name, in lexical order,** its own among them: whether it answered, whether it has the same facts, and which one needs an upgrade.

### Servers of different versions

**Each message says the sender's version and what it can read:** the version of lines, and each feature of them that came after 0.6. Only servers that proved themselves are told, and the approver. Of the answer, a
server keeps the version if it has the form of one, and the names that it knows itself. So none of it is in the other one's words.
A request that's carried by hand, which whoever has a link can get too, names no version, and only the features that the change itself takes.

**Servers also tell each other which parts of the [beta](deployment.md#one-device-at-several-servers-beta) they have on:** `beta-device-join` if `device_join` is configured, and `beta-device-header` if `device_header` is. Only a portal compares devices, so
a server says it when it asks, if it has a portal itself, and when it answers, if its own list names a portal for the server that asked. No line needs either, so one that's missing holds back only that part of the beta. The approver isn't told.

- **"In step" means the same facts, and that both can read all of them.** One that can't is `outdated`, which is neither `refused` nor `unproven`. Facts still go both ways.
- **A new feature waits for every server in the list.** An admin can't ask for a change that needs one before each has said that it can read it, and a signed line with it is refused. 0.6.1 says nothing, so it can't. One that lies, or
  went back to an older version, holds back that feature and nothing else, until it's upgraded or taken out of the list.
- **So a machine's account says where it may be used, and has keys or the word that it uses none, only once every server has 0.7.** Until then the form leaves that out and names the servers to upgrade, and so does `approve`. From then on each new or changed one has to say it. The rule and the form take a server that can read only a part of that for one that can read none of it.
- **A server that has something it can't read says that it's the outdated one.** That can happen after going back. It passes the line on whole, works from what it knows, and refuses to change or remove that account, or
  to be the source of a `baseline`: either would erase the rest.

[Versions that work together](deployment.md#versions-that-work-together) has the table and the order to upgrade in.

### Lines of a later version

A line starts with its version: `symbolon-line-v2`, or since 0.7 `symbolon-line-v3` for an account that says where its machine calls from or its secrets work, and for a `baseline` that has one. A `v2` line that says either is malformed. A server that meets a later version, in its database or from another server, passes over it: the line counts for nothing there,
and stops none of the others. It's no attack, so it raises no `peer_refused`. The log, the portal and `symbolon approve` say so, and `symbolon_later_lines` counts those it has.

- **In the database, one is never deleted,** unless the line key changes and the new one didn't sign it.
- **From another server, it's kept if the line key signed it,** which can be checked without understanding it. There's room for 64 of at most 16 KiB each, and they're
  passed on if they fit in the message. The rest is only passed over, and comes again after an upgrade.
- **No server is in step while it holds one,** since it can't read it. Two that each hold 64 or more may hold different ones, and count as having the same: each filled up in its own order.
- **A line of our own version with a wrong signature is refused,** as is every line after it.

0.6 can do none of this: it doesn't start with one in its table `signed`, `v3` included, and as a peer it stops at the first. So the ones that it can read are sent first. 0.7 keeps those of a later version that it's sent in another table, and sends them in another field. The two
are never in step then, which is true: 0.6 lacks something.

**The rules for whoever changes the format:**

1. **A line keeps its three parts,** version, content and signature, with "." between them, and its version is the signature's purpose. Otherwise an older server can't tell who signed it.
2. **What restricts someone never travels as a field that an older version ignores.** That version would let the person in, and every monitor would be green. It gets a new line version, which
   an older server passes over, and says so. A field may be added only if ignoring it lets nobody in who should stay out.
   Either is a feature, listed in `internal/facts/reads.go`: a test fails for a field that isn't.
3. **A new scheme for signatures gets a new line version,** so that nobody takes its lines for forged ones.
4. **A version that can read lines of the table `later` must verify them first.** Only their signature was checked, not whom they're for.
5. **Nothing writes a new version until every server in the list can read it,** and the release before can still run on the same database.
6. **A step of the schema that the release before can't live with marks the database:** it puts how many steps a version must know into `meta`, as `oldest`. From 0.7 on, an older version then refuses to
   start and changes nothing. That ends the way back, so it takes a release in between that can read both.

**A new field of an account** starts no wait for a baseline, since the saved hash covers accounts as they're stored. An older version doesn't use it, and rule 2 decides whether that's safe. From 0.7 on, one notices the
field and leaves that account alone.

### Which servers get a portal

**One portal, on the server you trust most, is right when the others are more exposed.** The approver has to believe a portal in who is behind what it shows: whose a new passkey is, and which admin asked for a change. No signature helps there. A server
without `[portal]` is never asked. All that's ever signed of what it says are IDs: of its wait (below), and of blocks when an admin lifts them. Each has 26 letters and digits, and is shown to nobody. It hears nothing of who is signed in at the others, or on what device, and can't end a single session there.

The price: while that one portal is down, nobody can change an account, add a passkey or lift a block. Signing in goes on everywhere. Servers that you trust alike can each have one, and then any of them will do.

**Without a portal, a server someone took over can still:**

- block anyone and remove any passkey, on all servers, which ends that person's sessions there, or that passkey's;
- hold back blocks and removals from a server that starts new, empty or from a backup, and so bring people back there (below);
- use a machine's secret that was sent to it at the other servers that the secret names, from an address that the account lists, so give each server a secret of its own, or the machine a key, which it never sends;
- read every account, public key and hash of a machine's secret, and what else the facts say;
- sign in as anyone at the apps that use it as their issuer, and keep or change what passes through it there;
- keep people out of those apps, and let in there those who were blocked or removed;
- show people a page of its own when they sign in, clutter their browser's cookies, have their device replace a passkey, and claim false sessions, though not in its own words.

It can't add or change an account or passkey elsewhere, make a pending change or a link, sign a person in at another server, or use an answer that a passkey gave on its page there. **So an app that matters should use the issuer
you trust most.** What an app of the exposed one gives access to, such as a network or a room where people give orders, an attacker has too.

**A new server** starts empty, with the others in its list and itself in theirs. It has everything after one exchange, if they're honest. **A server that lost its database, or has it from a backup, must not take a
less trusted one's word for what's missing:** that can hold back a removal, and so bring back an old admin with their passkey. Before it starts, take the less trusted one out of its list. Restore the newest backup, or fill it from a server you
trust as much. Look through every account, repeat what was removed since, and sign a `baseline`. Then put the other one back into the list. **One that's given up** is taken out of the lists. What it removed or
blocked stays.

## Who can do what

| An attacker has, or does | Elsewhere they can | They can't, because |
| --- | --- | --- |
| **One server** | Block everyone and remove every passkey, on all servers, which ends their sessions. Read everything that's shared, and with a portal who is signed in where | Add or change an account or passkey elsewhere, or lift a block: it needs the line key, and each server checks. The rows below have the ways in that are left: a machine's secret, an admin who approves what isn't so, and a server that starts with nothing else to go by |
| It changes its audit trail, or stops telling of it | Have it lie from then on | The others have [what it signed before](trail.md#what-the-others-notice), and note the difference. A false alarm changes nothing but their trails, where it's counted after a few |
| It wants to know what people do elsewhere | Learn how many entries each server's trail has, and their hashes | Only a server in `send_to` gets entries, and it can't ask for them. If yours is, it has [all that they say](trail.md#between-servers) |
| It lies about the time | Nothing | Rules 2 and 5 use no server's clock |
| It sends old facts again | Nothing | Rules 1 to 7 give the same result |
| It gives a block or passkey the ID of another | Nothing | An ID counts only together with its account, and a passkey's with its public key |
| It holds back an approved change | Delay it at servers that `approve` couldn't reach, until those hear from an honest one | `approve` sends it to each, and says which took it |
| It holds back a block or removal that was made on it | Keep that person in everywhere, until an admin does it at another server | Only that admin can notice. Another portal shows it isn't there |
| **It holds back removals and blocks from a server that starts new, empty or from a backup** | **Bring back whoever was removed there, such as an old admin with their passkey** | Only until a server that has them tells it. [Take the less trusted one out of the list first](#which-servers-get-a-portal) |
| It shows the approver an old account as the present one | Nothing, if another server answers | The newest signed fact of all is shown. With no other answer, its date tells |
| **It has a portal, and shows its own passkey there as someone's new one** | **Get in as that person, everywhere, if an admin approves it** | Only by an approval. No server can prove whose passkey it is, so approve one only while that person is asking, and give no portal to a server you trust less |
| **It has a portal, and shows a change there that nobody asked for** | **Add an account, make someone an admin, lift a block or remove an account, everywhere, if an admin approves it** | Only by an approval. The change is shown in full beside what was signed, but "Asked by" is that server's word. Approve it only if you know that this admin wants it |
| It offers a `baseline`, sends an old one, or pretends to wait | Nothing | One is signed only when it's asked for, from the server that was chosen, after every difference was shown. An old one ends no wait. By not answering it can stop one from being made, until it's left out |
| It sends the approver any number of changes, blocks or lines | Have its own answer passed over. A `baseline` then has to leave it out | [What a portal sends is bounded](#how-a-change-is-made) |
| It lies about its version, or about what it can read | Hold back what's new, until it's taken out of the list | A change that needs nothing new asks for none of that. Saying that it can read everything only means that it ignores a part itself |
| It says that the approver, or itself, can't read a change | Hold back what waits on it, or a `baseline`, until it's left out | Only the line key's own lines can stop the command for all |
| It has its sessions carry a message, or its wait a strange ID | Nothing | A browser's name is one that we know, an app one that the account may use, and the IDs of a wait and a device have one form |
| It claims that its sign-ins are on someone else's device, by its ID, certificate or join ([beta](deployment.md#one-device-at-several-servers-beta)) | Have its own sign-ins shown under a device of the same person, as its word | A portal compares each claim with what its own server recorded, so it joins nothing that others saw. A join is told only to the server whose portal asked |
| It wants to know who shares a computer (beta) | With a portal and `device_header`, find out who else uses a certificate that it has seen, at each server that has that on too | Not prevented. The hash that names a certificate for one person has no secret in it, since every server must be able to make it. [Leave the setting out](deployment.md#one-device-at-several-servers-beta) where that matters |
| It sends someone a link to join devices, or passes one on (beta) | End a join that they have, if they say yes to it with their passkey: their device is then shown on its own, until they join it again | Both ends need the same person's passkey. The two match only for one start, in the browser and at the portal where it began, within a minute |
| It's the server chosen for a `baseline` | Add an account or passkey, if an admin says yes to a difference that they shouldn't | What another server doesn't have, or has otherwise, is asked by itself |
| It floods the others | Use the space for 16 blocks an account, hide a real one among them, and keep two fifths of a processor busy | "And more" keeps the account blocked until an admin lifts that too. A message has at most 2 MiB, 40,000 commas and 512 KiB of names, so it can't fill the memory. A server handles one call at a time from each other one, which then waits four times as long as that took, and checks no more signatures after one of our version that's wrong. It keeps 64 lines that only a later version can read, and none that the line key didn't sign |
| It holds all the connections it can | Use its own 6 places, and otherwise what a stranger can (below) | Each server has places of its own, and a connection ends after 20 seconds |
| It keeps a machine's secret that was sent to it | Use it at the other servers that the secret names, from an address that the account lists | Each server checks both, and only the line key can change them. A secret that names one server is worth nothing elsewhere. A machine with keys sends no secret, and what it signs names one server. One from before 0.7 names none, and works at all until its account is changed |
| Its pages set cookies for the whole domain, since all share it | Fill someone's browser with so many that another server refuses it, until they delete them | No cookie of ours can be set or read that way. For an admin, a browser profile that never opens the exposed server helps |
| Its pages use the shared `rp_id` | Have a person's device replace the passkey they have for all servers, if they agree to a prompt there, or hide it, in some browsers without one | The new one counts nowhere until it's approved. Two passkeys in different places are the way back |
| **A way to write one database** | The same as that server | The same |
| **An admin's open portal** | Read everyone's name, email, groups and sign-ins, on all servers. Ask for changes, and cancel those of others. End that admin's own sign-ins. Keep it open by using it, until the sign-in ends | A change counts only once it's approved. A block, a link, a passkey and the end of someone else's sign-in each take the admin's passkey again |
| **An admin's passkey, and what unlocks it** | Be that admin at every server and app they may use. Block everyone, on all servers. End sign-ins, make links for new passkeys, ask for changes, and rename or remove that admin's other passkeys | Change no account, add no passkey and lift no block without the approver, so approve nothing that you didn't ask that admin about. Remove the passkey, or if they can't get in any more, block them and use [`invite --start-over`](../README.md#accounts) |
| **A stolen link for a new passkey** | Make a passkey that waits for approval, and then read what was signed about the account: its email, apps and groups | The link works once, so its owner finds it used and says so. Approve while they're asking |
| **The network, or the name in DNS** | Refuse service. With a certificate for the name: read a pending change while it's fetched, or show another | It has no signature. What's signed is what was shown |
| **A stranger at the port for servers** | Hold 64 connections, and keep a processor busy with handshakes and proofs. Keep servers apart only while they open 64 new ones in the time that a server takes to prove itself, which is a few round trips, each time one tries | It hears no fact, and no message of its is read. Its oldest connection makes room for a new one. Only the other servers should reach that port: [what the deployment must provide](deployment.md#what-the-deployment-must-provide) |
| **A stranger at the portal** | Nothing | Pending changes are for admins and the line key |
| **A line that was signed and never used** | Use it, if they have it: at a server within 30 minutes, from a server they hold at any time | It says what an admin once approved. A newer fact about an account undoes it. For a passkey, that's removing it, or `start-over` |
| **The line key** | Everything | |

Being locked out by a hostile server is the price of a block that works at once. After taking it out of the lists: `unblock` for those it blocked, and `start-over`, with
a new passkey, for those whose passkeys it removed.

**A passkey's confirmation isn't shown to the approver.** It would look like proof, but a hostile server can have someone confirm anything while they sign in there.

## Waiting for a baseline

The tables of accounts, passkeys and blocks hold what the facts come to. The server saves their hash, without the names and last use of passkeys. **If the tables don't match it, something else wrote
to the database, and the server waits for a `baseline`.** It checks that in every transaction that writes either. It also waits if its `line_key` changes. While it waits:

- It works from the tables. No signed fact gives anyone an account or passkey there.
- Signed facts are kept and passed on, and count for nothing here yet, but for the blocks they lift, which go from the tables at once.
- Blocks and removed passkeys count at once, here and at the others. They're written to the tables too. A block that something else wrote there becomes a fact.
- The portal says that it waits, and takes no other change.

**Each wait has a random ID, and only a `baseline` that names it ends it.** So one from before can't, whoever sends it. The ID is a new one whenever the tables changed since they were last checked, also during a
wait, and the server checks in the same transaction that takes the `baseline`. So nothing that was written after the list was fetched is lost: the wait goes on, and the command says so.

`symbolon approve --baseline URL` makes one. Without that option the command never signs one, whatever a server offers. It takes the accounts and passkeys from the server at that address, and the waits from all. Then:

- **Every server must answer.** Each names the others in its list, and the command refuses if one of those wasn't given. For one that has no portal, or is gone, `--without NAME` says so. It isn't asked, and an account or passkey that only it has is lost. What it blocked or removed comes over the link and counts. Its wait ends too: the chosen server heard the ID over the link.
- **It lists every account in full, and every passkey with its date.**
- **A machine that's new or changed must say as much in it as by itself,** and its new secrets end as soon. The command refuses the list otherwise, until you say no to that account, and so does each server. One that's as it was signed stays as it is. So does
  one that nothing signed tells of, as with a new line key. A server that waits or has nothing signed can't tell what's new, and leaves that to the command.
- **What the servers don't agree on comes first, each with its own question:** an account or passkey that another one doesn't have, or has in another form, and each newer signed fact that this would undo, such as a removal. Any signed fact that disagrees counts, whatever
  its time, since the tables hold none. Of a passkey, every difference counts: its flags, transports, kind and date, and its name, which someone may have changed on one server.
  "No" leaves the entry out. Only what the chosen server has can go in, never what another one offers.
- **It fetches everything again before it signs,** and starts over if anything changed. The `baseline` is later than every signed fact there is.
- With `--show` and `--approve HASH`, one hash covers the whole list, its waits and every difference.
- **At the end it names every server that still waits.**

A signed change that reaches a waiting server is kept there without effect. `approve` says that too, not just that it was taken.

**Another line key,** if nobody stole the old one ([otherwise](deployment.md#emergencies-with-the-line-key-or-a-link-key)):

1. Settle a clash first, while `symbolon_clashes` isn't 0: neither account is on the list, nor its passkeys.
2. Put the new key in each server's `line_key`, one after the other. Each then waits. **Nobody makes a new passkey, and nobody is signed out,** but blocks that the old key lifted are back.
3. Once the portal lists every other server as waiting, or after a few minutes if one never does, run `symbolon approve --baseline` with the address of the one you trust most, and `--without` each that has no portal.
4. All work from facts again. Those blocks need an `unblock`.

## What went

- The replica's setup, its signed copies, and `max_staleness`: a server that stops when the others are gone doesn't work alone.
- The list of used lines, and the times that kept an old line from undoing a block.
- "Copy" of an account's TOML in the portal.
- Lines of the old format: they name one portal, and other servers couldn't check them. Lines signed from now on have a new version, so neither is taken for the other.
