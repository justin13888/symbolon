# Goals

What symbolon promises, what each promise leaves out, and the tests that try to break it. `docs/standards_test.go` fails if one of those tests doesn't exist. A change that costs a goal something has to say so here.

[`peers.md`](peers.md#who-can-do-what) has every attack that was thought of, [`deployment.md`](deployment.md#who-is-trusted-with-what) what to protect, and [`standards.md`](standards.md) what this adds up to.

## 1. Only the line key lets anyone in

A new account, a new passkey or the end of a block needs a signature by the line key, which is on no server. The signature covers what an admin was shown, not a number. Each server checks it for itself.

**Except:**

- Whoever can write a server's database owns that server, and lets in whom they like there.
- While a server waits for a `baseline`, after a new line key or because something else wrote to its database, it goes by the accounts and passkeys it already has.

**Tried by:** `TestVerify`, `FuzzVerify`, `TestEnterRefuses`, `TestAnyOrder`, `TestThreeServersAgree`, `TestSuggestedChangeNeedsApproval`, `TestNewPasskeyWaits`, `TestOldLinesAreRefused`

## 2. A server that's taken over lets nobody in elsewhere

It can keep people out everywhere, and do as it likes at its own apps. At the others it can neither add an account or passkey nor use what someone did on its own pages.

**Except:**

- It has every machine's secret that's sent to it. A machine with keys sends none, and what it signs for one server is worth nothing at another. A secret works at the other servers that the secret names, for whoever calls from an address that the account lists, so nowhere else if it names only this one. Give each server a secret of its own.
  One that was signed before 0.7 names no servers and works at all of them, until its account is changed. `symbolon check` lists each.
- An admin can approve what its portal made up: its own passkey as a person's new one, a changed account, the end of a block, or an entry of its own in a `baseline` that's made from it. Who asked is only its word. Approve a
  passkey only while its owner is asking, and a change only if the admin that it names wants it. Give no portal to a server that you trust less.
- A server that's new, or starts from an empty or old database, knows only what the others tell it. One that was taken over can hold back a removal or a block, and so bring back a removed admin with their passkey.
  [Take it out of the list first](peers.md#which-servers-get-a-portal).

**Tried by:** `TestThreeServersAgree`, `TestAnyOrder`, `TestPeerIsNotTrusted`, `TestHostileServerCantTakeAnEnd`, `FuzzMessage`, `TestServerCantHideAChange`, `TestAnswerFromAnotherServersPageIsRefused`, `TestServersShareNoSignIn`, `TestSecretWorksOnlyWhereItsFor`, `TestRestrictionsTakeANewerLine`, `TestAssertionIsWorthNothingElsewhere`

## 3. Keeping someone out works at once, and wins

A block or the removal of a passkey needs no signature. A block ends every sign-in and token of that person, and a removed passkey those that began with it. Both travel to the other servers by themselves, and no older or newer
line undoes them by accident.

**Except:**

- A server that can't be reached learns of it only once it can.
- An app with a session of its own keeps it until it next asks symbolon, unless it has a `backchannel_logout_uri`. Then it's told within seconds, if it can be reached, and again for three days if not.
  Only it can end that session. [What it's told of](deployment.md#apps-with-sessions-of-their-own) has the rest.
- A hostile server can keep to itself a block that was made on it. Look at another one's portal too.
- A server that starts from an old database has forgotten what was blocked or removed since, until an honest one tells it. [After restoring a backup](deployment.md#after-restoring-a-backup) has the steps.
- Once all that the servers share is over 2 MiB, they hear nothing from each other until there's a new `baseline`. The portal and the metrics say so.

**Tried by:** `TestBrokenJoinsStopNoBlock`, `TestMarksMakeRoom`, `TestBlock`, `TestWhatEndsAccess`, `TestShortBlockEndsSessionsElsewhere`, `TestBlockArrivesThroughAFlood`, `TestRoomForASwap`, `TestBlockedPersonCantReturn`, `TestRefusalEndsPrompts`, `TestUnsignedFactsAreBounded`, `TestRestHidesNothing`, `TestAsksTheOthersBeforeItServes`, `TestBlockReachesApps`, `TestBlockElsewhereReachesApps`, `TestWhatAppsAreTold`, `TestAppThatIsDownIsToldLater`

## 4. Each server works alone

It signs people in and takes changes while the others are gone, for any length of time.

**Except:**

- Someone who was blocked elsewhere meanwhile still gets in here.
- While no server with a portal is up, nobody can change an account or add a passkey.
- A server that starts waits up to 10 seconds for the others.

**Tried by:** `TestWorksAlone`, `TestTwoServers`, `TestFactsPassOn`, `TestReadyToSwitchTraffic`, `TestAsksTheOthersBeforeItServes`

## 5. People sign in with passkeys only

No password, code, email or support path gets around one. Someone who has lost theirs gets a link from an admin, and the passkey they make with it waits for an approval.

**Except:**

- Machines have a key or a secret, and no pages. A new secret names its servers and ends within 400 days, and the account of either says where the machine calls from.
- A synced passkey is as safe as the account it's synced with.
- An admin who approves can be talked into it. Nothing shows whose passkey it is.

**Tried by:** `TestCheck`, `TestAddRefuses`, `TestAddNeedsItsPermit`, `TestLinkWorksOnce`, `TestPromptStaysWithItsLink`, `TestTokenEndpointRefuses`, `TestOnlyWhatIsNeededIsServed`

## 6. Something stolen is worth little

By default a code or token works only with a key that never leaves the app or machine. Each weaker choice is a setting with a name, [a cost](deployment.md#principles), a warning at the start and [a count of its use](deployment.md#what-is-really-used).

**Except:**

- A stolen browser cookie works until the sign-in ends. Until the next sign-in in that browser, and in [two cases](deployment.md#devices) for longer, whoever has it also passes for that device, if they have a passkey too.
- A stolen passkey, with what unlocks it, works until it's removed.
- The token of a machine that has a secret in place of keys works for whoever has it, for 10 minutes, or until the machine revokes it. Its secret works until it ends, and a machine's key until it's removed, for whoever calls from an address that the account lists. An account that says `anywhere` lists them all, and so does one from
  before 0.7 that says nothing. Either has a warning, but no count.
- A server with nothing signed, or that waits for a `baseline`, takes a machine from one that it has nothing signed about, however weak. `symbolon approve` has compared it with what it could: what was signed, or after a new line key what the chosen server has.
- `allow_long_session` has a warning, but no count. A machine's `legacy_without_dpop` has a warning, and in place of a count [when each of its secrets was last used](deployment.md#monitoring).

**Tried by:** `TestStolenTokens`, `TestCodeIsBoundToItsKey`, `TestPublicAppIsBoundToItsKey`, `TestReplayedCodeEndsItsTokens`, `TestCopiedCookie`, `TestSignInEnds`, `TestEndSession`, `TestDeviceIsNeverGuessed`, `TestSignInsAreGroupedByDevice`, `TestForgedCertificateIsIgnored`, `TestJoinTakesBothEnds`, `TestJoinWorksOnce`, `TestCertificateIsTheLastOne`, `TestMarksAreForThoseThatTakePart`, `TestHostileServerJoinsNothing`, `TestClaimOfBothLinksJoinsNoOthers`, `TestJoinsAreOffByDefault`, `TestWarnings`, `TestUseIsCounted`, `TestMachineWarnings`, `TestMachineCallsFromItsAddress`, `TestNewMachineMustSayWhereItMayBe`, `TestMachineMustSayWhereItMayBe`, `TestBaselineHoldsMachinesToTheSame`, `TestListHoldsMachinesToTheSame`, `TestLogoutTokenIsNoIDToken`, `TestTokensOfAMachineAreLimited`, `TestMachineRevokesItsToken`, `TestSecretSaysWhenItWasUsed`, `TestStolenMachineToken`, `TestMachineMustProveAKey`, `TestMachineAssertionIsChecked`, `TestMachineWithAKeyCallsFromItsAddress`, `TestWhatEndsAMachinesBoundToken`, `TestMachineRevokesItsBoundToken`, `TestMachineProofsCountOnce`, `TestKeySaysWhenItWasUsed`

## 7. The database and the configuration sign nobody in

Whoever reads both, or a backup of them, finds hashes and public keys.

**Except:**

- They do find names, emails, groups, attributes and who was signed in.
- The key files are secret: a signing key makes ID tokens for that server's apps.
- This is about reading. Whoever can write either owns that server.

**Tried by:** `TestDatabaseHoldsNoSecret`, `TestTokenIDIsHashed`

## 8. What happened can be shown

Who did what and when, on every server, and a server that rewrites it is noticed at another.

Each server has [a trail](trail.md) of its own, in which a change shows, and [the others notice](trail.md#between-servers) if it's written again. Those that you name keep a copy. In [an exercise](exercise.md), investigators of our own, so no outside review, who only had what an admin has, found nearly all that an attacker did. It never keeps anyone from signing in, and holds nothing that would let someone in.

**Except:**

- A server notes each change, removal and block that it learns, and from which other one. Who did it is only noted where it was done, and [what a baseline did, nowhere](trail.md#look-at-every-server). So look at every server's trail before you say that something didn't happen.
- Whoever owns a server can have it lie from then on, or say nothing. What [the others were told before](trail.md#what-it-cant-do) is safe but for the last seconds, or minute without copies, and only those in `send_to` know what it was. With a single server, or if all are taken over, only a copy elsewhere shows a change.
- Someone who floods a server [hides some of what they did themselves](trail.md#what-a-flood-can-hide): strangers which attempts they made, a stolen session or an app the details of what it did again, and a passkey with about 125 sign-ins also which of those it was. None
  hides how often, that a person opened an app or did something to an account, or anything that another person did. From where, or with which browser, a session was used again takes 30 networks or 30 browsers a day to hide. Any IPv6 range of /43 has that many networks, and a browser's name can be made up.
- Whoever keeps at it fills the trail, [in 118 days with a passkey, in 90 with an admin's if there are 100 accounts, and in 24 with an app that 100 people use](trail.md#what-a-flood-can-hide). Then it takes no more, so alert on how fast it grows.
- A crash loses the last second, in a flood a few more, and how often things were repeated in the last day. A full trail loses more, and an entry says how much.
- What an older version did [is mostly unknown](trail.md#beside-an-older-version), but that it ran isn't.

**Tried by:** `TestTamperingShows`, `TestTextIsPlain`, `TestExpiredIsNotMissing`, `TestTrailShowsTampering`, `TestAudit`, `TestTrailOfAStolenPasskey`, `TestTrailOfAStolenDevice`, `TestTrailOfACopiedCookie`, `TestTrailOfWhatWasTried`, `TestTrailOfWhatWasChanged`, `TestTrailFromAnAppsLog`, `TestTrailOfReplays`, `TestTrailHoldsNoSecret`, `TestHistoryInThePortal`, `TestEveryEndIsNoted`, `TestTrailKeepsNobodyOut`, `TestNoRequestWaitsForTheTrail`, `TestFullTrailSaysSo`, `TestFullTrailWaitsForRoom`, `TestFloodIsCounted`, `TestFloodHidesNothingNew`, `TestMadeUpNamesHideNothing`, `TestFloodBetweenTwoWrites`, `TestNobodyHidesAnother`, `TestRoomsAreApart`, `TestSessionsUseUpNothingElse`, `TestNotedIsBounded`, `TestEndingSessionsMakesNoRoom`, `TestNobodyFillsItQuickly`, `TestTrailOfAFlood`, `TestEveryoneUsesUpOnlyTheirOwn`, `TestAppsUseUpOnlyTheirOwn`, `TestApprovedShows`, `TestTrailOfALineBroughtAgain`, `TestProvenIsNoStranger`, `TestTrailOfAMachine`, `TestTrailOfARefusedMachine`, `TestTrailTakesItsRoom`, `TestTrailOfWhatWasConfirmed`, `TestTokensAreCountedForADay`, `TestYearHasRoom`, `TestMissedCountsAll`, `TestCrowdedTrailCountsStrangers`, `TestMemoryIsBounded`, `TestOlderVersionIsAGap`, `TestOlderVersionIsNoted`, `TestTrailBesideTheRealThing`, `TestTrailOutlivesItsServer`, `TestOthersNoticeTampering`, `TestOldTrailComesBack`, `TestHonestTrailRaisesNoAlarm`, `TestEveryStatement`, `TestExpiredTooEarly`, `TestChangedWhileSentAgain`, `TestFirstThatDiffers`, `TestStoredCostsNothing`, `TestClockThatWasAhead`, `TestExpiredGoesAnyway`, `TestLessIsNoAlarm`, `TestAlarmsAreNamed`, `TestBacklogExpires`, `TestExpiryAfterAnAlarm`, `TestDisputedIsKept`, `TestAuditOfAnotherServer`, `TestEntriesStopComing`, `TestCopiesAreBounded`, `TestAnyNumberIsAnswered`, `TestOnlyTheNamedGetEntries`, `TestLiesAboutProgress`, `TestFactsDontWaitForTheTrail`, `TestHalfATrailHoldsUpNoFact`, `TestLearnedIsTraced`, `TestLearnedIsBounded`, `TestHostileTrail`, `TestFalseAlarmsHideNothing`, `TestSilenceIsNoted`, `TestExercise`, `FuzzTrail`

## 9. Any algorithm can be replaced without new passkeys

Two kinds of signature protect each line, and both must hold. If one breaks, a new line key of another kind takes its place, one server after the other. The keys that sign ID tokens change without signing anyone out.

**Except:**

- A passkey has an algorithm of its own. If that one breaks, its owner needs another passkey.
- A new kind takes a release. If both kinds break before there's one, [close every way in for a line](deployment.md#emergencies-with-the-line-key-or-a-link-key).

**Tried by:** `TestAnotherScheme`, `TestAnotherLineKey`, `TestRotatingSigningKeys`, `TestLongSignaturesFit`, `TestLaterLinesAreKept`, `TestEveryKindFromBeforeSignsIn`

## 10. An upgrade can't be got wrong quietly

Before it, `symbolon check` says yes or no. After it, the version before still runs on the same database. A database from before 0.6 is left as it is. Servers one minor version apart work together, and one that can't read something says so.

**Except:**

- 0.6.1 can do little of this yet: it doesn't tell the others its version, and has no `/readyz`.
- Going back to 0.6.1 ends once an account says where its machine calls from or its secrets work, since 0.6.1 would let that machine in from anywhere. `symbolon check` says whether that has happened.
- An older version goes by the lines that it can read, after going back and also beside a newer one on the same database. No line is lost, but both use the accounts that it writes, and the newer one puts them right
  only when it next starts, or at the next change that it makes or gets from another server. So [use nothing new before the older one has stopped](deployment.md#versions-that-work-together). Until they're right:
  - If the lines that the older one can read say something else about an account, it loses its new fields, also one that restricts it. An account or passkey that they don't have is gone, with its sign-ins.
  - While the older one has any line that it can't read, even about someone else, an account can keep a new field that was taken away since.

**Tried by:** `TestGuideWithTheRealThing`, `TestUpgradeWithTheRealThing`, `TestNewDatabaseGoesBackToTheRealThing`, `TestNewDatabaseIsThatOf06`, `TestPeerOfTheRealThing`, `TestNextVersionBesideTheRealThing`, `TestBackFromTheNextVersionByTheRealThing`, `TestCheckSaysYesOrNo`, `TestStepsAreUnchanged`, `TestWrongDatabaseIsLeftAlone`, `TestFullDiskChangesNothing`, `TestKilledUpgradeChangesAllOrNothing`, `TestTwoUpgradeAtOnce`, `TestOutdatedServerIsNotAFailure`, `TestRefusesWhatItWouldDrop`, `TestLaterLineKeepsNewAccountField`, `TestLogoutsBesideTheRealThing`, `TestSignInsFromBeforeCount`

## 11. One person can audit it

At most 20,000 lines of Go and SQL, 2,000 lines of pages and 10 Go modules that it names itself. Each release says how many there are.

Being small doesn't mean that anyone has read it. A person signs what they've read, by its exact content, and from v0.7.0 on `release.yml` lets out no version, except a candidate, while something in a scope is neither signed nor waived. Each release's
notes say which scopes there are and what in them isn't signed, and [`CONTRIBUTING.md`](../CONTRIBUTING.md#which-scopes-are-signed) how to ask at any commit.

**Except:**

- A signature doesn't prove that the code is right, or that nobody else used the key, and it says nothing about code outside the scopes. [What it means](../CONTRIBUTING.md#what-a-signature-means) has the rest.
- What it's built on isn't counted: those modules and what they need, Go itself, and SQLite.
- Nothing limits what comes from npm: the package in the pages (`openapi-fetch`), which the release counts too, and the tools that build them, which it doesn't.
- Neither are the tests.

**Tried by:** `TestItStaysSmall`
