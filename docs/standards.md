# Standards

What symbolon does of each standard it follows. It implements what its own deployments need, so an empty box says only that it
isn't there.

- `[x]`: it does this, and the last column names a test that fails if it stops. A setting that it needs is named in the row.
- `[ ]`: it doesn't.
- `proxy`: the TLS proxy in front does it. See [`deployment.md`](deployment.md).
- `GitHub`: it rests on GitHub or on a setting there, which nothing here checks. Only [the last table](#openssf-baseline) has these.

Requirements for apps, and about TLS itself outside FAPI, aren't listed. The texts of OAuth, OpenID Connect and FAPI are in [`standards/`](standards/README.md), as
published, but for the two about signing out. What it all serves is in [`goals.md`](goals.md).

## Waiting

Each of these may come. [`deployment.md`](deployment.md#not-yet) has more.

| What | Once |
| --- | --- |
| Token exchange ([RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html)): an app trades a person's token for one that works at another app | An app needs such a chain of calls |
| Machines that sign in with a token from the platform they run on, such as Kubernetes or GitHub Actions ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.html), section 2.1) | A machine that someone uses has such a token, and can keep no secret |
| Telling apps at once of every change to someone's access, not only [that it ended](#openid-connect-back-channel-logout-10) ([CAEP](https://openid.net/specs/openid-caep-1_0-final.html), a stream of such events) | An app that someone uses can receive it |
| A table for [OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) | It's an RFC. In December 2026 it's a draft, revision 18 |
| [Device-bound sessions](https://www.w3.org/TR/dbsc/), with which a stolen cookie is worth nothing on another device | More browsers than Chromium have them. The text is a first draft from August 2025 |
| [Hybrids of ML-DSA with an elliptic curve](https://datatracker.ietf.org/doc/draft-ietf-jose-pq-composite-sigs/) for ID tokens and what apps sign | The draft is an RFC, and the libraries of symbolon and of one app have it. [More](deployment.md#newer-signature-algorithms) |
| SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) with ML-DSA-87 for the line key, so that a flaw in lattices alone isn't enough | Go's standard library has SLH-DSA. As of 1.27 it doesn't |

## Decided against

Demand may change the first three. The rest would take more than demand.

| What | Why |
| --- | --- |
| LDAP ([RFC 4511](https://www.rfc-editor.org/rfc/rfc4511.html)) | An app that signs people in with it asks them for a password, and there is none |
| SCIM ([RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html)) | With it a program makes and changes accounts by a request. Here that takes the line key |
| RADIUS ([RFC 2865](https://www.rfc-editor.org/rfc/rfc2865.html)) | It carries a password too, hidden only by MD5 and a shared secret |
| [SAML](https://docs.oasis-open.org/security/saml/Post2.0/sstc-saml-tech-overview-2.0.html) | It does for apps what OpenID Connect does, with signed XML: a second way in to audit, and a harder one |
| mTLS ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html)) | DPoP and `private_key_jwt` do the same without certificates, and pass through any proxy |
| Device flow ([RFC 8628](https://www.rfc-editor.org/rfc/rfc8628.html)) | A thief starts it on a device of their own, and has someone else approve it from afar (section 5.4). That's the phishing that passkeys end. [What to use instead](#devices-without-a-keyboard) |
| Registration by the app itself ([RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html)), or [by a URL as its ID](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) | Apps come from a file. Either lets a stranger add one, and for the second the server fetches whatever address it's given |
| Signing in with an account elsewhere | Whoever runs or takes over that service could be anyone here |
| Implicit, hybrid and password grants | The code flow with PKCE does the same and keeps tokens out of addresses. The last one asks for a password |
| Passwords and one-time codes | People can be brought to type either into a false page. A passkey's answer is worth nothing there |
| Recovery by email | Whoever reads the mail would be that person. An admin's link does it, and an approval |
| PS256, ES256 and RSA for what apps sign | EdDSA is preferred, and common libraries support it |
| Request objects ([RFC 9101](https://www.rfc-editor.org/rfc/rfc9101.html)) | Pushed requests already keep the request from the browser |
| `jwks_uri` for apps | With keys in the configuration the server fetches nothing |

## Devices without a keyboard

| The device has | A person signs in |
| --- | --- |
| A browser and Bluetooth | On symbolon's page there. The prompt leaves it to the browser which passkeys to offer, and one may offer a phone's ([WebAuthn](https://www.w3.org/TR/webauthn-3/#enum-transport) calls it `hybrid`): it shows a QR code, and Bluetooth makes sure that the phone that scans it is near ([NIST](https://pages.nist.gov/800-63-4/sp800-63b.html), 3.2.11) |
| No browser | In the device's own app on their phone, which then sets up the device |
| Nobody at it | Not at all. Give it an [account of its own](../README.md#machines), as a machine |

**Try the first with your device before you count on it.** `TestPromptsAreRandom` shows that the prompt shuts out no kind of passkey, and Chromium signs in with a made-up one of this kind. Nobody has tried
the QR code with a real screen and phone yet.

## Passkeys

**They're apart from what apps use.** The device picks their algorithm from what symbolon offers: EdDSA, ES256, which most phones
use, and RS256, for devices that have nothing else. Passkeys of other kinds from before still sign in. ML-DSA isn't offered: there's
no hybrid for passkeys, so they'd depend on it alone, and each further kind is one more way in. What a device says about its maker
(attestation) isn't asked for, and never read.

## Where they disagree

- **RS256 for ID tokens.** Core 15.1 requires it and FAPI 5.4.1 forbids it. symbolon signs with EdDSA, and with RS256 for an app with
  `id_token_algorithm = "RS256"`.
- **An assertion's audience.** Core 9 suggests the token endpoint's URL. FAPI 5.3.2.1 takes only the issuer, and since November 2026 so do
  RFC 7523 and RFC 9126, as [RFC 10070](#rfc-10070-the-audience-of-an-apps-proof) changed them. symbolon takes only the issuer.
- **Where to go after signing out.** RP-Initiated Logout 3 allows only an address that exactly matches a registered one. For signing in, RFC 9700 section 2.1 excepts the port of an app on the person's device, which gets another one
  at each start. symbolon does the same for both.
- **`token_type`.** Core 3.1.3.3 says `Bearer`, and RFC 9449 section 5 `DPoP`. symbolon says `DPoP` for a bound token.

## FAPI 2.0 Security Profile

[Text](standards/fapi-security-profile-2_0-final.html). For an app without any of the settings `public`, `secret_sha256`, `legacy_…` and `id_token_algorithm`.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 5.2.1 | shall | proxy | Offer only endpoints with TLS 1.2 or later, as BCP 195 recommends | – |
| 5.2.1 | should | proxy | DNSSEC | – |
| 5.2.3 | shall | proxy | Keep browsers from being led to plain HTTP | – |
| 5.2.3 | shall | [x] | No CORS at the authorization endpoint | `TestAnswersSayHow` |
| 5.3.2.1 | shall | [x] | Publish metadata as in OpenID Discovery and RFC 8414 | `TestOnlyWhatIsNeededIsServed` |
| 5.3.2.1 | shall | [x] | Refuse the password grant | `TestTokenEndpointRefuses` |
| 5.3.2.1 | shall | [x] | Only confidential clients | `TestStolenTokens` |
| 5.3.2.1 | shall | [x] | Only sender-constrained access tokens, for people's sign-ins | `TestStolenTokens` |
| 5.3.2.1 | shall | [x] | Only sender-constrained access tokens, for machines | `TestStolenMachineToken`, `TestMachineMustProveAKey` |
| 5.3.2.1 | shall | [x] | Constrain them with DPoP (or mTLS) | `TestStrictApp` |
| 5.3.2.1 | shall | [x] | Authenticate apps with `private_key_jwt` (or mTLS) | `TestAssertionsAreChecked` |
| 5.3.2.1 | shall | [x] | Authenticate machines with `private_key_jwt` (or mTLS) | `TestMachineAssertionIsChecked` |
| 5.3.2.1 | shall | [x] | No open redirectors | `TestAuthorizeRefuses`, `TestSignOutFromAnApp` |
| 5.3.2.1 | shall | [x] | Take only the issuer, as a string, as an assertion's `aud` | `TestAssertionsAreChecked`, `TestMachineAssertionIsChecked` |
| 5.3.2.1 | shall | [x] | No refresh token rotation | `TestStrictApp` |
| 5.3.2.1 | may | [ ] | DPoP nonces | – |
| 5.3.2.1 | shall | [x] | Codes last at most 60 seconds | `TestTokensExpire` |
| 5.3.2.1 | shall | [x] | Bind codes to a DPoP key | `TestCodeIsBoundToItsKey` |
| 5.3.2.1 | shall | [x] | Accept `iat` and `nbf` up to 10 seconds ahead, and refuse them over 60 | `TestAssertionsAreChecked`, `TestProofsAreChecked` |
| 5.3.2.1 | should | [x] | Restrict what an access token can do | `TestAudience` |
| 5.3.2.2 | shall | [x] | Only `response_type=code` | `TestAuthorizeRefuses`, `TestPushRefuses` |
| 5.3.2.2 | shall | [x] | Pushed authorization requests, with client authentication | `TestPushRefuses` |
| 5.3.2.2 | shall | [x] | Refuse a request that wasn't pushed | `TestPushedRequestIsAnsweredOnce` |
| 5.3.2.2 | shall | [x] | Require PKCE with S256 | `TestPushRefuses` |
| 5.3.2.2 | shall | [x] | Require `redirect_uri` in the pushed request | `TestPushRefuses` |
| 5.3.2.2 | shall | [x] | Return `iss` in the authorization response | `TestSignInToAnApp`, `TestStrictApp` |
| 5.3.2.2 | shall | [x] | No redirect URI over plain HTTP, unless the issuer itself is on `localhost` | `TestLoad` |
| 5.3.2.2 | shall | [x] | Refuse a used code | `TestReplayedCodeEndsItsTokens`, `TestCodeReplayEndsTheGrant` |
| 5.3.2.2 | shall | [x] | Never redirect what was posted with 307 | `TestRedirectsDropWhatWasPosted` |
| 5.3.2.2 | should | [x] | Always redirect with 303 | `TestRedirectsDropWhatWasPosted` |
| 5.3.2.2 | shall | [x] | `request_uri` expires in less than 600 seconds | `TestStrictApp`, `TestPushedRequestExpires` |
| 5.3.2.2 | should | [x] | Show the person the app and the scope, as what it learns about them | `TestPageShowsWhatTheAppLearns` |
| 5.3.2.2 | shall | [x] | Take a `nonce` of 64 characters | `TestStrictApp` |
| 5.3.4 | shall | [x] | `/userinfo` takes the token in the header | `TestStrictApp` |
| 5.3.4 | shall | [x] | `/userinfo` refuses the token in the address | `TestNonsenseIsNotAFault` |
| 5.3.4 | shall | [x] | `/userinfo` checks that the token is valid, unexpired and not revoked | `TestWhatEndsAccess`, `TestTokensExpire` |
| 5.3.4 | shall | [x] | `/userinfo` checks the token's key | `TestStolenTokens` |
| 5.4.1 | shall | [x] | JWTs only with PS256, ES256 or EdDSA (Ed25519), never `none` | `TestStrictApp`, `TestAssertionsAreChecked`, `TestProofsAreChecked` |
| 5.4.1 | shall | [x] | RSA keys of at least 2048 bits | `TestLoad` |
| 5.4.1 | shall | [x] | At least 128 random bits in tokens and codes | `TestStrictApp`, `TestTokensExpire` |
| 5.4.2 | should | [x] | No `x5u` or `jku` in JOSE headers | `TestWhatTokensSay` |
| 5.4.3 | should | [x] | No two published keys with one `kid` | `TestLoad` |
| 6.7 | should | [x] | An app can't choose an ID that looks like a person's: it can't choose one at all | `TestOnlyWhatIsNeededIsServed` |

## FAPI 2.0 Attacker Model

[Text](standards/fapi-attacker-model-2_0-final.html). Its goals and attackers, not requirements. The last column shows an attack that fails. For the same apps as above.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 5 | goal | [x] | Authorization: nobody uses an access token but its app, for its person | `TestStolenTokens` |
| 5 | goal | [x] | Authentication: nobody signs in to an app as someone else | `TestRequestStaysInItsBrowser`, `TestCodeIsBoundToItsKey` |
| 5 | goal | [x] | Session integrity: nobody is signed in to an app as someone else | `TestRequestStaysInItsBrowser`, `TestRequestBelongsToItsBrowser` |

## OpenID Connect Core 1.0

[Text](standards/openid-connect-core-1_0.html). With errata set 2. Requirements for every provider and for the code flow.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2 | MUST | [x] | ID tokens hold `iss`, `sub`, `aud`, `exp` and `iat` | `TestSignInToAnApp`, `TestWhatTokensSay` |
| 2 | MUST | [x] | `sub` is at most 255 ASCII characters | `TestCheckAccount` |
| 2 | MUST | [x] | `auth_time` when `max_age` is asked for | `TestWhatTokensSay` |
| 2 | MUST | [x] | `nonce` unchanged from the request | `TestSignInToAnApp` |
| 2 | MUST | [x] | ID tokens are signed | `TestStrictApp` |
| 2 | SHOULD | [x] | No `x5u`, `x5c`, `jku` or `jwk` in an ID token's header | `TestWhatTokensSay` |
| 3.1.2.1 | MUST | [x] | GET and POST at the authorization endpoint | `TestHintsDontFail` |
| 3.1.2.1 | MUST | [x] | `scope` holds `openid` | `TestAuthorizeRefuses` |
| 3.1.2.1 | SHOULD | [x] | Ignore unknown scopes | `TestHintsDontFail` |
| 3.1.2.1 | MUST | [x] | `redirect_uri` equals a registered one exactly | `TestAuthorizeRefuses` |
| 3.1.2.1 | OPTIONAL | [x] | `prompt=none`: an error rather than a page, also for more than a page has shown | `TestAuthorizeRefuses`, `TestAccessAndAge` |
| 3.1.2.1 | SHOULD | [x] | `prompt=login`: ask for the passkey again | `TestAccessAndAge` |
| 3.1.2.1 | SHOULD | [x] | `prompt=consent`: ask before answering the app | `TestNothingWithoutADecision` |
| 3.1.2.1 | SHOULD | [x] | `prompt=select_account`: let the person choose | `TestNothingWithoutADecision` |
| 3.1.2.1 | MUST | [x] | `max_age`: ask for the passkey again once it's older | `TestAccessAndAge`, `TestAgeIsCheckedWhenAnswered` |
| 3.1.2.1 | OPTIONAL | [ ] | `display`, `ui_locales` and `login_hint` change the page | – |
| 3.1.2.1 | SHOULD | [x] | `id_token_hint`: succeed only for the person it names | `TestHintNamesThePerson` |
| 3.1.2.2 | MUST | [x] | Check a request's parameters, and refuse it if one is missing or wrong | `TestAuthorizeRefuses` |
| 3.1.2.2 | MUST | [ ] | Answer only for the person that a `claims` parameter names in `sub` | – |
| 3.1.2.3 | MUST | [x] | Sign the person in before answering | `TestAuthorizeRefuses` |
| 3.1.2.3 | MUST | [x] | Protect the sign-in from CSRF and clickjacking | `TestNothingWithoutADecision`, `TestPagesKeepToThemselves` |
| 3.1.2.4 | MUST | [x] | Get the person's decision before telling the app anything | `TestNothingWithoutADecision` |
| 3.1.2.6 | – | [x] | A person can refuse, and the app is told `access_denied` | `TestCancel` |
| 3.1.2.6 | MUST | [x] | No redirect to a wrong `redirect_uri` | `TestAuthorizeRefuses` |
| 3.1.3.2 | MUST | [x] | Redeem a code only for its app, with its `redirect_uri`, once | `TestTokenEndpointRefuses`, `TestReplayedCodeEndsItsTokens` |
| 3.1.3.3 | MUST | [x] | An ID token beside the access token | `TestStrictApp` |
| 3.1.3.3 | MUST | [x] | Answers with tokens say `Cache-Control: no-store` | `TestAnswersSayHow` |
| 3.1.3.3 | MUST | [ ] | `token_type` is `Bearer` | – |
| 3.1.3.6 | OPTIONAL | [x] | `at_hash` in the ID token | `TestWhatTokensSay` |
| 5.1 | – | [x] | The claims `name`, `preferred_username`, `email` and `email_verified` | `TestSignInToAnApp` |
| 5.1 | – | [ ] | The other standard claims | – |
| 5.2 | OPTIONAL | [ ] | Claims in several languages | – |
| 5.3 | MUST | [x] | GET and POST at `/userinfo` | `TestAnswersSayHow` |
| 5.3 | MUST | [x] | Bearer tokens at `/userinfo` | `TestAnswersSayHow` |
| 5.3 | SHOULD | [ ] | CORS at `/userinfo` | – |
| 5.3.2 | MUST | [x] | `sub` in every answer | `TestSignInToAnApp`, `TestStrictApp` |
| 5.3.2 | SHOULD | [x] | Leave out a claim without a value | `TestWhatTokensSay` |
| 5.3.2 | OPTIONAL | [ ] | Signed or encrypted answers | – |
| 5.3.3 | – | [x] | Errors as in RFC 6750 | `TestAnswersSayHow` |
| 5.4 | OPTIONAL | [x] | The scopes `profile` and `email` | `TestWhatTokensSay` |
| 5.4 | OPTIONAL | [ ] | The scopes `address` and `phone` | – |
| 5.5 | OPTIONAL | [ ] | The `claims` parameter | – |
| 5.6 | OPTIONAL | [ ] | Aggregated and distributed claims | – |
| 5.7 | MUST | [ ] | Refuse to give a removed `sub` to another person | – |
| 6 | OPTIONAL | [ ] | Request objects, by value or by reference | – |
| 6 | MUST | [x] | Without them, answer `request_not_supported` | `TestAuthorizeRefuses` |
| 8 | MUST | [x] | List the subject types | `TestOnlyWhatIsNeededIsServed` |
| 8.1 | OPTIONAL | [ ] | Pairwise subjects | – |
| 9 | – | [x] | `private_key_jwt` | `TestAssertionsAreChecked` |
| 9 | – | [x] | `client_secret_basic` and `client_secret_post`, with `secret_sha256` | `TestSignInToAnApp`, `TestWhatTokensSay` |
| 9 | – | [x] | `none`, with `public` | `TestAppWithoutASecret` |
| 9 | – | [ ] | `client_secret_jwt` | – |
| 9 | MUST | [x] | Each assertion works once | `TestAssertionsAreChecked`, `TestUsedProofsOutliveTheProcess` |
| 9 | SHOULD | [ ] | The token endpoint's URL as an assertion's audience | – |
| 10.1 | MUST | [x] | A `kid` in the ID token when several keys are published | `TestRotatingSigningKeys` |
| 10.1.1 | SHOULD | [x] | Keep publishing a former signing key for a while | `TestRotatingSigningKeys` |
| 10.2 | OPTIONAL | [ ] | Encryption | – |
| 11 | MUST | [x] | A refresh token only for `offline_access` | `TestRenewedIDToken` |
| 11 | MUST | [ ] | Ignore `offline_access` without `prompt=consent` | – |
| 12.1 | MUST | [x] | A refresh token works only for its app | `TestStolenTokens` |
| 12.2 | MUST | [x] | A renewed ID token keeps `iss`, `sub`, `aud`, `azp` and `auth_time`, with a new `iat` | `TestRenewedIDToken` |
| 15.1 | MUST | [x] | Sign ID tokens with RS256, with `id_token_algorithm = "RS256"` | `TestStrictApp` |
| 15.1 | MUST | [x] | Take `display`, `ui_locales`, `claims_locales` and `acr_values` without an error | `TestHintsDontFail` |
| 16.18 | SHOULD | [x] | Short access tokens | `TestWhatTokensSay` |
| 16.18 | SHOULD | [x] | People can end a sign-in, and with it every app's access from there | `TestEndSession`, `TestWhatEndsAccess` |
| 16.22 | MUST | [x] | Never redirect what was posted with 307 | `TestRedirectsDropWhatWasPosted` |

## OpenID Connect Discovery 1.0

[Text](standards/openid-connect-discovery-1_0.html). With errata set 2.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2 | OPTIONAL | [ ] | Find the issuer with WebFinger | – |
| 3 | MUST | [x] | `issuer` is an https URL without a query or fragment | `TestLoad` |
| 3 | MUST | [x] | The required metadata | `TestOnlyWhatIsNeededIsServed` |
| 3 | MUST | [x] | `jwks_uri` holds no private key | `TestStrictApp` |
| 3 | MUST | [ ] | `id_token_signing_alg_values_supported` includes RS256, whatever the apps use | – |
| 3 | RECOMMENDED | [x] | `userinfo_endpoint`, `scopes_supported` and `claims_supported` | `TestOnlyWhatIsNeededIsServed` |
| 3 | RECOMMENDED | [ ] | `registration_endpoint` | – |
| 4 | MUST | [x] | The document is at `/.well-known/openid-configuration` | `TestOnlyWhatIsNeededIsServed` |
| 4.2 | MUST | [x] | It's JSON, without empty lists | `TestOnlyWhatIsNeededIsServed`, `TestAnswersSayHow` |
| 4.3 | MUST | [x] | `issuer` is the URL it was found under, and `iss` in ID tokens | `TestSignInToAnApp`, `TestOnlyWhatIsNeededIsServed` |

## OpenID Connect RP-Initiated Logout 1.0

[Text](https://openid.net/specs/openid-connect-rpinitiated-1_0.html). An app sends people to `/end_session`. With an ID token of theirs, that signs them out in this browser at once. Without one, symbolon shows who is signed in and
lets them choose, and doesn't send them on.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2 | MUST | [x] | GET and POST | `TestSignOutRequests` |
| 2 | MUST | [x] | Refuse an ID token that this server didn't sign | `TestSignOutRequests` |
| 2 | SHOULD | [x] | Take one that has expired | `TestSignOutRequests` |
| 2 | SHOULD | [ ] | Suspect one whose sign-in is long over | – |
| 2 | MUST | [x] | Refuse a `client_id` other than the ID token's | `TestSignOutRequests` |
| 2 | SHOULD | [ ] | Ask whether to sign out here too, when the ID token is the person's own | – |
| 2 | MUST | [x] | Ask when there's no ID token and someone is signed in | `TestSignOutFromAnApp` |
| 2 | MUST | [ ] | Ask when the ID token is of someone who isn't signed in: it signs nobody out, and goes on to the app | – |
| 2 | – | [x] | Return `state` | `TestSignOutRequests` |
| 2 | OPTIONAL | [ ] | `logout_hint` and `ui_locales` change the page | – |
| 2 | SHOULD NOT | [x] | No error for an unknown language | `TestSignOutRequests` |
| 2.1 | MUST | [x] | Publish `end_session_endpoint` | `TestSignOutRequests` |
| 3 | MUST NOT | [ ] | No redirect to an address that doesn't exactly match a registered one: on the person's device [the port may differ](#where-they-disagree) | – |
| 3 | MUST NOT | [x] | No redirect without an ID token, unless `client_id` names an app that registered the address | `TestSignOutRequests` |
| 3 | – | [x] | Tell the other apps that the person signed in to, if they have a `backchannel_logout_uri` | `TestSignOutReachesApps` |
| 4 | MUST NOT | [x] | No redirect after an error | `TestSignOutRequests` |

## OpenID Connect Back-Channel Logout 1.0

[Text](https://openid.net/specs/openid-connect-backchannel-1_0.html). With errata set 1. For an app with `backchannel_logout_uri`. symbolon posts a signed token there when a person's sign-in ends.
[What an app is told of](deployment.md#apps-with-sessions-of-their-own) says when that is.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2.1 | – | [x] | Publish `backchannel_logout_supported` and `backchannel_logout_session_supported` | `TestOnlyWhatIsNeededIsServed` |
| 2.1 | – | [x] | A `sid` in ID tokens and logout tokens, which names one sign-in at the issuer | `TestSidLeadsToTheSignIn`, `TestBlockReachesApps` |
| 2.2 | MUST | [x] | The app's address is absolute and has no fragment | `TestLoad` |
| 2.2 | SHOULD | [x] | It's https, unless the issuer itself is on `localhost` | `TestLoad` |
| 2.2 | MUST | [x] | Keep its query | `TestBlockReachesApps` |
| 2.2 | – | [ ] | `backchannel_logout_session_required`: a `sid` in every token. When all of a person's sign-ins ended, one has only `sub` | – |
| 2.3 | – | [x] | Remember which apps a person signed in to, and tell them side by side | `TestWhatAppsAreTold`, `TestAppMustProveItselfAndAnswer` |
| 2.4 | REQUIRED | [x] | `iss`, `aud`, `iat`, `exp`, `jti` and `events` | `TestBlockReachesApps` |
| 2.4 | MUST | [x] | `sub`, `sid` or both | `TestBlockReachesApps` |
| 2.4 | MUST NOT | [x] | No `nonce` | `TestLogoutTokenIsNoIDToken` |
| 2.4 | MUST | [x] | Sign it with the key and algorithm of the app's ID tokens | `TestBlockReachesApps` |
| 2.4 | RECOMMENDED | [x] | Its `typ` is `logout+jwt` | `TestBlockReachesApps` |
| 2.4 | MAY | [ ] | Encrypt it | – |
| 2.5 | – | [x] | POST it as `logout_token`, in a form | `TestBlockReachesApps` |
| 2.5 | SHOULD NOT | [ ] | Send it again only after a fault that may pass: symbolon does so after any answer but a yes, since the app may still let someone in | – |
| 2.5 | SHOULD | [x] | Wait before that | `TestAppThatIsDownIsToldLater`, `TestLogoutIsTakenByOne` |
| 2.7 | SHOULD | [x] | A sign-in that ends takes its refresh tokens without `offline_access` along: it takes all of them | `TestWhatEndsAccess` |
| 2.7 | SHOULD NOT | [ ] | Those with `offline_access` stay: they end too, or whoever is blocked or signed out would keep their access | – |
| 2.8 | SHOULD | [x] | Take 204 for a yes, as 200 | `TestAppThatIsDownIsToldLater` |
| 4 | – | [x] | It lasts at most two minutes | `TestBlockReachesApps` |
| 4.1 | – | [x] | Refuse one where an ID token belongs | `TestLogoutTokenIsNoIDToken` |

## RFC 6749: OAuth 2.0

[Text](standards/rfc6749.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2.3 | MUST | [x] | Refuse an app that proves itself in two ways | `TestAssertionsAreChecked`, `TestTokenEndpointRefuses` |
| 2.3.1 | MUST | [x] | HTTP Basic for apps with a secret | `TestAnswersSayHow`, `TestSignInToAnApp` |
| 2.3.1 | MUST | [x] | No secret in the address | `TestNonsenseIsNotAFault` |
| 2.3.1 | MUST | proxy | Protect secrets from guessing by a rate limit | – |
| 3.1 | MUST | [x] | GET at the authorization endpoint | `TestHintsDontFail` |
| 3.1 | MUST | [x] | An empty parameter counts as missing | `TestParametersCount` |
| 3.1 | MUST | [x] | Ignore unknown parameters | `TestHintsDontFail` |
| 3.1 | MUST | [x] | Refuse a repeated parameter | `TestParametersCount` |
| 3.1.1 | MUST | [x] | An error for a missing or unknown `response_type` | `TestAuthorizeRefuses` |
| 3.1.2 | MUST | [x] | Redirect URIs are absolute, without a fragment | `TestLoad` |
| 3.1.2.2 | MUST | [x] | Every app registers its whole redirect URIs | `TestLoad` |
| 3.1.2.3 | MUST | [x] | Compare them as text | `TestAuthorizeRefuses` |
| 3.1.2.4 | MUST | [x] | Tell the person about a wrong one, and don't redirect | `TestAuthorizeRefuses` |
| 3.2 | MUST | [x] | Only POST at the token endpoint | `TestRedirectsDropWhatWasPosted` |
| 3.2.1 | MUST | [x] | Apps with credentials authenticate there | `TestAssertionsAreChecked`, `TestTokenEndpointRefuses` |
| 3.3 | MUST | [x] | Tell the app its scope if it isn't the one it asked for | `TestRefreshTokenWorksOnce`, `TestWhatTokensSay` |
| 3.3 | MUST | [x] | Refuse a request without a scope | `TestAuthorizeRefuses` |
| 4.1.2 | MUST | [x] | A code expires within 10 minutes, and belongs to one app and one redirect URI | `TestTokenEndpointRefuses`, `TestTokensExpire` |
| 4.1.2 | MUST | [x] | A code works once | `TestCodeRedeemedOnceByTwoProcesses` |
| 4.1.2 | SHOULD | [x] | Using it again ends the tokens it gave | `TestReplayedCodeEndsItsTokens` |
| 4.1.2 | MUST | [x] | Return `state` | `TestAuthorizeRefuses` |
| 4.1.3 | MUST | [x] | Redeem a code only for its app and redirect URI | `TestTokenEndpointRefuses`, `TestCodeStaysWithItsApp` |
| 4.2 | – | [ ] | Implicit grant | – |
| 4.3 | – | [ ] | Password grant | – |
| 4.4 | MUST | [x] | Client credentials only for a machine that authenticates | `TestMachine` |
| 4.4.3 | SHOULD | [x] | No refresh token for a machine | `TestMachine` |
| 5.1 | MUST | [x] | `Cache-Control: no-store` and `Pragma: no-cache` with tokens | `TestAnswersSayHow` |
| 5.1 | RECOMMENDED | [x] | `expires_in` | `TestWhatTokensSay` |
| 5.2 | MUST | [x] | 401 and `WWW-Authenticate` for wrong credentials in the header | `TestAnswersSayHow` |
| 6 | MUST | [x] | A refresh token works only for its app and up to its scope | `TestStolenTokens`, `TestTokenEndpointRefuses` |
| 10.2 | SHOULD NOT | [x] | Sign nobody in to a public app without a click | `TestAppWithoutASecret` |
| 10.3 | MUST | [x] | Keep tokens confidential in storage | `TestDatabaseHoldsNoSecret` |
| 10.4 | SHOULD | [x] | Notice a stolen refresh token where the app can't authenticate | `TestPublicAppIsBoundToItsKey`, `TestRefreshTokenWorksOnce` |
| 10.10 | MUST | [x] | Guessing a token succeeds with a chance of at most 2^-128 | `TestStrictApp`, `TestTokensExpire` |
| 10.10 | SHOULD | [x] | Of at most 2^-160 | `TestStrictApp`, `TestTokensExpire` |
| 10.12 | MUST | [x] | CSRF protection at the authorization endpoint | `TestRequestBelongsToItsBrowser`, `TestNothingWithoutADecision` |
| 10.13 | SHOULD | [x] | Refuse to be framed | `TestPagesKeepToThemselves` |
| 10.15 | SHOULD | [x] | No open redirector | `TestAuthorizeRefuses`, `TestSignOutFromAnApp` |

## RFC 6750: Bearer tokens

[Text](standards/rfc6750.txt). For `/userinfo`, with `legacy_without_dpop`.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2.1 | MUST | [x] | Take the token in the header | `TestAnswersSayHow` |
| 2.2 | MAY | [x] | Take it in a form | `TestAnswersSayHow` |
| 2.3 | SHOULD NOT | [x] | Don't take it in the address | `TestNonsenseIsNotAFault` |
| 3 | MUST | [x] | `WWW-Authenticate` when the token is missing or wrong | `TestAnswersSayHow` |
| 3.1 | SHOULD | [x] | 401 `invalid_token` for one that isn't valid | `TestAnswersSayHow` |
| 3.1 | SHOULD NOT | [x] | No error code when nothing was sent | `TestAnswersSayHow` |
| 3.1 | SHOULD | [ ] | 400 `invalid_request` for a malformed request | – |
| 5.2 | MUST | [x] | Tokens can't be guessed or changed | `TestTokensExpire` |
| 5.3 | SHOULD | [x] | They last at most an hour | `TestWhatTokensSay` |
| 5.3 | SHOULD | [x] | They're for named servers only | `TestAudience` |

## RFC 7009: Revocation

[Text](standards/rfc7009.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2 | MUST | [x] | Revoke refresh tokens | `TestRevoking` |
| 2 | SHOULD | [x] | Revoke people's access tokens | `TestRevoking` |
| 2 | SHOULD | [x] | Revoke machines' access tokens, which the machine asks for itself | `TestMachineRevokesItsToken`, `TestMachineRevokesItsBoundToken` |
| 2.1 | MUST | [x] | Check the app's credentials, and that the token is its own | `TestRevoking` |
| 2.1 | MUST | [x] | Find the token whatever the hint says | `TestRevoking` |
| 2.1 | SHOULD | [x] | Ending a refresh token ends its access tokens | `TestRevoking` |
| 2.2 | – | [x] | 200 for a token that doesn't exist | `TestAssertionsAreChecked` |
| 2.3 | MAY | [ ] | JSONP | – |

## RFC 7523: JWTs that prove an app

[Text](standards/rfc7523.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2.1 | – | [ ] | JWTs as grants | – |
| 2.2 | MUST | [x] | JWTs as client authentication, for apps and machines | `TestAssertionsAreChecked`, `TestMachineAssertionIsChecked` |
| 3 (1, 2) | MUST | [x] | `iss` and `sub` are the app or machine | `TestAssertionsAreChecked`, `TestMachineAssertionIsChecked` |
| 3 (3) | MUST | [x] | `aud` is this server's issuer alone, as [RFC 10070](#rfc-10070-the-audience-of-an-apps-proof) has it now | `TestAssertionsAreChecked` |
| 3 (4) | MUST | [x] | `exp` is there and hasn't passed | `TestAssertionsAreChecked` |
| 3 (4) | MAY | [x] | Refuse an `exp` far away | `TestAssertionsAreChecked` |
| 3 (5) | MUST | [x] | `nbf` has passed | `TestAssertionsAreChecked` |
| 3 (7) | MAY | [x] | `jti` works once | `TestAssertionsAreChecked`, `TestUsedProofsOutliveTheProcess` |
| 3 (9) | MUST | [x] | Refuse a wrong signature | `TestAssertionsAreChecked` |
| 3.2 | MUST | [x] | Answer `invalid_client` | `TestAssertionsAreChecked` |
| 5 | – | [ ] | RS256 | – |

## RFC 7636: PKCE

[Text](standards/rfc7636.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 4.1 | MUST | [x] | A verifier of 43 to 128 unreserved characters | `TestVerifierHasItsForm` |
| 4.2 | MUST | [x] | S256 | `TestSignInToAnApp` |
| 4.2 | – | [ ] | `plain` | – |
| 4.4 | MUST | [x] | Tie the challenge to the code | `TestTokenEndpointRefuses` |
| 4.4.1 | MUST | [x] | `invalid_request` without a challenge, or for an unknown method | `TestAuthorizeRefuses` |
| 4.6 | MUST | [x] | `invalid_grant` for a wrong or missing verifier | `TestTokenEndpointRefuses` |

## RFC 7662: Introspection

[Text](standards/rfc7662.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2.1 | MUST | [x] | Ask the caller to authenticate | `TestAnswersSayHow`, `TestAppWithoutASecret` |
| 2.2 | MUST | [x] | Only `"active": false` for a token that ended, or isn't the caller's to ask about | `TestAudience`, `TestWhatEndsAMachinesToken` |
| 2.2 | OPTIONAL | [x] | `scope`, `client_id`, `username`, `exp`, `sub`, `aud` and `iss` | `TestAudience` |
| 2.2 | OPTIONAL | [ ] | `iat`, `nbf` and `jti` | – |
| 2.3 | MUST | [x] | 401 for wrong credentials | `TestAnswersSayHow` |
| 4 | MUST | [x] | Check that the token hasn't expired or been revoked | `TestWhatEndsAccess`, `TestTokensExpire` |
| 4 | SHOULD | [x] | Only servers that are named may ask | `TestAudience` |

## RFC 8414: Metadata

[Text](standards/rfc8414.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2 | REQUIRED | [x] | `issuer`, the endpoints and `response_types_supported` | `TestOnlyWhatIsNeededIsServed` |
| 2 | MUST | [x] | Signing algorithms for client authentication, without `none` | `TestOnlyWhatIsNeededIsServed` |
| 2 | SHOULD | [ ] | RS256 among them | – |
| 2.1 | OPTIONAL | [ ] | Signed metadata | – |
| 3 | MUST | [x] | The document is at `/.well-known/oauth-authorization-server` | `TestOnlyWhatIsNeededIsServed` |
| 3.2 | MUST | [x] | 200, JSON, without empty lists | `TestOnlyWhatIsNeededIsServed`, `TestAnswersSayHow` |
| 3.3 | MUST | [x] | `issuer` is the URL it was found under | `TestOnlyWhatIsNeededIsServed` |

## RFC 9126: Pushed authorization requests

[Text](standards/rfc9126.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2 | SHOULD | [x] | Publish the endpoint | `TestOnlyWhatIsNeededIsServed` |
| 2 | MUST | [x] | Take only the issuer as an assertion's audience, as [RFC 10070](#rfc-10070-the-audience-of-an-apps-proof) has it now | `TestAssertionsAreChecked` |
| 2.1 | MUST | [x] | Authenticate the app as at the token endpoint | `TestPushRefuses` |
| 2.1 | MUST | [x] | Refuse `request_uri` in a pushed request | `TestPushRefuses` |
| 2.1 | MUST | [x] | Check the request as the authorization endpoint would | `TestPushRefuses` |
| 2.2 | MUST | [x] | 201 with a `request_uri` that can't be guessed | `TestStrictApp`, `TestTokensExpire` |
| 2.2 | MUST | [x] | It works only for the app that pushed it | `TestPushedRequestIsAnsweredOnce` |
| 2.3 | – | [x] | 405 and 413 | `TestPushRefuses` |
| 2.3 | – | [x] | 429 when too many are waiting | `TestFloodIsTurnedAway`, `TestPushIsTurnedAway` |
| 3 | OPTIONAL | [ ] | Request objects | – |
| 4 | SHOULD | [x] | A `request_uri` can be answered once | `TestPushedRequestIsAnsweredOnce` |
| 4 | MUST | [x] | Refuse one that expired | `TestPushedRequestExpires` |
| 4 | MUST | [x] | Check it again when it's opened | `TestPushedRequestIsAnsweredOnce` |
| 5 | – | [x] | `require_pushed_authorization_requests` | `TestOnlyWhatIsNeededIsServed` |
| 7.2 | MAY | [ ] | Redirect URIs that weren't registered | – |

## RFC 9207: Issuer in the response

[Text](standards/rfc9207.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2 | MUST | [x] | `iss` in every answer | `TestSignInToAnApp`, `TestStrictApp` |
| 2 | MUST | [x] | `iss` in every error | `TestAuthorizeRefuses` |
| 2.3 | MUST | [x] | It's the metadata's `issuer` | `TestSignInToAnApp`, `TestOnlyWhatIsNeededIsServed` |
| 2.3 | MUST | [x] | The metadata says so | `TestOnlyWhatIsNeededIsServed` |

## RFC 9449: DPoP

[Text](standards/rfc9449.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 4.2 | MUST | [x] | Refuse a proof with `none`, a shared key or a private key in it | `TestProofsAreChecked` |
| 4.3 | MUST | [x] | One proof, a JWT with every required claim | `TestProofsAreChecked` |
| 4.3 | MUST | [x] | `typ` is `dpop+jwt` | `TestProofsAreChecked` |
| 4.3 | MUST | [x] | The signature fits the key in it | `TestProofsAreChecked` |
| 4.3 | MUST | [x] | `htm` and `htu` are this request's | `TestProofsAreChecked` |
| 4.3 | SHOULD | [x] | Normalise `htu` before comparing | `TestProofsAreChecked` |
| 4.3 | MUST | [x] | `iat` is recent | `TestProofsAreChecked` |
| 4.3 | MUST | [x] | `ath` is the access token's | `TestStolenTokens` |
| 4.3 | MUST | [x] | The token's key is the proof's | `TestStolenTokens` |
| 5 | MUST | [x] | `token_type` is `DPoP` | `TestStrictApp` |
| 5 | MUST | [x] | A public app's refresh token is bound to the key | `TestPublicAppIsBoundToItsKey` |
| 5.1 | – | [x] | `dpop_signing_alg_values_supported` | `TestOnlyWhatIsNeededIsServed` |
| 5.2 | MUST | [x] | Refuse token requests without a proof, unless `legacy_without_dpop` | `TestStolenTokens` |
| 6.2 | MUST | [x] | `cnf.jkt` and `token_type` in introspection | `TestStrictApp` |
| 7.1 | MUST | [x] | `/userinfo` checks the proof and the key | `TestStolenTokens` |
| 7.1 | SHOULD | [x] | The challenge names the error and the algorithms | `TestStolenTokens` |
| 7.2 | MUST | [x] | Refuse a bound token as a bearer token | `TestStolenTokens` |
| 8, 9 | OPTIONAL | [ ] | Nonces | – |
| 10 | MUST | [x] | Bind the code to `dpop_jkt` | `TestCodeIsBoundToItsKey` |
| 10.1 | MUST | [x] | At the PAR endpoint, take `dpop_jkt` and a `DPoP` header, and refuse a mismatch | `TestCodeIsBoundToItsKey`, `TestPushRefuses` |
| 11.1 | SHOULD | [x] | Each `jti` works once | `TestProofsAreChecked`, `TestUsedProofsOutliveTheProcess` |
| 11.1 | should | [x] | Store only its hash | `TestProofsAreForgotten` |
| 11.2 | SHOULD | [x] | Without nonces, keep access tokens short | `TestWhatTokensSay` |

## RFC 9700: Security best practice

[Text](standards/rfc9700.txt).

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2.1 | MUST | [x] | Compare redirect URIs exactly, but for the port on the device | `TestAuthorizeRefuses`, `TestOnlyThePortMayDiffer` |
| 2.1 | MUST | [x] | No open redirectors | `TestAuthorizeRefuses`, `TestSignOutFromAnApp` |
| 2.1.1 | MUST | [x] | Support PKCE, and check it whenever it's used | `TestTokenEndpointRefuses` |
| 2.1.1 | MUST | [x] | Refuse a verifier when there was no challenge | `TestTokenEndpointRefuses` |
| 2.1.1 | MUST | [x] | Publish that PKCE is supported | `TestOnlyWhatIsNeededIsServed` |
| 2.2.1 | SHOULD | [x] | Sender-constrained access tokens | `TestStolenTokens` |
| 2.2.2 | MUST | [x] | A public app's refresh tokens are bound to a key, or rotate | `TestPublicAppIsBoundToItsKey`, `TestRefreshTokenWorksOnce` |
| 2.3 | SHOULD | [x] | Access tokens for named servers only | `TestAudience` |
| 2.4 | MUST | [x] | No password grant | `TestTokenEndpointRefuses` |
| 2.5 | RECOMMENDED | [x] | Apps authenticate with asymmetric keys | `TestAssertionsAreChecked` |
| 2.6 | RECOMMENDED | [x] | Publish metadata | `TestOnlyWhatIsNeededIsServed` |
| 2.6 | MUST | [x] | No CORS at the authorization endpoint | `TestAnswersSayHow` |
| 4.2.4 | SHOULD | [x] | No third-party resources on the sign-in page | `TestPagesKeepToThemselves` |
| 4.2.4 | SHOULD | [x] | Send no `Referer` | `TestPagesKeepToThemselves` |
| 4.12 | MUST | [x] | Never redirect what was posted with 307 | `TestRedirectsDropWhatWasPosted` |
| 4.12 | SHOULD | [x] | Always redirect with 303 | `TestRedirectsDropWhatWasPosted` |
| 4.13 | MUST | proxy | Clean the headers that the proxy sets | – |
| 4.14.2 | MUST | [x] | Bind refresh tokens to what the person agreed to | `TestTokenEndpointRefuses` |
| 4.14.2 | MUST | [x] | Notice a public app's refresh token that's used twice, or bind it | `TestPublicAppIsBoundToItsKey`, `TestRefreshTokenWorksOnce` |
| 4.14.2 | SHOULD | [ ] | Refresh tokens expire when unused | – |
| 4.15.1 | SHOULD | [x] | An app can't choose an ID that looks like a person's: it can't choose one at all | `TestOnlyWhatIsNeededIsServed` |
| 4.16 | MUST | [x] | Refuse to be framed, by a content security policy | `TestPagesKeepToThemselves` |

## RFC 10070: The audience of an app's proof

[Text](standards/rfc10070.txt). November 2026. It updates RFC 7523 section 3 and RFC 9126 section 2, so that nobody can have an app sign something for one
server that another takes.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 4 | MUST | [x] | Refuse an assertion whose `aud` isn't this server's issuer alone | `TestAssertionsAreChecked` |
| 4 | MUST NOT | [x] | Don't take the token endpoint's URL | `TestAssertionsAreChecked` |
| 4 | NOT RECOMMENDED | [x] | Don't refuse an assertion for having no `typ` | `TestAssertionsAreChecked` |
| 4 | SHOULD | [x] | Take one with the `typ` that apps should now give it, `client-authentication+jwt` | `TestAssertionsAreChecked` |
| 5 | MUST | [x] | The same at the PAR endpoint, whose URL isn't taken either | `TestAssertionsAreChecked`, `TestPushRefuses` |

## WebAuthn Level 3

[Text](https://www.w3.org/TR/2026/REC-webauthn-3-20260825/), a W3C Recommendation of 25 August 2026. What it asks of servers. Numbers in brackets are the steps of a section.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 7.1 (7), 7.2 (10) | MUST | [x] | An answer about a new passkey signs nobody in, nor the other way round | `TestCheck`, `TestAddRefuses` |
| 7.1 (8), 7.2 (11) | MUST | [x] | The challenge is this prompt's | `TestCheck`, `TestAddRefuses` |
| 7.1 (9), 7.2 (12) | MUST | [x] | The page is one of this server's two | `TestCheck`, `TestAddRefuses` |
| 7.1 (10, 11), 7.2 (13, 14) | MUST | [x] | The page isn't embedded in another | `TestCheck`, `TestAddRefuses` |
| 7.1 (14), 7.2 (15) | MUST | [x] | The device answered for our `rp_id` | `TestAnswersAreForOurName` |
| 7.1 (15), 7.2 (16) | MUST | [x] | Someone was there | `TestCheck`, `TestAddRefuses` |
| 7.1 (16), 7.2 (17) | MUST | [x] | The device checked who, by a PIN, a face or a finger | `TestCheck`, `TestAddRefuses` |
| 7.1 (17), 7.2 (18) | MUST | [x] | A passkey that can't be synced doesn't say that it is | `TestCheck`, `TestAddRefuses` |
| 7.1 (20) | MUST | [x] | A new passkey has an algorithm that was offered | `TestAddRefuses` |
| 7.1 (21–24) | – | [ ] | Check what the device says about its maker: nobody asks, and it's never read | – |
| 7.1 (25) | SHOULD | [x] | Refuse an ID over 1023 bytes | `TestAddRefuses` |
| 7.1 (26) | SHOULD | [x] | Refuse a passkey that's registered already | `TestNewPasskeyWaits` |
| 7.2 (6) | MUST | [x] | The passkey belongs to the person whom the answer names | `TestCheck` |
| 7.2 (19) | – | [x] | Whether it can be synced hasn't changed | `TestCheck` |
| 7.2 (21) | MUST | [x] | The signature fits | `TestCheck` |
| 7.2 (22) | – | [ ] | Notice a copy by the count of signatures | – |
| 7.2 (24) | – | [ ] | Remember whether it was last synced | – |
| 13.4.3 | MUST | [x] | A challenge is random, made here, and works once | `TestPromptsAreRandom`, `TestCheck` |
| 13.4.3 | SHOULD | [x] | It has at least 16 bytes | `TestPromptsAreRandom` |
| 13.4.3, 15.1 | SHOULD | [x] | It lasts about 5 minutes | `TestCeremony` |
| 13.4.6 | SHOULD | [x] | People can have several passkeys | `TestPasskeys` |
| 13.4.6 | SHOULD | [ ] | Tell the device which passkeys there are, so that it makes no second one: macOS then hides Apple Passwords | – |
| 13.4.8 | SHOULD | [x] | No scripts from elsewhere, by a content security policy | `TestPagesKeepToThemselves` |
| 13.4.8 | SHOULD NOT | [x] | Don't take answers from other names under `rp_id` | `TestCheck` |
| 14.6.1 | MUST NOT | [ ] | The device is told nothing personal as the person's ID: the portal makes a random one, but whoever writes an account in a file may choose a name | – |
| 14.6.2 | – | [x] | Nobody can find out who has an account: a prompt asks for no name, and every refusal is the same | `TestPromptsAreRandom`, `TestCheck` |

## NIST SP 800-63B-4

[Text](https://pages.nist.gov/800-63-4/sp800-63b.html), August 2025: how sure a sign-in is. symbolon aims at **AAL2**, the second of three levels, for its own pages and what it tells apps. This is no assessment, which covers whoever
runs it too.

**AAL3 is out of reach,** since it allows no synced passkeys (section 2.3.2), and symbolon takes them.

| Section | Level | | Requirement | Shown by |
| --- | --- | --- | --- | --- |
| 2.2.1 | SHALL | [x] | Two factors: the device, and what unlocks it | `TestCheck` |
| 2.2.2 | SHALL | [x] | Recorded answers are worth nothing | `TestCheck` |
| 2.2.2 | SHOULD | [x] | Someone must act for each | `TestCheck` |
| 2.2.2 | SHALL | [x] | A way that can't be phished: here the only one | `TestCheck` |
| 2.2.2 | SHALL | proxy | Only over TLS | – |
| 2.2.2 | SHALL | [ ] | Validated by FIPS 140, for federal agencies | – |
| 2.2.3 | SHALL | [x] | A sign-in has an end, and what apps got with it too | `TestSignInEnds`, `TestTokensExpire` |
| 2.2.3 | SHOULD | [x] | It ends within 24 hours, without `allow_long_session` | `TestLoad`, `TestWarnings` |
| 2.2.3 | SHOULD | [x] | The portal ends within an hour without use | `TestIdlePortalSignsOut` |
| 2.2.3 | SHOULD | [ ] | So does the sign-in for apps | – |
| 3.1.7 | SHALL | [x] | A challenge has at least 64 random bits | `TestPromptsAreRandom` |
| 3.2.1 | SHALL | [x] | A lost passkey can be made worthless at once | `TestPasskeys`, `TestBlock` |
| 3.2.1 | SHALL | [ ] | Tell people how to protect one | – |
| 4.1 | SHALL | [ ] | A record of each passkey's life, with times: [not yet](goals.md#8-what-happened-can-be-shown) | – |
| 4.1.2.1 | SHALL | [x] | People can have several, and adding one takes one they have | `TestPasskeys`, `TestRemovedPasskeyCantAddAnother` |
| 4.1.2.2 | SHALL | [x] | A link for a new passkey works once | `TestLinkWorksOnce` |
| 4.1.2.2 | SHALL | [ ] | It ends within 10 minutes: here 30, and what's made with it then waits for an approval | – |
| 4.2 | SHALL | [ ] | Get back in by a code, a contact or a new proof of identity: here by an admin's link and an approval | – |
| 4.5 | SHALL | [x] | Passkeys end with the account | `TestSuggestedChangeNeedsApproval`, `TestWhatEndsAccess` |
| 4.6 | SHALL | [ ] | Write to people when a passkey is added or they got back in: symbolon sends no mail | – |
| 5.1 | SHALL | [x] | A sign-in's secret is random, new each time and worth nothing after signing out | `TestCopiedCookie`, `TestEndSession` |
| 5.1 | SHOULD NOT | [ ] | It's gone once the browser closes | – |
| 5.1 | SHALL | [ ] | Each post carries an ID against posts from other sites: the browser's own word on where a post comes from is checked instead | – |
| 5.1 | SHOULD | [x] | People can sign out | `TestEndSession` |
| 5.1.1 | SHALL, SHOULD | [x] | Cookies only over TLS, for one name, out of reach of scripts and other sites | `TestCookiesStayInTheBrowser` |
| 5.1.1 | SHOULD | [ ] | They end with the sign-in: the browser's ID stays, and the server ends the sign-in | – |

## OpenSSF Baseline

[Text](https://baseline.openssf.org/versions/2026-08-28), version 2026-08-28: how a project is run, on three levels. The last column says where to see it. **One maintainer can't meet level 3,** which asks for a second person's
review of each change. Levels 1 and 2 are missed too. Commits go straight to `master` and are tested only there. Besides that, nothing stops a secret from being committed, whoever commits doesn't say that they may, and how a
dependency is chosen isn't written down. What makes up for the first is that a release takes a commit that passed, an approval, and a second build.

| Control | Level | | Requirement | Seen in |
| --- | --- | --- | --- | --- |
| AC-01.01 | 1 | GitHub | Several factors to change the repository | – |
| AC-02.01 | 1 | GitHub | New collaborators get their rights by hand | – |
| AC-03.01 | 1 | [ ] | No commits straight to `master` | – |
| AC-03.02 | 1 | GitHub | `master` isn't deleted by accident | – |
| AC-04.01 | 2 | [x] | Workflows have no rights unless they say so | [`ci.yml`](../.github/workflows/ci.yml), [`release.yml`](../.github/workflows/release.yml) |
| AC-04.02 | 3 | [x] | Each job has only what it needs | [`release.yml`](../.github/workflows/release.yml) |
| BR-01.01, BR-01.04 | 1, 3 | [x] | Workflows check what they're given | [`release.yml`](../.github/workflows/release.yml), [`hk.pkl`](../hk.pkl) |
| BR-01.03 | 1 | [x] | A stranger's code gets no secrets: workflows run only what's on `master` | [`ci.yml`](../.github/workflows/ci.yml) |
| BR-02.01, BR-02.02 | 2, 3 | [x] | Every release has its own version, and so has all that's in it | [`release.yml`](../.github/workflows/release.yml) |
| BR-03.01, BR-03.02 | 1 | GitHub | The source and the image come only over TLS | – |
| BR-04.01 | 2 | [x] | Every release says what it changes | [`CHANGELOG.md`](../CHANGELOG.md) |
| BR-05.01 | 2 | [x] | Dependencies come by the usual tools | [`go.mod`](../go.mod), [`mise.toml`](../mise.toml) |
| BR-06.01 | 2 | [x] | Releases are signed | [`release.yml`](../.github/workflows/release.yml) |
| BR-07.01 | 1 | [ ] | Something stops secrets from being committed | – |
| BR-07.02 | 3 | [ ] | Rules for the project's own secrets | – |
| DO-01.01 | 1 | [x] | Guides for its use | [`README.md`](../README.md), [`deployment.md`](deployment.md) |
| DO-02.01 | 1 | [x] | How to report a flaw | [`SECURITY.md`](../SECURITY.md), [`bug.yml`](../.github/ISSUE_TEMPLATE/bug.yml) |
| DO-03.01, DO-03.02 | 3 | [x] | How to verify a release, and who made it | [`deployment.md`](deployment.md) |
| DO-04.01, DO-05.01 | 3 | [x] | Which releases get fixes, and until when | [`SECURITY.md`](../SECURITY.md) |
| DO-06.01 | 2 | [ ] | How dependencies are chosen, fetched and followed: only [when they're updated and what's scanned](deployment.md#updates-of-what-its-built-from) is written down | – |
| DO-07.01 | 2 | [x] | How to build it | [`README.md`](../README.md) |
| GV-01.01, GV-01.02 | 2 | [x] | Who has access, and what they do | [`README.md`](../README.md) |
| GV-02.01 | 1 | [x] | A place to discuss changes | [`proposal.yml`](../.github/ISSUE_TEMPLATE/proposal.yml) |
| GV-03.01, GV-03.02 | 1, 2 | [x] | How to contribute, and what's accepted | [`README.md`](../README.md), [`CLAUDE.md`](../CLAUDE.md) |
| GV-04.01 | 3 | [ ] | How someone is looked at before they get more rights | – |
| LE-01.01 | 2 | [ ] | Whoever commits says that they may | – |
| LE-02.01, LE-02.02 | 1 | [x] | A free license | [`LICENSE`](../LICENSE) |
| LE-03.01, LE-03.02 | 1 | [x] | It's in the source | [`LICENSE`](../LICENSE) |
| QA-01.01, QA-01.02 | 1 | GitHub | The source and its history are public | – |
| QA-02.01 | 1 | [x] | A list of direct dependencies | [`go.mod`](../go.mod), [`package.json`](../ui/package.json) |
| QA-02.02 | 3 | [x] | A list of all that's in the image, with each release | [`release.yml`](../.github/workflows/release.yml) |
| QA-03.01, QA-06.01 | 2 | [ ] | Tests pass before a commit is on `master`: here they run after it, on the last commit of a push, and pass on a release's own commit before it's released | – |
| QA-05.01, QA-05.02 | 1 | [x] | No programs or other unreadable files in the source, but for one picture | [`screenshot.jpg`](screenshot.jpg) |
| QA-06.02 | 3 | [x] | When and how tests run | [`README.md`](../README.md) |
| QA-06.03 | 3 | [ ] | A rule that every large change comes with tests | – |
| QA-07.01 | 3 | [ ] | Someone else approves each change | – |
| SA-01.01 | 2 | [x] | How it's built, and who does what in it | [`peers.md`](peers.md) |
| SA-02.01 | 2 | [x] | Every interface | [`config.example.toml`](../config.example.toml), [`openapi.json`](../ui/openapi.json), [`deployment.md`](deployment.md) |
| SA-03.01, SA-03.02 | 2, 3 | [x] | What could go wrong, and what an attacker could do | [`goals.md`](goals.md), [`peers.md`](peers.md) |
| VM-01.01 | 2 | [x] | How flaws are published, with times | [`SECURITY.md`](../SECURITY.md) |
| VM-02.01 | 1 | [x] | Whom to tell | [`SECURITY.md`](../SECURITY.md) |
| VM-03.01 | 2 | GitHub | A way to tell them in private | – |
| VM-04.01 | 2 | [x] | Known flaws are public | [`SECURITY.md`](../SECURITY.md) |
| VM-04.02 | 3 | [ ] | A list of flaws in dependencies that don't reach it | – |
| VM-05.01, VM-05.02 | 3 | [ ] | A limit for flaws and licenses of dependencies, before each release: there's one for flaws only | – |
| VM-05.03, VM-06.02 | 3 | [ ] | Each change is checked for such flaws, and by linters, before it's on `master` | – |
| VM-06.01 | 3 | [ ] | A limit for what linters find | – |

QA-04.01 and QA-04.02 are about projects with several repositories.
