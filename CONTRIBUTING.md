# Contributing

**Open an issue,** with one of the forms. There are no pull requests: [`README.md`](README.md#contribute) says how changes get in, and [`CLAUDE.md`](CLAUDE.md) has the rules for them.

The rest is for whoever reads and signs the code. A person should have read every line that decides who gets in, and [countersign](https://github.com/getkono/countersign) keeps the record: the reader signs a file's exact content
with an SSH key, and after any later change it waits for them again. That holds up no change, only a release: `release.yml` lets a candidate out with something unsigned, and no other version.

## What a signature means

**The one who signed says that they:**

- can explain every line of the file, tests included,
- tried to break the rules in it, and
- filed an issue for everything they found.

Code that they can't explain is made simpler, not signed.

**It doesn't prove:**

- **That the code is right.** It says who approved which bytes, and nothing more.
- **Anything about what's outside the scopes.** What isn't in a scope hasn't been signed, and can change what signed code does: another package, a dependency, Go itself.
- **That a person signed.** Whoever can use the key can.
- **That nobody got around it.** Whoever can push can change the workflow, the scopes or the list of signers. All of these are public commits.
- **That a waived file was read.** A waiver is a signature too, and says that this exact version may go out unread, and why. The release's notes list each.

## Which scopes are signed

A scope is in [`.countersign/config.toml`](.countersign/config.toml) once its reading has started, so being there doesn't mean it's signed. To see what waits:

```sh
mise exec -- countersign check
```

It needs Linux and the whole history, not a shallow clone. The job `signed` in CI prints the same for each push, and a release's notes have it for that version.

## Reading and signing

**Once,** with a key that nothing else can use, best one on a hardware key that needs a touch. Keep it out of any SSH agent that other programs can reach.

```sh
ssh-keygen -t ed25519-sk -f ~/.ssh/countersign
mise exec -- countersign init --key ~/.ssh/countersign --user YOUR-GITHUB-NAME
git add .countersign/signers
git commit -m "build: add a signer"
git push
```

`init` keeps the scopes, and adds `.countersign/signers`. That file waits for a signature too, by a key that was on the list before. The first signature is trusted as it is, so compare its fingerprint with your key's.

**To read and sign,** fetch first, since it opens what's on `origin/master`:

```sh
git fetch
mise exec -- countersign
git add .countersign
git commit -m "build: sign off internal/hybrid"
git push
```

`n` goes to the next file that waits, `enter` opens it, `a` marks one as read, `s` signs all that's marked, and `?` shows the rest. `x` takes back a signature on something that turned out to be flawed. Do that before you sign the fix.

**To add the next scope,** when its reading starts, add it to `.countersign/config.toml`, with its tests:

```toml
[scope.facts]
paths = ["internal/facts/**"]
```

Commit and push that, then read and sign as above. The changed `config.toml` waits for a signature as well.
