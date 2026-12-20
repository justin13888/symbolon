# symbolon

- As little code as possible: it decides who gets in, so people must be able to audit it.
- Commits go straight to `master`: atomic, linear, Conventional Commits. No pull requests.
- Examples and tests use `example.com` names. Never name a real deployment.
- A rule that keeps someone out has a test that tries to break it.
- `internal/store/schema.sql` is released: change the schema with a new entry in `migrations` that only adds.
- Every function has a comment that says what its name doesn't.
- The API's Go types are the contract. After changing one, run `mise run api`; the pages then fail to compile where they disagree.
- See a page change in a browser before committing it.
- Release with `gh workflow run release.yml -f version=vX.Y.Z`, never by pushing a tag. Use `-rc.N` until it's proven in a real deployment.
