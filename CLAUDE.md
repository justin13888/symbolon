# symbolon

- As little code as possible: it decides who gets in, so people must be able to audit it.
- Commits go straight to `master`: atomic, linear, Conventional Commits. No pull requests.
- Examples and tests use `example.com` names. Never name a real deployment.
- A rule that keeps someone out has a test that tries to break it.
- `internal/store/schema.sql` is released: change the schema with a new entry in `migrations` that only adds.
- See a page change in a browser before committing it.
