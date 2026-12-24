# Conformance suite

The OpenID Foundation publishes a [test suite](https://gitlab.com/openid/conformance-suite) for its standards. `TestConformance` runs three
of its plans against symbolon. This isn't a certification.

## Last run

Suite v5.3.6 on c1d6a1d, 2026-12-24.

| Plan | Modules | Passed | Warnings | Skipped | For review | Failed |
| --- | --- | --- | --- | --- | --- | --- |
| `fapi2-security-profile-final-test-plan`: `private_key_jwt`, DPoP, OpenID Connect | 53 | 46 | 1 | 3 | 3 | 0 |
| `oidcc-basic-certification-test-plan`: discovery, static clients | 35 | 21 | 6 | 4 | 4 | 0 |
| `oidcc-config-certification-test-plan` | 1 | 1 | 0 | 0 | 0 | 0 |

- **Warnings:** the ID token holds the claims that the scopes allow, since some apps read only that. There's no `acr`, and no `claims`
  parameter.
- **Skipped:** the scopes `address` and `phone`, the `claims` parameter, request objects, RS256 for what apps sign, and mTLS.
- **For review:** the suite wants a person to look at a picture. The test uploads an empty one, and logs what the page said: 5 times it
  refused the request with a 400, and twice it asked for the passkey again.

## Running it

It takes about 10 minutes. Half of that is waiting for a pushed request to expire.

1. Give symbolon's name to this machine, in `/etc/hosts`: `127.0.0.1 auth.example.com`.
2. Start MongoDB 6.0. The suite refuses 7 and later.
3. Build the suite with Java 21 and Maven, in its directory: `mvn -DskipTests clean package`.
4. Start it:

   ```sh
   java -jar target/fapi-test-suite.jar --server.address=127.0.0.1 --server.port=8080 \
     --spring.mongodb.uri=mongodb://127.0.0.1:27017/test_suite --fintechlabs.devmode=true \
     --fintechlabs.base_url=https://localhost:8443 --fintechlabs.base_mtls_url=https://localhost:8444
   ```

5. Run the plans. The test itself answers at ports 9444, for symbolon, and 8443, for the suite's TLS.

   ```sh
   TEST_ISSUER=https://auth.example.com:9444 go test ./internal/server -run TestConformance -count 1 -v -timeout 55m
   ```

A module fails the test if the suite says it failed, or stops it. For one module, add its name: `-run TestConformance/oidcc-server`.
