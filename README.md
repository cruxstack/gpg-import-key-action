# gpg-import-key-action

Imports a GPG private key and unlocks it so later steps can sign without a prompt.

- Imports into a new private keyring under `RUNNER_TEMP` and exports `GNUPGHOME`, so the runner's
  own keyring is never touched.
- The key and passphrase only reach GnuPG through stdin, never a command line, and gpg and its
  agent inherit nothing from the step's environment but `PATH`, `HOME` and `TMPDIR`.
- Proves the key can sign before the step succeeds, so a wrong passphrase fails here, not later.
- Stops the agent and removes the keyring in a post step, even when the import fails.
- No runtime dependencies. Needs GnuPG 2.4 or later, as on Linux and macOS GitHub-hosted runners.

## Usage

```yaml
on:
  push:
    tags: ["v*"]

permissions: {}

jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@<full-commit-sha> # v7.0.1
        with:
          persist-credentials: false

      - id: gpg
        uses: cruxstack/gpg-import-key-action@<full-commit-sha> # v1.0.0
        with:
          gpg-private-key: ${{ secrets.GPG_PRIVATE_KEY }}
          gpg-passphrase: ${{ secrets.GPG_PASSPHRASE }}

      - uses: goreleaser/goreleaser-action@<full-commit-sha> # v7.3.0
        with:
          args: release --clean
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
          GPG_FINGERPRINT: ${{ steps.gpg.outputs.key-fingerprint }}
```

Pin the action to a full commit SHA. Release tags are immutable.

## Inputs

| Name | Default | Description |
|---|---|---|
| `gpg-private-key` | | **Required.** ASCII-armored private key, or its base64 encoding. |
| `gpg-passphrase` | | Passphrase of the private key. |
| `gpg-home` | new directory | Absolute path of the GnuPG home directory. |

## Outputs

| Name | Description |
|---|---|
| `key-fingerprint` | Fingerprint of the primary key. |
| `key-id` | Long key ID of the primary key. |
| `key-name` | Name from the primary user ID. |
| `key-email` | Email from the primary user ID. |
| `gpg-home` | GnuPG home directory, also exported as `GNUPGHOME`. |

## Behaviour

**Key.** Export it with `gpg --armor --export-secret-keys <fingerprint>`. The input must hold
exactly one secret key; its subkeys come with it. Public keys are refused.

**Passphrase.** `allow-preset-passphrase` is added to `gpg-agent.conf`, then the passphrase is
cached in the agent for the primary key and every subkey until the agent stops. The step then
signs a probe with pinentry disabled, and fails if that needs a prompt. Keys that can't sign
(expired, revoked or certify-only) fail the step.

**Cleanup.** The post step runs even when the job or this step fails. It stops the agent and removes the home
directory when this action created it; a `gpg-home` that already existed is kept.

## Development

```sh
npm ci
npm test           # builds, then runs all tests offline; needs gpg on PATH
npm run coverage   # tests with coverage thresholds
```

Commit `dist/` together with source changes; CI fails when it is stale.

## License

Apache-2.0. See [LICENSE](LICENSE).

## Acknowledgements

Thanks to [crazy-max/ghaction-import-gpg](https://github.com/crazy-max/ghaction-import-gpg), which
inspired this action.
