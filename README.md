# aws-gopass-credentials

AWS `credential_process` helper that keeps long-lived IAM access keys in [gopass](https://github.com/gopasspw/gopass) instead of
`~/.aws/credentials`. It prompts for an MFA code, calls STS `GetSessionToken`, caches the session, and returns the JSON the AWS CLI and SDKs
expect. Terraform/OpenTofu, boto3, and anything else that reads the shared AWS config work without wrapper commands.

## Requirements

- [uv](https://docs.astral.sh/uv/)
- `gopass` with an initialized store (age or gpg)
- An IAM user with an MFA device

## Install

Install from PyPI:

```sh
uv tool install aws-gopass-credentials
```

From a checkout:

```sh
uv tool install .
```

## Secret layout

One gopass entry per profile at `aws/<profile>`. The first line is the secret access key; the body carries the key ID.

```text
<secret_access_key>
access_key_id: AKIA...
```

Import existing keys from `~/.aws/credentials` (skips `[default]` and profiles that carry session fields):

```sh
aws-gopass-credentials import --dry-run
aws-gopass-credentials import
```

Existing entries are skipped unless you pass `--force`. After verifying the setup, remove the plaintext keys from `~/.aws/credentials`: the
AWS CLI prefers static keys in that file over `credential_process`.

## AWS config

```ini
[profile identity]
region = us-east-1
credential_process = aws-gopass-credentials credentials identity --mfa-serial arn:aws:iam::<account>:mfa/<user>

[profile example-ro]
role_arn = arn:aws:iam::<account>:role/ReadOnlyCLI
source_profile = identity
```

Do not set `mfa_serial` on the role profile. The session token already carries MFA, so the CLI would prompt a second time.

| Option         | Default     | Description                    |
| -------------- | ----------- | ------------------------------ |
| `--mfa-serial` | required    | ARN of the MFA device          |
| `--duration`   | 57600 (16h) | Session lifetime in seconds    |
| `--region`     | `us-east-1` | STS region used for the call   |

## Caching

Sessions are cached in `$XDG_CACHE_HOME/aws-gopass-credentials/<profile>.json` (default `~/.cache/...`), mode 0600 in a 0700 directory, and
reused until 5 minutes before expiry. The cache holds a plaintext session token. Delete the file to force a new MFA prompt. The AWS CLI keeps its
own cache of assumed-role credentials in `~/.aws/cli/cache`.

If you use the gopass age backend, unlock the agent first (`gopass age agent unlock`) so gopass does not need to prompt from inside the
`credential_process` call.

## Development

```sh
uv sync
uv run pytest
uv run ruff check && uv run ruff format --check
uv run ty check
uvx prek install   # git hooks
```

## Releasing

1. Bump `version` in `pyproject.toml` and merge the change to `main`.
2. Push a matching tag: `git tag v<version> && git push origin v<version>`.

The `release` workflow checks that the tag matches the version, runs the tests, builds, and publishes to PyPI through
[trusted publishing](https://docs.pypi.org/trusted-publishers/). No token is stored. The `pypi` GitHub environment is the one registered on PyPI.

Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/).

## License

[MIT](LICENSE)
