# Contributing to the Dialog server

Bug reports, ideas and pull requests are welcome, and are answered as time allows.

## Bugs

Open an [issue](https://github.com/DialogPM/backend/issues) with what you did, what happened and what you
expected, the version (`GET /v1/info`), how you run the server, and the log lines around the problem, without secrets. Leave out account numbers, recovery phrases, keys and
messages.

## Security problems

Do not open a public issue. Write to [info@dialog.pm](mailto:info@dialog.pm) with the steps to
reproduce the problem, and give us time to fix it before you publish it.

## Build and test

```bash
cp .env.example .env                    # set the secrets
docker compose up -d mysql minio        # or your own MySQL 8 and S3 endpoint
cd server-rs
SQLX_OFFLINE=true cargo test --bins     # unit tests
./run-dev.sh                            # the server on 127.0.0.1:8081 (reads ../.env)
```

Run the unit tests before you open a pull request.

## Pull requests

Keep a pull request to one change and say why it is needed. For something large, open an issue
first, so that the work is not done in vain.

A change to the HTTP or WebSocket API also changes [docs/API.md](docs/API.md), and must keep the
apps already installed working.

## Contributor License Agreement

Before a first pull request is merged, everyone who wrote part of it signs the
[Contributor License Agreement](CLA.md). You keep the copyright in your work; you allow the owner of
Dialog to use it and to license it to others under any licence, including proprietary ones.

To sign, read it and post this exact sentence as a comment on your pull request:

```
I have read the CLA Document and I hereby sign the CLA
```

The check named `CLA` then passes. You sign once in each repository, and again only if the agreement
changes. The commits must carry an e-mail address linked to your GitHub account. If part of the
work is not yours, name its source and licence in the pull request.
