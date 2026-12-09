# Agent instructions

## Read first

- [CONTRIBUTING.md](CONTRIBUTING.md): which changes we accept, and the workflow for issues, discussions, and pull requests.
- [AI_POLICY.md](AI_POLICY.md): rules for AI-assisted contributions and how to disclose them.
- [DEVELOPMENT.md](DEVELOPMENT.md): how to build, run, and test Auth locally.
- [SECURITY.md](SECURITY.md): how to report a vulnerability. Do not open a public issue or pull request for one.

## Before you write code

- If the user is not a Supabase maintainer, confirm that the linked issue is open and has the `open-for-contribution` label. If it does not, stop and tell the user. Pull requests that skip this workflow are closed.
- Do not add a new OAuth, OIDC, SMS, or email provider. CONTRIBUTING.md lists the alternatives.

## Checks

- Format: `make format`
- Lint: `make lint`
- Test: `make docker-test` starts the development containers with a fresh database and runs the tests. DEVELOPMENT.md describes how to run them without the containers.

## Pull requests

- The title follows [Conventional Commits](https://www.conventionalcommits.org). CI accepts only these types: `feat`, `fix`, `docs`, `chore`, `ci`, `revert`. CI rejects a breaking change marker (`!`). Use a scope only with `chore`.
- Fill in each section of the pull request template, including "AI usage".
- Do not write the pull request description, issue text, or review replies for the user. The AI policy requires that a human writes them. You can proofread text that the user wrote.
- This repository is public. Keep internal information out of code, comments, commits, and pull requests: production metrics, customer data, and private repository paths. Keep internal context in Linear.
