# Development rules

These rules apply to every change in this repository.

## Workflow

- Never push to `main`. Every change goes through a pull request.
- Name branches `<type>/<short-name>`. Types: `feat`, `fix`, `spike`, `docs`, `test`, `refactor`, `ci`, `chore`.
- Use the same types in commit messages: `feat(wire): entry format and limits`.
- Commit messages, pull requests and documentation describe the change, not the tools used to make it. Do not add tool attribution or tool co-author trailers.
- Keep one topic per pull request. A `spike` branch is an experiment and is not merged as is.

## Documentation

- Update `README.md` in the same pull request as any change that makes it inaccurate: features, status, platforms, commands, guarantees.
- Write `README.md` and everything in `docs/` in English.
- `docs/` is public. Do not put internal plans or private notes there.
- Do not describe planned behavior as if it already works.

## Code

- Write a failing test before the code that makes it pass.
- Do not disable or weaken a failing test.
- Never delete or overwrite a user's file directly.
- Do not weaken cryptography or add a classical fallback.
- Do not copy code from projects with an incompatible license.
- Run tests only in temporary folders, never on real user data.
