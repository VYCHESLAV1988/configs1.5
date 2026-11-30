# Repository instructions

## Scope and layout

- This repository is `VYCHESLAV1988/configs1.5`, the user's PW map/configuration project.
- Put ready server data under `serv/config-new/` and ready client data under `client/map-new/` (singular `map-new`, explicitly requested by the owner).
- Keep original archive sources under `serv/config/` and `client/maps/` for comparison. Do not overwrite source files when preparing fixes.
- Preserve supplied directory names, case, encodings and binary bytes. Do not add an `element` directory above `client/maps/` or `client/map-new/`.
- Keep tooling and verification evidence outside deployable folders, under `serv/tools/` and `serv/verification/`.
- The owner's stated client version is 1.5.2. Do not infer the deployed server's build or data format from that label alone.
- Future random05/random06 maps and other dungeons require actual source assets and verified server configuration. Do not manufacture placeholder map data.

## Working rules

- Read the current repository and preserve existing work before changing anything.
- Keep matched client/server data together, document provenance, and verify the resulting serialization and relevant file hashes.
- Do not suppress throttling, safety checks or game error messages to conceal a synchronization problem.
- Distinguish file-level verification from a successful test on the deployed game server. Do not claim the latter without actual evidence.
- Current `world` verification: `python serv/tools/verify_world.py`.
- Do not normalize line endings of `.clt`, `.sev` or other supplied game data.
- Handle large assets through a supported, verified storage mechanism. Do not publish orphan LFS pointers or call a partial import a complete world.

## Publication

- The owner explicitly authorized publishing completed files to this repository.
- Work in `main`; do not create branches or pull requests unless the owner requests them.
- Verify authenticated GitHub identity and preserve owner author/committer attribution. Use clear English commit messages and no assistant/bot coauthor attribution.
- Run relevant checks locally. Do not create, enable or dispatch GitHub Actions.
- Never force-push or discard remote changes. Verify the remote files after pushing.
- Keep project continuity in this repository. Do not duplicate repository-backed assets in another artifact store.
