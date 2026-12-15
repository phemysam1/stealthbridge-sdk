# Changesets

Every user-facing change to `@stealthbridge/sdk` adds a changeset: run `npx changeset`, pick the bump (before 1.0: `minor` for a new feature or a breaking change, `patch` for a fix) and describe the change for users. Releases run `npm run version-packages`, which applies the changesets to `package.json`, `CHANGELOG.md` and `SDK_VERSION`. Never edit the version by hand. Policy: CONTRIBUTING.md, "Versions and releases".
