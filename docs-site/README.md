# The docs website

Last updated: 2026-12-26

## What this is

Builds [docs.hook.teamofsilicons.com](https://docs.hook.teamofsilicons.com) from the guides in
`../docs`. It is a static site: plain HTML, one stylesheet and a small search script.

## How it works

1. `build.mjs` turns each guide into a page and adds the menu, search data, sitemap and the
   OpenAPI file. It takes the version from `../crates/client/Cargo.toml`.
2. `check.mjs` opens every page and fails on a broken link or a missing file.
3. `../scripts/deploy-docs.py` does both and publishes the result to Vercel.

To change a text, edit `../docs`. Then run `python3 scripts/bundle-cli-docs.py`, because the
CLI carries a copy.

## Run and test

```sh
cd docs-site
npm ci
npm run build
npm run check
```

The pages are in `dist/`. Any static file server can show them.

## Settings and addresses

`DOCS_RELEASE_PREVIEW=1` builds a preview for a version that is not out yet. The site's own
address is in `build.mjs` and `check.mjs`. Response headers are in `vercel.json`.

## Where data is kept

Nowhere. The site has no backend, sign-in or tracking.

## Things that surprise people

- A new guide needs a place in the menu in `build.mjs`.
- `../docs/history` and `../docs/migration` are not published.
- Merging to `main` does not publish the docs. Somebody runs `deploy-docs.py`.
