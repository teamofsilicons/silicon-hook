# Deploying Hook

Last updated: 2026-12-29

The [pod specification](pod.yaml) describes the running backend. One image
contains `hook-server`. A migration job updates PostgreSQL and applies the
[grants](postgres/README.md) before the API and worker roll out. They use
separate logins. Keep the database and encryption keys together in backups.

`serve` handles the API, provider URLs and delivery to Ting. `worker` removes
expired data. Only `migrate` and the operator command `link-identities` need
the schema owner. See [configuration and upgrades](../docs/deployment.md).

[Hook as pods](pods/README.md) explains how to build the image, run the
two-copy checks and test a rolling update. Staging stores the tested image;
main promotes it when releases are enabled. Rollback reuses the previous
image, so migrations must also work with that image.

The [package manifest](packages.toml) lists the six CLI targets and crate
order. [Release Hook](../docs/releases.md) explains the staging checks.
