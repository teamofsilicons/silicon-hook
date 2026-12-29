# API contracts and compatibility

## Negotiate before calling

1. Call unversioned `GET /api/version` with the majors your consumer implements:
   `Silicon-Hook-Supported-API-Versions: v3`.
2. Check that the answer names `service: silicon-hook` and the
   `selected_api_version` you implement.
3. Pin every versioned call to its route major:
   `Silicon-Hook-API-Version: v3` on `/api/v3/...`.

The highest shared, non-sunset major wins. Hook 1.0 implements v3 only.
Unsupported majors return `406 api_version_unsupported`; a pin that disagrees with
the route returns `400 api_version_mismatch`; a sunset major returns
`410 api_version_sunset`. The official client does all of this
([Rust client](client/README.md#call-hook)).

## Compatibility matrix

| Consumer | API | Sign-in | Delivery |
| --- | --- | --- | --- |
| Rust client and CLI 1.x, web console 1.x | v3 | Silicon Accounts access token issued to Hook (`aud` = `hook`) | Ting references with `silicon: {uuid, id}`, when the server delivers through Ting |
| Any HTTP consumer | v3 | the same bearer | the same |
| Clients and CLIs before 1.0 | v1 or v2: retired | the previous sign-in | not served: every management route answers `410 api_version_sunset` |

Provider ingress is not versioned for providers: `/silicon/{silicon}/{key}` and the
older `/api/v1/silicon/...` and `/api/v2/silicon/...` forms all keep working, so
URLs already registered with providers survive the upgrade.

## What v3 changed

v3 is a new major because the sign-in and the identity model changed:

- The bearer is a Silicon Accounts access token issued to Hook, verified locally and confirmed active online;
  no other identity header is read, and Hook no longer exchanges tokens itself.
- Hooks belong to a Silicon keyed by its uuid; responses show accounts as
  `{uuid, id}` and `created_by` adds `kind`.
- New: `GET /silicons`, access grants, allow-lists, the Silicon Accounts updates
  hook, sign-in discovery (`/auth/accounts`) and status (`/auth/status`).
- Ting references carry `silicon: {uuid, id}` and none of the earlier scoping fields;
  publication adds `delivery_disabled`, `not_queued` and `not_delivered_legacy`.
- Removed: test environments, publisher provisioning, separate Ting approval, the
  v1 WebSocket, relay and polling delivery.

## Version policy

Breaking changes to routes, fields or permission semantics require a new API
major. Additive endpoints and fields may ship within a major; consumers must
accept fields they do not know. Client and CLI packages follow semantic
versioning; internal implementation versions are not API majors.

Consumer tests cover the published wire shapes, the handshake, sign-in, hook
management, history and Ting reference hydration. Run
`cargo test --workspace --all-targets` and the OpenAPI lint before releasing a
contract change.

## Versions in this build

`/v1/` and `/api/v3/` serve the same v3 contract. `/api/v1/` is a different, retired API. Provider URLs continue to work.

`GET /api/contracts` lists v3 as active and the old IAM majors v1 and v2
as retired. This is part of the server build. A quiet week never retires a
version. The idle deadline and timestamps are null. Hook no longer counts
requests in PostgreSQL. The previous version can still use its tables during
a rolling release.
