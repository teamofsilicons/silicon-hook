//! Verified and blocked request logs with keyset history.

use futures::TryStreamExt as _;
use sqlx::{PgPool, Postgres, Row as _, postgres::PgArguments, query::QueryAs};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::domain::{
    BlockedRequest, DeliverySequence, EventRecord, HOOK_RECOVERY_DAYS, HistoryCursor, HookId,
    request::CapturedRequest,
};

use super::{
    HISTORY_PAGE_BYTE_BUDGET, MAX_HISTORY_LIMIT, PostgresStore, StoreError,
    models::{BlockedRequestRow, EventRow, capture_columns, encode_headers},
    types::{AcceptEvent, HistoryPage, HistoryPageRequest, RecordBlockedRequest},
};

impl PostgresStore {
    /// Appends a verified request to its hook's log and its Silicon's ordered
    /// delivery stream, and queues its Ting sends in the same transaction.
    ///
    /// The hook row is exclusively locked for the duration so a concurrent
    /// disable or delete cannot race a successful acceptance, and the
    /// Silicon's sequence counter is locked so positions are dense.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] when the hook is no longer active or
    /// its address or secret changed since routing, or a PostgreSQL failure.
    pub async fn accept_event(&self, command: AcceptEvent) -> Result<EventRecord, StoreError> {
        let event = if command.observed && command.delivery.is_some() {
            self.accept_with_observers(command).await?
        } else if let Some(event) = self.append_event(&command).await? {
            event
        } else {
            // The first observer subscribed between routing and saving.
            self.accept_with_observers(command).await?
        };
        self.publications.notify_one();
        Ok(event)
    }

    async fn append_event(&self, command: &AcceptEvent) -> Result<Option<EventRecord>, StoreError> {
        let hook = &command.hook;
        // The stream position is filled in by the same statement in both
        // the event and its immutable reference. No provisional number leaves here.
        let event = EventRecord::accept(
            command.event_id,
            hook,
            command.request.clone(),
            DeliverySequence::new(1).map_err(|e| StoreError::corrupt("event", e))?,
        );
        let body = if let (Some(delivery), Some(uuid)) = (&command.delivery, event.silicon_uuid()) {
            let silicon = crate::delivery::ReferencedSilicon {
                uuid: uuid.as_str().to_owned(),
                id: command.public_id.clone(),
            };
            let recipient = crate::infrastructure::ting::TingRecipient {
                uuid: silicon.uuid.clone(),
                id: silicon.id.clone(),
            };
            let bytes = crate::delivery::prepare_event(
                &delivery.app_id,
                &event,
                &silicon,
                &recipient,
                crate::infrastructure::ting::TingDeliveryMode::Required,
            )
            .map_err(|e| StoreError::corrupt("ting_outbox", e))?;
            Some(
                serde_json::from_slice::<serde_json::Value>(&bytes)
                    .map_err(|e| StoreError::corrupt("ting_outbox", e))?,
            )
        } else {
            None
        };
        // Match the previous server's lock order: hook before stream counter.
        // Every write depends on the locked, still-active hook.
        let row = bind_capture(sqlx::query(concat!(
            "WITH audience AS MATERIALIZED (
                SELECT $5::jsonb IS NOT NULL AND EXISTS (
                    SELECT 1 FROM hook_private.observer_subscriptions WHERE silicon_uuid=$15
                ) AS observed
            ), active AS MATERIALIZED (
                SELECT id, org_id, silicon_id, silicon_uuid, last_received_at FROM hook.hooks
                WHERE id=$2 AND disabled_at IS NULL AND deleted_at IS NULL AND endpoint_key=$16
                  AND silicon_uuid IS NOT DISTINCT FROM $15 AND signature_required=$17
                  AND secret_nonce IS NOT DISTINCT FROM $18
                  AND NOT (SELECT observed FROM audience)
                FOR NO KEY UPDATE
            ), touch AS (
                UPDATE hook.hooks h SET last_received_at=$14, updated_at=greatest(h.updated_at,$14)
                FROM active a WHERE h.id=a.id AND
                  (a.last_received_at IS NULL OR a.last_received_at <= $14 - interval '1 minute')
            ), position AS (
                INSERT INTO hook_private.delivery_sequences (silicon_id, last_sequence)
                SELECT silicon_id, 1 FROM active
                ON CONFLICT (environment_id, silicon_id) DO UPDATE
                SET last_sequence=hook_private.delivery_sequences.last_sequence+1
                RETURNING last_sequence
            ), saved AS (
                INSERT INTO hook.events (id, hook_id, org_id, silicon_id, silicon_uuid, provider,
                    summary, delivery_sequence, ", capture_columns!(), ", expires_at)
                SELECT $1, a.id, a.org_id, a.silicon_id, a.silicon_uuid, $3, $4, p.last_sequence,
                    $6,$7,$8,$9,$10,$11,$12,$13,$14,$14 + interval '14 days'
                FROM active a CROSS JOIN position p
                RETURNING id, org_id, silicon_id, silicon_uuid, delivery_sequence, expires_at
            ), queued AS (
                INSERT INTO hook_private.ting_outbox
                    (id,event_id,org_id,silicon_id,recipient_id,idempotency_key,request_body,expires_at)
                SELECT $19,id,org_id,silicon_id,silicon_uuid,$5->>'key',
                    convert_to(jsonb_set($5,'{data,data,metadata,delivery_sequence}',
                        to_jsonb(delivery_sequence))::text,'UTF8'),expires_at
                FROM saved WHERE $5 IS NOT NULL
            ) SELECT observed, (SELECT delivery_sequence FROM saved) AS sequence FROM audience"
        ))
            .bind(event.id().as_uuid()).bind(hook.id().as_uuid())
            .bind(event.provider().as_str()).bind(event.summary()).bind(body),
            &command.request)
            .bind(hook.silicon_uuid().map(crate::domain::AccountUuid::as_str))
            .bind(hook.endpoint_key().as_str()).bind(hook.signing().required)
            .bind(hook.encrypted_signing_secret().map(|s| s.nonce().as_slice()))
            .bind(Uuid::now_v7())
            .fetch_one(&self.pool).await?;
        if row.try_get::<bool, _>("observed")? {
            return Ok(None);
        }
        let sequence = row
            .try_get::<Option<i64>, _>("sequence")?
            .ok_or(StoreError::NotFound { entity: "hook" })?;
        Ok(Some(event.with_sequence(
            DeliverySequence::new(sequence).map_err(|e| StoreError::corrupt("event", e))?,
        )))
    }

    async fn accept_with_observers(&self, command: AcceptEvent) -> Result<EventRecord, StoreError> {
        let received_at = command.request.received_at();
        let mut transaction = self.pool.begin().await?;
        let still_active = sqlx::query(
            "UPDATE hook.hooks
             SET last_received_at = GREATEST(COALESCE(last_received_at, $2), $2),
                 updated_at = GREATEST(updated_at, $2)
             WHERE id = $1 AND disabled_at IS NULL AND deleted_at IS NULL",
        )
        .bind(command.hook.id().as_uuid())
        .bind(received_at)
        .execute(&mut *transaction)
        .await?;
        if still_active.rows_affected() != 1 {
            return Err(StoreError::NotFound { entity: "hook" });
        }
        let sequence = sqlx::query_scalar::<_, i64>(
            "INSERT INTO hook_private.delivery_sequences (silicon_id, last_sequence)
             VALUES ($1, 1)
             ON CONFLICT (environment_id, silicon_id) DO UPDATE
             SET last_sequence = hook_private.delivery_sequences.last_sequence + 1
             RETURNING last_sequence",
        )
        .bind(command.hook.silicon_id().as_str())
        .fetch_one(&mut *transaction)
        .await?;
        let sequence =
            DeliverySequence::new(sequence).map_err(|error| StoreError::corrupt("event", error))?;
        let event = EventRecord::accept(command.event_id, &command.hook, command.request, sequence);
        insert_event(&mut transaction, &event).await?;
        if let (Some(delivery), Some(silicon_uuid)) = (&command.delivery, event.silicon_uuid()) {
            let public_id = sqlx::query_scalar::<_, Option<String>>(
                "SELECT public_id FROM hook_private.accounts WHERE uuid = $1",
            )
            .bind(silicon_uuid.as_str())
            .fetch_optional(&mut *transaction)
            .await?
            .flatten();
            let silicon = crate::delivery::ReferencedSilicon {
                uuid: silicon_uuid.as_str().to_owned(),
                id: public_id,
            };
            let recipient = crate::infrastructure::ting::TingRecipient {
                uuid: silicon_uuid.as_str().to_owned(),
                id: silicon.id.clone(),
            };
            let body = crate::delivery::prepare_event(
                &delivery.app_id,
                &event,
                &silicon,
                &recipient,
                crate::infrastructure::ting::TingDeliveryMode::Required,
            )
            .map_err(|error| StoreError::corrupt("ting_outbox", error))?;
            super::ting::enqueue_ting(&mut transaction, &event, silicon_uuid, &body, None).await?;
            crate::delivery::subscriptions::enqueue_observers(
                &mut transaction,
                &event,
                silicon_uuid,
                &silicon,
                &delivery.app_id,
            )
            .await?;
        }
        transaction.commit().await?;
        Ok(event)
    }

    /// Appends an unverified request to its hook's blocked log.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::NotFound`] when the hook is no longer active or a
    /// PostgreSQL failure.
    pub async fn record_blocked_request(
        &self,
        command: RecordBlockedRequest,
    ) -> Result<BlockedRequest, StoreError> {
        let received_at = command.request.received_at();
        let mut transaction = self.pool.begin().await?;
        let still_active = sqlx::query(
            "UPDATE hook.hooks
             SET last_blocked_at = GREATEST(COALESCE(last_blocked_at, $2), $2),
                 updated_at = GREATEST(updated_at, $2)
             WHERE id = $1 AND disabled_at IS NULL AND deleted_at IS NULL",
        )
        .bind(command.hook.id().as_uuid())
        .bind(received_at)
        .execute(&mut *transaction)
        .await?;
        if still_active.rows_affected() != 1 {
            return Err(StoreError::NotFound { entity: "hook" });
        }
        let blocked =
            BlockedRequest::record(command.id, &command.hook, command.request, command.reason);
        insert_blocked_request(&mut transaction, &blocked).await?;
        transaction.commit().await?;
        Ok(blocked)
    }

    /// Reads an authenticated descending keyset over retained verified requests.
    ///
    /// # Errors
    ///
    /// Returns an error for a limit outside `1..=10_000`, a PostgreSQL failure,
    /// or persisted rows that no longer satisfy domain invariants.
    pub async fn list_events(
        &self,
        request: &HistoryPageRequest,
    ) -> Result<HistoryPage<EventRecord>, StoreError> {
        validate_limit(request.limit)?;
        let query = history_query::<EventRow>(EVENT_HISTORY_SQL, request);
        collect_page(&self.pool, query, request.limit, |row: &EventRow| {
            (row.capture.json_bytes(), row.capture.received_at, row.id)
        })
        .await
    }

    /// Reads an authenticated descending keyset over retained blocked requests.
    ///
    /// # Errors
    ///
    /// Returns an error for a limit outside `1..=10_000`, a PostgreSQL failure,
    /// or persisted rows that no longer satisfy domain invariants.
    pub async fn list_blocked_requests(
        &self,
        request: &HistoryPageRequest,
    ) -> Result<HistoryPage<BlockedRequest>, StoreError> {
        validate_limit(request.limit)?;
        let query = history_query::<BlockedRequestRow>(BLOCKED_HISTORY_SQL, request);
        collect_page(
            &self.pool,
            query,
            request.limit,
            |row: &BlockedRequestRow| (row.capture.json_bytes(), row.capture.received_at, row.id),
        )
        .await
    }

    /// Loads one retained event within its complete authorized owner scope.
    ///
    /// # Errors
    /// Returns database or stored-domain validation failures.
    pub async fn get_event(
        &self,
        silicon_uuid: &crate::domain::AccountUuid,
        event_id: crate::domain::EventId,
    ) -> Result<Option<EventRecord>, StoreError> {
        let row: Option<EventRow> = sqlx::query_as(
            "SELECT event.id, event.hook_id, event.silicon_id, event.silicon_uuid, event.provider,
                    event.summary, event.delivery_sequence, event.method, event.url, event.path,
                    event.query_string, event.headers, event.body, event.remote_ip, event.received_at
             FROM hook.events AS event JOIN hook.hooks AS hook ON hook.id = event.hook_id
             WHERE hook.silicon_uuid = $1 AND event.id = $2
               AND event.expires_at > clock_timestamp()
               AND (hook.deleted_at IS NULL OR hook.deleted_at >= clock_timestamp() - INTERVAL '45 days')",
        )
        .bind(silicon_uuid.as_str())
        .bind(event_id.as_uuid())
        .fetch_optional(&self.pool)
        .await?;
        row.map(EventRecord::try_from).transpose()
    }
}

fn validate_limit(limit: u32) -> Result<(), StoreError> {
    if limit == 0 || limit > MAX_HISTORY_LIMIT {
        return Err(StoreError::InvalidArgument {
            field: "limit",
            reason: "must be between 1 and 10000",
        });
    }
    Ok(())
}

type HistoryQuery<'query, Row> = QueryAs<'query, Postgres, Row, PgArguments>;

fn history_query<'request, Row>(
    sql: &'static str,
    request: &'request HistoryPageRequest,
) -> HistoryQuery<'request, Row>
where
    Row: for<'row> sqlx::FromRow<'row, sqlx::postgres::PgRow> + Send + Unpin,
{
    let hook_id = request.filter.hook_id().map(HookId::as_uuid);
    sqlx::query_as::<_, Row>(sql)
        .bind(request.silicon_uuid.as_str())
        .bind(hook_id)
        .bind(request.cursor.map(HistoryCursor::received_at))
        .bind(request.cursor.map(HistoryCursor::id))
        .bind(i64::from(request.limit) + 1)
        .bind(HOOK_RECOVERY_DAYS)
}

async fn collect_page<Row, Record>(
    pool: &PgPool,
    query: HistoryQuery<'_, Row>,
    limit: u32,
    describe: impl Fn(&Row) -> (usize, OffsetDateTime, Uuid),
) -> Result<HistoryPage<Record>, StoreError>
where
    Row: for<'row> sqlx::FromRow<'row, sqlx::postgres::PgRow> + Send + Unpin,
    Record: TryFrom<Row, Error = StoreError>,
{
    let mut stream = query.fetch(pool);
    let mut items = Vec::with_capacity(limit.min(128) as usize);
    let mut estimated_bytes = 0_usize;
    let mut last_boundary = None;
    let mut has_more = false;
    while let Some(row) = stream.try_next().await? {
        if items.len() == limit as usize {
            has_more = true;
            break;
        }
        let (row_bytes, received_at, id) = describe(&row);
        if !items.is_empty() && estimated_bytes.saturating_add(row_bytes) > HISTORY_PAGE_BYTE_BUDGET
        {
            has_more = true;
            break;
        }
        estimated_bytes = estimated_bytes.saturating_add(row_bytes);
        items.push(Record::try_from(row)?);
        last_boundary = Some(HistoryCursor::new(received_at, id));
    }
    Ok(HistoryPage {
        items,
        next_cursor: if has_more { last_boundary } else { None },
    })
}

// Events of hooks linked to the Silicon after the migration carry the uuid
// themselves; the hook's owner decides in every case.
const EVENT_HISTORY_SQL: &str = "
    WITH history_clock AS MATERIALIZED (SELECT clock_timestamp() AS now)
    SELECT event.id, event.hook_id, event.silicon_id, event.silicon_uuid, event.provider,
           event.summary, event.delivery_sequence,
           event.method, event.url, event.path, event.query_string, event.headers,
           event.body, event.remote_ip, event.received_at
    FROM hook.events AS event
    JOIN hook.hooks AS hook ON hook.id = event.hook_id
    CROSS JOIN history_clock
    WHERE hook.silicon_uuid = $1
      AND ($2::uuid IS NULL OR event.hook_id = $2)
      AND event.expires_at > history_clock.now
      AND (hook.deleted_at IS NULL
           OR hook.deleted_at >= history_clock.now - ($6 * INTERVAL '1 day'))
      AND ($3::timestamptz IS NULL OR (event.received_at, event.id) < ($3, $4))
    ORDER BY event.received_at DESC, event.id DESC
    LIMIT $5
";

const BLOCKED_HISTORY_SQL: &str = "
    WITH history_clock AS MATERIALIZED (SELECT clock_timestamp() AS now)
    SELECT blocked.id, blocked.hook_id, blocked.silicon_id, blocked.silicon_uuid, blocked.provider,
           blocked.reason_code, blocked.reason_detail,
           blocked.method, blocked.url, blocked.path, blocked.query_string, blocked.headers,
           blocked.body, blocked.remote_ip, blocked.received_at
    FROM hook.blocked_requests AS blocked
    JOIN hook.hooks AS hook ON hook.id = blocked.hook_id
    CROSS JOIN history_clock
    WHERE hook.silicon_uuid = $1
      AND ($2::uuid IS NULL OR blocked.hook_id = $2)
      AND blocked.expires_at > history_clock.now
      AND (hook.deleted_at IS NULL
           OR hook.deleted_at >= history_clock.now - ($6 * INTERVAL '1 day'))
      AND ($3::timestamptz IS NULL OR (blocked.received_at, blocked.id) < ($3, $4))
    ORDER BY blocked.received_at DESC, blocked.id DESC
    LIMIT $5
";

async fn insert_event(
    transaction: &mut sqlx::Transaction<'_, Postgres>,
    event: &EventRecord,
) -> Result<(), StoreError> {
    let request = event.request();
    let inserted = bind_capture(
        // The legacy org and namespace columns are copied from the hook so
        // the composite foreign key holds for old and new hooks alike.
        sqlx::query(concat!(
            "INSERT INTO hook.events (id, hook_id, org_id, silicon_id, silicon_uuid, provider, ",
            "summary, delivery_sequence, ",
            capture_columns!(),
            ", expires_at) SELECT $1, hook.id, hook.org_id, hook.silicon_id, hook.silicon_uuid, ",
            "$3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14 + INTERVAL '14 days' ",
            "FROM hook.hooks AS hook WHERE hook.id = $2"
        ))
        .bind(event.id().as_uuid())
        .bind(event.hook_id().as_uuid())
        .bind(event.provider().as_str())
        .bind(event.summary())
        .bind(event.delivery_sequence().get()),
        request,
    )
    .execute(&mut **transaction)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(StoreError::NotFound { entity: "hook" });
    }
    Ok(())
}

async fn insert_blocked_request(
    transaction: &mut sqlx::Transaction<'_, Postgres>,
    blocked: &BlockedRequest,
) -> Result<(), StoreError> {
    let snapshot = blocked.snapshot();
    let inserted = bind_capture(
        sqlx::query(concat!(
            "INSERT INTO hook.blocked_requests (id, hook_id, org_id, silicon_id, silicon_uuid, ",
            "provider, reason_code, reason_detail, ",
            capture_columns!(),
            ", expires_at) SELECT $1, hook.id, hook.org_id, hook.silicon_id, hook.silicon_uuid, ",
            "$3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $14 + INTERVAL '14 days' ",
            "FROM hook.hooks AS hook WHERE hook.id = $2"
        ))
        .bind(snapshot.id.as_uuid())
        .bind(snapshot.hook_id.as_uuid())
        .bind(snapshot.provider.as_str())
        .bind(snapshot.reason.code())
        .bind(snapshot.reason.detail()),
        blocked.request(),
    )
    .execute(&mut **transaction)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(StoreError::NotFound { entity: "hook" });
    }
    Ok(())
}

fn bind_capture<'q>(
    query: sqlx::query::Query<'q, Postgres, PgArguments>,
    request: &'q CapturedRequest,
) -> sqlx::query::Query<'q, Postgres, PgArguments> {
    query
        .bind(request.method())
        .bind(request.url().as_str())
        .bind(request.path())
        .bind(request.query_string())
        .bind(encode_headers(request.headers()))
        .bind(request.content_type())
        .bind(request.body().as_ref())
        .bind(request.remote_ip())
        .bind(request.received_at())
}
