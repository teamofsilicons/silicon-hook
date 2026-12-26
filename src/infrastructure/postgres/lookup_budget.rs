//! The count of Silicon Accounts lookups that all copies of Hook share.

use super::{PostgresStore, StoreError};
use crate::infrastructure::accounts::LookupPermit;

impl PostgresStore {
    /// Counts one account lookup, for all copies of Hook together. `None` when
    /// `per_minute` lookups already happened in the current minute.
    ///
    /// The one row is updated in one statement, so copies that count at the same
    /// moment wait for each other and none counts from an old value.
    ///
    /// # Errors
    ///
    /// Returns a PostgreSQL failure. The caller must then not look anything up:
    /// one app that goes past its limit at Accounts blocks every copy.
    pub async fn spend_lookup(&self, per_minute: u32) -> Result<Option<LookupPermit>, StoreError> {
        let limit = i32::try_from(per_minute).unwrap_or(i32::MAX);
        let counted = sqlx::query_scalar::<_, i32>(
            "UPDATE hook_private.accounts_lookup_budget
             SET used = CASE
                     WHEN window_started_at <= clock_timestamp() - INTERVAL '60 seconds' THEN 1
                     ELSE used + 1 END,
                 window_started_at = CASE
                     WHEN window_started_at <= clock_timestamp() - INTERVAL '60 seconds'
                     THEN clock_timestamp()
                     ELSE window_started_at END
             WHERE only_row
               AND (used < $1
                    OR window_started_at <= clock_timestamp() - INTERVAL '60 seconds')
             RETURNING used",
        )
        .bind(limit)
        .fetch_optional(&self.pool)
        .await?;
        Ok(counted.map(|_used| LookupPermit::counted()))
    }
}
