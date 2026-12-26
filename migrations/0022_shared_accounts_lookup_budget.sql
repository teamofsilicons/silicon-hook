-- One count of account lookups for every copy of Hook. Silicon Accounts limits
-- lookups per app, so a count in each copy's memory would add up past that
-- limit as soon as several copies run.
--
-- The table holds exactly one row. Each lookup updates it once, atomically
-- (src/infrastructure/postgres/lookup_budget.rs).
CREATE TABLE hook_private.accounts_lookup_budget (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    window_started_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    used integer NOT NULL DEFAULT 0 CHECK (used >= 0)
);

INSERT INTO hook_private.accounts_lookup_budget DEFAULT VALUES;

REVOKE ALL ON TABLE hook_private.accounts_lookup_budget FROM PUBLIC;
