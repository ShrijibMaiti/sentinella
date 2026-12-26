-- Why the risk scorer gave a finding its level, shown with the finding. Findings scored before
-- this column existed get it the next time an agent reports them, or from the backfill binary.
ALTER TABLE findings ADD COLUMN risk_rationale TEXT;
