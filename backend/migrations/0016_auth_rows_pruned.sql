-- The control plane now deletes rows that can no longer matter (gateway::auth::prune), which
-- replaces the two shortcuts in 0014. These keep those deletes from reading the whole table.
CREATE INDEX refresh_token_families_updated_at ON refresh_token_families (updated_at);
CREATE INDEX revoked_tokens_revoked_at ON revoked_tokens (revoked_at);
