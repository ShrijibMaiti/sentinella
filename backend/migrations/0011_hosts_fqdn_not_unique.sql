-- A host can come back with a new ID (e.g. re-provisioned), so the same
-- fqdn may legitimately appear on more than one row over time.
ALTER TABLE hosts DROP CONSTRAINT hosts_fqdn_key;
