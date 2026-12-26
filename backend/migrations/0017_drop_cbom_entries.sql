-- The CBOM is a view over findings, rebuilt in milliseconds by
-- shared/types/src/cbom.rs::generate(). A stored copy only drifts out of date, so there's
-- nothing here to migrate forward -- just drop it.
DROP TABLE IF EXISTS cbom_entries;
