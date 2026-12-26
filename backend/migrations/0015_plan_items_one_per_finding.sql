-- One plan item per finding. Two reports of a finding at the same moment could each add one, so
-- keep the one furthest along before making it a rule.
DELETE FROM plan_items p
USING (
    SELECT id, row_number() OVER (
        PARTITION BY finding_id
        ORDER BY status = 'done' DESC, status = 'in_progress' DESC, owner IS NOT NULL DESC, id
    ) AS n
    FROM plan_items
) ranked
WHERE p.id = ranked.id AND ranked.n > 1;

CREATE UNIQUE INDEX uq_plan_items_finding ON plan_items(finding_id);
