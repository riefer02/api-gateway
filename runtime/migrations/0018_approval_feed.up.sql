-- The transaction ID plus row ID is the export cursor. A reader only exposes
-- transactions below its snapshot's xmin, so a slow writer cannot commit
-- behind a cursor the consumer has already advanced past.
CREATE TABLE approval_feed (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    event_id TEXT NOT NULL UNIQUE,
    writer_xid xid8 NOT NULL DEFAULT pg_current_xact_id(),
    tenant_id TEXT NOT NULL,
    approval_id UUID NOT NULL REFERENCES approval_requests(id) ON DELETE CASCADE,
    job_id UUID NOT NULL,
    kind TEXT NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    detail JSONB NOT NULL
);
CREATE INDEX approval_feed_cursor_idx ON approval_feed (tenant_id, writer_xid, id);
CREATE INDEX approval_feed_request_idx ON approval_feed (approval_id);
CREATE TRIGGER approval_feed_append_only
    BEFORE UPDATE ON approval_feed
    FOR EACH ROW EXECUTE FUNCTION runtime_approval_append_only();

CREATE FUNCTION runtime_append_approval_feed(source_name TEXT, entry JSONB)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE
    request_id UUID;
    event_kind TEXT;
    source_id TEXT;
    event_time TIMESTAMPTZ;
    event_detail JSONB;
BEGIN
    source_id := CASE source_name
        WHEN 'approval_consumptions' THEN (entry->>'action_id') || ':' || (entry->>'attempt')
        ELSE entry->>'id'
    END;
    IF source_name = 'approval_requests' THEN
        request_id := (entry->>'id')::UUID;
        event_kind := 'requested';
        event_time := (entry->>'created_at')::TIMESTAMPTZ;
        event_detail := jsonb_build_object(
            'actor_sub', entry->'requested_by_sub', 'actor_iss', entry->'requested_by_iss',
            'request_hash', entry->'request_hash', 'manifest_hash', entry->'manifest_hash');
    ELSE
        request_id := (entry->>'approval_id')::UUID;
        CASE source_name
            WHEN 'approval_decisions' THEN
                event_kind := 'decided';
                event_time := (entry->>'decided_at')::TIMESTAMPTZ;
            WHEN 'approval_item_decisions' THEN
                event_kind := 'item_decided';
                event_time := (entry->>'decided_at')::TIMESTAMPTZ;
            WHEN 'approval_consumptions' THEN
                event_kind := 'consumed';
                event_time := (entry->>'consumed_at')::TIMESTAMPTZ;
            WHEN 'approval_events' THEN
                event_kind := entry->>'kind';
                event_time := (entry->>'happened_at')::TIMESTAMPTZ;
        END CASE;
        event_detail := jsonb_build_object(
            'action_id', entry->'action_id', 'attempt', entry->'attempt',
            'decision', entry->'decision', 'error_code', entry->'error_code',
            'actor_sub', COALESCE(entry->'approver_sub', entry->'actor_sub'),
            'actor_iss', COALESCE(entry->'approver_iss', entry->'actor_iss'),
            'hash', COALESCE(entry->'decision_hash', entry->'event_hash'));
    END IF;

    INSERT INTO approval_feed (event_id, tenant_id, approval_id, job_id, kind, occurred_at, detail)
    SELECT source_name || ':' || source_id, tenant_id, id, job_id, event_kind, event_time,
        jsonb_strip_nulls(event_detail)
    FROM approval_requests WHERE id = request_id;
END;
$$;

CREATE FUNCTION runtime_capture_approval_feed()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM runtime_append_approval_feed(TG_TABLE_NAME::TEXT, to_jsonb(NEW));
    RETURN NEW;
END;
$$;

CREATE TRIGGER approval_feed_capture_request AFTER INSERT ON approval_requests
    FOR EACH ROW EXECUTE FUNCTION runtime_capture_approval_feed();
CREATE TRIGGER approval_feed_capture_decision AFTER INSERT ON approval_decisions
    FOR EACH ROW EXECUTE FUNCTION runtime_capture_approval_feed();
CREATE TRIGGER approval_feed_capture_item_decision AFTER INSERT ON approval_item_decisions
    FOR EACH ROW EXECUTE FUNCTION runtime_capture_approval_feed();
CREATE TRIGGER approval_feed_capture_consumption AFTER INSERT ON approval_consumptions
    FOR EACH ROW EXECUTE FUNCTION runtime_capture_approval_feed();
CREATE TRIGGER approval_feed_capture_event AFTER INSERT ON approval_events
    FOR EACH ROW EXECUTE FUNCTION runtime_capture_approval_feed();

-- Capture retained records in chronological order for newly started consumers.
DO $$
BEGIN
    PERFORM runtime_append_approval_feed(source_name, entry)
    FROM (
        SELECT 'approval_requests' AS source_name, to_jsonb(r) AS entry,
            r.created_at AS occurred_at FROM approval_requests r
        UNION ALL
        SELECT 'approval_decisions', to_jsonb(d), d.decided_at FROM approval_decisions d
        UNION ALL
        SELECT 'approval_item_decisions', to_jsonb(d), d.decided_at FROM approval_item_decisions d
        UNION ALL
        SELECT 'approval_consumptions', to_jsonb(c), c.consumed_at FROM approval_consumptions c
        UNION ALL
        SELECT 'approval_events', to_jsonb(e), e.happened_at FROM approval_events e
    ) AS retained
    ORDER BY occurred_at, source_name;
END;
$$;
