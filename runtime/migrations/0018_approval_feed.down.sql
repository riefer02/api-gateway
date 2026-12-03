DROP TRIGGER approval_feed_capture_event ON approval_events;
DROP TRIGGER approval_feed_capture_consumption ON approval_consumptions;
DROP TRIGGER approval_feed_capture_item_decision ON approval_item_decisions;
DROP TRIGGER approval_feed_capture_decision ON approval_decisions;
DROP TRIGGER approval_feed_capture_request ON approval_requests;
DROP FUNCTION runtime_capture_approval_feed();
DROP FUNCTION runtime_append_approval_feed(TEXT, JSONB);
DROP TABLE approval_feed;
