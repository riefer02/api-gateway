DROP TRIGGER approval_consumptions_append_only ON approval_consumptions;
DROP TRIGGER approval_decisions_append_only ON approval_decisions;
DROP TRIGGER approval_request_items_append_only ON approval_request_items;
DROP TRIGGER approval_requests_append_only ON approval_requests;
DROP TRIGGER action_intents_append_only ON action_intents;
DROP FUNCTION runtime_approval_append_only();

DROP TABLE approval_consumptions;
DROP TABLE approval_decisions;
DROP TABLE approval_request_items;
DROP TABLE approval_requests;
DROP TABLE action_intents;
