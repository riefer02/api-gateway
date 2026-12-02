-- Empty rewrite/exchange-scope values are the same policy as NULL, but the new
-- length checks reject empty strings on any update of a legacy row. Normalize
-- them once so a routine update cannot fail on an otherwise valid route or
-- upstream. The route trigger bumps the table version, so replicas reload.

UPDATE routes
SET rewrite_prefix = NULL
WHERE rewrite_prefix = '';

UPDATE upstreams
SET exchange_scope = NULL
WHERE exchange_scope = '';
