-- Opaque connector progress. It is internal, bounded, and written only under
-- the worker's lease so a stale worker cannot overwrite a newer checkpoint.
ALTER TABLE jobs
    ADD COLUMN checkpoint JSONB CHECK (
        checkpoint IS NULL OR octet_length(checkpoint::text) <= 65536
    );
