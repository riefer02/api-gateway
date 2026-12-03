-- Corrected sequences are anchored in the existing admin audit chain.
CREATE UNIQUE INDEX ledger_correction_id_idx ON audit_events (subject)
    WHERE action = 'ledger.correct';
CREATE UNIQUE INDEX ledger_correction_target_idx ON audit_events ((detail->>'target_hash'))
    WHERE action = 'ledger.correct';
