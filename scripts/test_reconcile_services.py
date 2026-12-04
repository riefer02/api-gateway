import unittest

from reconcile_services import postgres_environment, reconcile, timestamp
from score_runtime_quality import observations


class ReconciliationTest(unittest.TestCase):
    def test_response_job_id_joins_without_a_parent_claim_and_replays_are_expected(self):
        start = timestamp("2026-01-03T00:00:00Z")
        end = timestamp("2026-01-04T00:00:00Z")
        row = {"tenant_id": "test", "timestamp": start.isoformat()}
        original = {**row, "runtime_job_id": "job", "request_id": "first", "created": True}
        replay = {**original, "request_id": "second", "created": False}
        job = {**row, "request_id": None, "job_id": "job", "state": "succeeded"}
        report = reconcile([original, replay], [job], start, end, start, start, {})
        self.assertEqual(report["matched_job_states"], {"succeeded": 1})
        self.assertEqual(report["counts"], {"unexplained": 0, "idempotent_replay": 1})
        missing = reconcile([replay], [job], start, end, start, start, {})
        self.assertEqual(missing["counts"], {"unexplained": 1, "idempotent_replay": 1})

    def test_connection_keeps_tls_and_decodes_credentials(self):
        result = postgres_environment("postgresql://report:p%2Bass@db.example:5433/audit?sslmode=verify-full")
        self.assertEqual(result, {
            "PGHOST": "db.example", "PGPORT": "5433", "PGUSER": "report",
            "PGPASSWORD": "p+ass", "PGDATABASE": "audit", "PGSSLMODE": "verify-full",
        })

    def test_healthy_missing_expired_disposed_and_cross_window(self):
        def record(request, date, tenant="tenant-a"):
            return {"request_id": request, "tenant_id": tenant, "timestamp": date + "T00:00:00Z"}

        admissions = [
            record("healthy", "2026-01-03"),
            record("missing", "2026-01-03"),
            record("refund", "2026-01-03"),
            record("boundary", "2026-01-03"),
            record("scope", "2026-01-03", "different-tenant"),
        ]
        jobs = [
            record("healthy", "2026-01-03"),
            record("aged", "2026-01-02"),
            record("boundary", "2026-01-05"),
            record("scope", "2026-01-03"),
            record("unbillable", "2026-01-03"),
        ]
        result = reconcile(
            admissions, jobs, timestamp("2026-01-01T00:00:00Z"), timestamp("2026-01-05T00:00:00Z"),
            timestamp("2026-01-03T00:00:00Z"), timestamp("2026-01-01T00:00:00Z"),
            {("tenant-a", "refund"): "refunded", ("tenant-a", "unbillable"): "not_billable"},
        )
        self.assertEqual(result["matched"], 1)
        self.assertEqual(result["matched_job_states"], {"unknown": 1})
        self.assertEqual(result["counts"], {
            "unexplained": 3, "aged_out": 1, "refunded": 1, "not_billable": 1,
            "different_billing_window": 1,
        })
        self.assertIn("missing", [r["request_id"] for r in result["admissions_without_job_in_window"]])
        self.assertIn("aged", [r["request_id"] for r in result["jobs_without_admission_in_window"]])

    def test_duplicate_request_ids_stay_unexplained(self):
        row = {"tenant_id": "test", "request_id": "reused", "timestamp": "2026-01-03T00:00:00Z"}
        start = timestamp("2026-01-03T00:00:00Z")
        result = reconcile([row, row], [row], start, timestamp("2026-01-04T00:00:00Z"), start, start, {})
        self.assertEqual(result["matched"], 0)
        self.assertEqual(result["counts"]["unexplained"], 3)

    def test_quality_collection_requires_the_bound_job_in_the_same_tenant(self):
        artifacts = [{"tenant_id": "test", "job_id": "job", "artifact_id": "artifact", "evidence_refs": ["17"]}]
        job = {"tenant_id": "test", "job_id": "job", "outcome": "list: 3 items across 2 page(s)"}
        self.assertEqual(list(observations(artifacts, [job])), [{
            "artifact_id": "artifact", "output": {"summary": job["outcome"]}, "evidence_refs": ["17"],
        }])
        with self.assertRaises(ValueError):
            list(observations(artifacts, [{**job, "tenant_id": "different"}]))


if __name__ == "__main__":
    unittest.main()
