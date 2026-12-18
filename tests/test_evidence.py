"""The evidence store keeps exploit material out of room messages."""
import pytest

from redblue import evidence


def test_redact_strips_sensitive_keys_at_any_depth():
    body = {"target": "http://127.0.0.1:5050",
            "findings": [{"id": "F-1", "vuln_type": "sqli", "endpoint": "/search",
                          "payload": "x%' OR '1'='1' --", "evidence": "rows leaked", "repro": "curl ...",
                          "nonce": "abc"}],
            "detections": [{"finding_id": "F-1", "detected": True, "sample": "GET /search?q=' -> 500"}],
            "failed": [{"finding": {"id": "F-2", "payload": "<svg onload=1>"}, "bypass_payload": "<svg onload=1>"}]}
    out = evidence.redact(body)
    assert out["findings"] == [{"id": "F-1", "vuln_type": "sqli", "endpoint": "/search"}]
    assert out["detections"] == [{"finding_id": "F-1", "detected": True}]
    assert out["failed"] == [{"finding": {"id": "F-2"}}]
    assert body["findings"][0]["payload"]  # the original is untouched


def test_save_and_load_roundtrip(tmp_path):
    evidence.save("case-abc123", "findings", [{"id": "F-1", "payload": "p"}], tmp_path)
    assert evidence.load("case-abc123", "findings", work_dir=tmp_path) == [{"id": "F-1", "payload": "p"}]
    assert evidence.load("case-abc123", "missing", default=[], work_dir=tmp_path) == []


@pytest.mark.parametrize("case_id", ["../etc", "case/x", "a b"])
def test_case_ids_cannot_escape_the_store(case_id, tmp_path):
    with pytest.raises(ValueError):
        evidence.save(case_id, "findings", [], tmp_path)
