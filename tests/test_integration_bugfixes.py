import json
import pytest
from pathlib import Path
from secops_core.detectors.cloudtrail_rules import CloudTrailRuleEngine, Severity, RuleViolation
from secops_core.pipeline import DetectionResult, HybridSecOpsPipeline
from secops_core.db import SecOpsRepository
from secops_core.lgms import CanonicalLog, UserIdentity
from dashboard.app import prepare_detector_df


def test_contract_pipeline_to_db_record():
    """Valida o alinhamento de contrato entre DetectionResult.to_db_record() e SecOpsRepository."""
    violation = RuleViolation(
        rule_code="RULE_ROOT_ACTIVITY",
        name="Atividade Root",
        severity=Severity.CRITICAL,
        technical_reason="Acesso Root",
    )
    result = DetectionResult(
        event_id="evt-contract-01",
        timestamp="2026-11-29T20:00:00Z",
        event_source="s3.amazonaws.com",
        event_name="PutBucketPolicy",
        is_anomaly=True,
        severity=Severity.CRITICAL,
        triggered_detectors=["ISOLATION_FOREST", "CLOUDTRAIL_RULES"],
        rule_violations=[violation],
        zscore_anomaly=False,
        zscore_value=0.5,
        isolation_forest_anomaly=True,
        isolation_forest_score=-0.42,
        technical_justification="Score anômalo no Isolation Forest",
        raw_event={"source_ip": "192.168.1.10", "aws_region": "us-east-1"},
    )
    db_record = result.to_db_record()

    # Chaves esperadas pelo SecOpsRepository.bulk_insert
    assert db_record["final_severity"] == "CRITICAL"
    assert db_record["is_zscore_anomaly"] is False
    assert db_record["is_iforest_anomaly"] is True
    assert db_record["iforest_score"] == -0.42
    assert isinstance(db_record["cloudtrail_rules_triggered"], list)
    assert len(db_record["cloudtrail_rules_triggered"]) == 1
    assert db_record["cloudtrail_rules_triggered"][0]["rule_code"] == "RULE_ROOT_ACTIVITY"


def test_pipeline_reads_iforest_score_key():
    """Valida que HybridSecOpsPipeline captura a chave iforest_score do modelo."""
    events = [
        {
            "event_id": "evt-if-01",
            "timestamp": "2026-11-29T20:00:00Z",
            "event_source": "s3.amazonaws.com",
            "event_name": "GetObject",
            "user_identity": {"arn": "arn:aws:iam::123:user/test"},
            "source_ip": "10.0.0.5",
            "aws_region": "us-east-1",
            "status": "Success",
            "request_count": 1,
            "bytes_transferred": 100,
        }
    ]
    mock_zscore = lambda evs: [{"zscore_anomaly": False, "zscore_value": 0.1}]
    mock_iforest = lambda evs: [{"is_iforest_anomaly": True, "iforest_score": -0.65}]

    pipeline = HybridSecOpsPipeline(
        db_path=":memory:",
        zscore_runner=mock_zscore,
        iforest_runner=mock_iforest,
    )
    results = pipeline.run_events(events, persist=False)
    assert len(results) == 1
    assert results[0].isolation_forest_score == -0.65
    assert results[0].isolation_forest_anomaly is True


def test_bulk_insert_safe_against_none_float(tmp_path: Path):
    """Valida que bulk_insert não lança TypeError quando zscore_value ou iforest_score são None."""
    db_file = tmp_path / "test_none_scores.db"
    repo = SecOpsRepository(db_path=str(db_file))

    records = [
        {
            "event_id": "evt-none-01",
            "timestamp": "2026-11-29T20:00:00Z",
            "source_ip": "10.0.0.1",
            "user_identity": {"arn": "arn:aws:iam::123:user/test"},
            "event_name": "DescribeInstances",
            "event_source": "ec2.amazonaws.com",
            "aws_region": "us-east-1",
            "raw_normalized_json": "{}",
            "zscore_value": None,
            "is_zscore_anomaly": False,
            "iforest_score": None,
            "is_iforest_anomaly": False,
            "cloudtrail_rules_triggered": [],
            "final_severity": "LOW",
            "is_anomaly": False,
        }
    ]
    inserted = repo.bulk_insert(records)
    assert inserted == 1

    alert = repo.get_alert_by_id("evt-none-01")
    assert alert is not None
    assert alert["zscore_value"] == 0.0
    assert alert["iforest_score"] == 0.0


def test_lgms_preserves_cloudtrail_fields():
    """Valida preservação de user_identity.type, request_parameters e response_elements no LGMS."""
    raw = {
        "timestamp": "2026-11-29T20:00:00Z",
        "event_id": "evt-lgms-ct-01",
        "event_name": "PutBucketPolicy",
        "event_source": "s3.amazonaws.com",
        "user_identity": {
            "type": "Root",
            "arn": "arn:aws:iam::123456789012:root",
            "userName": "root",
        },
        "source_ip": "1.2.3.4",
        "aws_region": "us-east-1",
        "status": "Success",
        "request_count": 1,
        "bytes_transferred": 500,
        "request_parameters": {
            "bucketName": "financeiro-prod",
            "bucketPolicy": {"Principal": "*"},
        },
        "response_elements": {"Status": "OK"},
        "extra_custom_field": "preserved",
    }
    canonical = CanonicalLog(**raw)
    dumped = canonical.model_dump(mode="json")

    assert canonical.user_identity.type == "Root"
    assert dumped["user_identity"]["type"] == "Root"
    assert dumped["request_parameters"]["bucketName"] == "financeiro-prod"
    assert dumped["request_parameters"]["bucketPolicy"]["Principal"] == "*"
    assert dumped["response_elements"] == {"Status": "OK"}
    assert dumped.get("extra_custom_field") == "preserved"


def test_cloudtrail_rules_dict_bucket_policy():
    """Valida que rule_sensitive_s3_public_access detecta bucketPolicy quando ela vem como dict."""
    engine = CloudTrailRuleEngine()
    event = {
        "eventSource": "s3.amazonaws.com",
        "eventName": "PutBucketPolicy",
        "requestParameters": {
            "bucketName": "dados-confidenciais",
            "bucketPolicy": {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                    }
                ],
            },
        },
    }
    violations = engine.evaluate(event)
    assert len(violations) == 1
    assert violations[0].rule_code == "RULE_SENSITIVE_S3_PUBLIC_ACCESS"
    assert violations[0].severity == Severity.CRITICAL


def test_cloudtrail_rules_null_public_access_block():
    """Valida que PutBucketPublicAccessBlock não quebra quando PublicAccessBlockConfiguration é None."""
    engine = CloudTrailRuleEngine()
    event = {
        "eventSource": "s3.amazonaws.com",
        "eventName": "PutBucketPublicAccessBlock",
        "requestParameters": {
            "bucketName": "meu-bucket",
            "PublicAccessBlockConfiguration": None,
        },
    }
    # Não deve levantar AttributeError
    violations = engine.evaluate(event)
    assert isinstance(violations, list)


def test_cloudtrail_rules_string_user_identity():
    """Valida que regras tratam user_identity como string sem levantar AttributeError."""
    engine = CloudTrailRuleEngine()

    # 1. Root como string JSON
    root_json_event = {
        "eventSource": "ec2.amazonaws.com",
        "eventName": "RunInstances",
        "user_identity": json.dumps({"type": "Root", "arn": "arn:aws:iam::123:root"}),
        "source_ip": "10.0.0.1",
    }
    v1 = engine.evaluate(root_json_event)
    assert len(v1) == 1
    assert v1[0].rule_code == "RULE_ROOT_ACTIVITY"

    # 2. Root como string simples de ARN
    root_str_event = {
        "eventSource": "ec2.amazonaws.com",
        "eventName": "RunInstances",
        "user_identity": "arn:aws:iam::123:root",
        "source_ip": "10.0.0.1",
    }
    v2 = engine.evaluate(root_str_event)
    assert len(v2) == 1
    assert v2[0].rule_code == "RULE_ROOT_ACTIVITY"

    # 3. Brute force console com string user_identity
    bf_event = {
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "responseElements": {"ConsoleLogin": "Failure"},
        "user_identity": "arn:aws:iam::123:user/admin",
        "source_ip": "192.168.1.50",
    }
    v3 = engine.evaluate(bf_event, context={"failed_console_logins_window": 6})
    assert len(v3) == 1
    assert v3[0].rule_code == "RULE_BRUTE_FORCE_CONSOLE"
    assert "arn:aws:iam::123:user/admin" in v3[0].technical_reason

    # 4. Unauthorized API burst com string user_identity
    unauth_event = {
        "eventSource": "iam.amazonaws.com",
        "eventName": "ListUsers",
        "errorCode": "AccessDenied",
        "user_identity": "arn:aws:iam::123:user/attacker",
    }
    v4 = engine.evaluate(unauth_event, context={"access_denied_count_window": 15})
    assert len(v4) == 1
    assert v4[0].rule_code == "RULE_UNAUTHORIZED_API_BURST"
    assert "arn:aws:iam::123:user/attacker" in v4[0].technical_reason


def test_dashboard_prepare_detector_df_avoids_doubled_counts():
    """Valida que prepare_detector_df não duplica contagens ao ler aliases de /stats."""
    stats_with_aliases = {
        "by_detector": {
            "statistical": 12,
            "zscore": 12,
            "ml": 7,
            "iforest": 7,
            "rule": 4,
            "cloudtrail_rules": 4,
            "hybrid": 3,
        }
    }
    df = prepare_detector_df(stats=stats_with_aliases, logs=None)
    result = dict(zip(df["detector"], df["count"]))

    assert result["Z-Score"] == 12  # Não 24
    assert result["Isolation Forest"] == 7  # Não 14
    assert result["CloudTrail Rules"] == 4  # Não 8


def test_dashboard_prepare_detector_df_prioritizes_stats_over_logs():
    """Valida que totais de /stats têm prioridade sobre contagem de amostra de logs paginados."""
    stats_with_totals = {
        "by_detector": {
            "zscore": 50,
            "iforest": 20,
            "cloudtrail_rules": 10,
        }
    }
    sample_logs = [
        {"is_zscore_anomaly": True, "is_iforest_anomaly": False, "cloudtrail_rules_triggered": []}
    ]
    df = prepare_detector_df(stats=stats_with_totals, logs=sample_logs)
    result = dict(zip(df["detector"], df["count"]))

    # Deve usar os totais consolidados de /stats, não apenas o 1 log da amostra
    assert result["Z-Score"] == 50
    assert result["Isolation Forest"] == 20
    assert result["CloudTrail Rules"] == 10
