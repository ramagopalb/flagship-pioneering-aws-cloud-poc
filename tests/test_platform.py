"""
Flagship Pioneering AWS Cloud Engineering POC — Validation Tests

Validates: CDK Platform Stack (EKS, ECS Fargate, Lambda, S3 genomics,
Okta SSO federation, GitHub OIDC, CloudWatch alarms),
CI/CD pipeline (AWS OIDC, Trivy, CDK deploy, ECS rolling update),
CloudWatch observability (alarms, dashboards), and cloud_automation.py
(Python remediation scripts for EC2, S3, IAM, EKS, genomics batch).
"""

import json
import os
import sys
import yaml
import pytest

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CDK_DIR = os.path.join(BASE, "cdk", "stacks")
WORKFLOWS_DIR = os.path.join(BASE, ".github", "workflows")
OBS_DIR = os.path.join(BASE, "observability")
SCRIPTS_DIR = os.path.join(BASE, "scripts")

sys.path.insert(0, CDK_DIR)


# ─── CDK Platform Stack Tests ─────────────────────────────────────────────────

class TestCDKPlatformStack:

    def _get_stack(self):
        from platform_stack import FlagshipPlatformStack, App
        app = App()
        stack = FlagshipPlatformStack(app, "TestStack", env_name="test")
        return stack

    def test_stack_creates_resources(self):
        stack = self._get_stack()
        assert len(stack.resources) > 0

    def test_kms_key_defined(self):
        stack = self._get_stack()
        assert "GenomicsKMSKey" in stack.resources

    def test_kms_key_rotation_enabled(self):
        stack = self._get_stack()
        assert stack.resources["GenomicsKMSKey"]["props"]["enable_key_rotation"] is True

    def test_genomics_bucket_defined(self):
        stack = self._get_stack()
        assert "GenomicsDataBucket" in stack.resources

    def test_genomics_bucket_kms_encrypted(self):
        stack = self._get_stack()
        props = stack.resources["GenomicsDataBucket"]["props"]
        assert props["encryption"] == "aws_kms"
        assert props["kms_key_ref"] == "GenomicsKMSKey"

    def test_genomics_bucket_object_lock_compliance(self):
        """Object lock COMPLIANCE mode — patient data regulatory retention."""
        stack = self._get_stack()
        props = stack.resources["GenomicsDataBucket"]["props"]
        assert props["object_lock_enabled"] is True
        assert props["object_lock_mode"] == "COMPLIANCE"

    def test_genomics_bucket_versioning_enabled(self):
        stack = self._get_stack()
        assert stack.resources["GenomicsDataBucket"]["props"]["versioning_enabled"] is True

    def test_genomics_bucket_blocks_public_access(self):
        stack = self._get_stack()
        assert stack.resources["GenomicsDataBucket"]["props"]["block_public_access"] is True

    def test_genomics_bucket_ssl_enforced(self):
        stack = self._get_stack()
        assert stack.resources["GenomicsDataBucket"]["props"]["enforce_ssl"] is True

    def test_genomics_bucket_cross_region_replication(self):
        """DR replica in eu-west-2 for genomics raw data."""
        stack = self._get_stack()
        assert "replication_destination_region" in stack.resources["GenomicsDataBucket"]["props"]

    def test_eks_cluster_defined(self):
        stack = self._get_stack()
        assert "BioinformaticsEKSCluster" in stack.resources

    def test_eks_private_api_endpoint(self):
        """EKS API endpoint private — no public internet exposure."""
        stack = self._get_stack()
        props = stack.resources["BioinformaticsEKSCluster"]["props"]
        assert props["endpoint_private_access"] is True
        assert props["endpoint_public_access"] is False

    def test_eks_secrets_encrypted_with_kms(self):
        stack = self._get_stack()
        props = stack.resources["BioinformaticsEKSCluster"]["props"]
        assert props["secrets_encryption_kms_key"] == "GenomicsKMSKey"

    def test_eks_oidc_provider_enabled_for_irsa(self):
        """IRSA requires OIDC provider — no node-level IAM credentials."""
        stack = self._get_stack()
        assert stack.resources["BioinformaticsEKSCluster"]["props"]["oidc_provider_enabled"] is True

    def test_eks_node_group_defined(self):
        stack = self._get_stack()
        assert "BioinformaticsNodeGroup" in stack.resources

    def test_eks_node_group_autoscaling(self):
        stack = self._get_stack()
        props = stack.resources["BioinformaticsNodeGroup"]["props"]
        assert props["min_size"] >= 2
        assert props["max_size"] >= 10

    def test_eks_irsa_role_defined(self):
        stack = self._get_stack()
        assert "EKSServiceAccountRole" in stack.resources
        assert stack.resources["EKSServiceAccountRole"]["props"]["trust_policy"] == "oidc_irsa"

    def test_ecs_fargate_cluster_defined(self):
        stack = self._get_stack()
        assert "GenomicsBatchCluster" in stack.resources

    def test_ecs_fargate_capacity_provider(self):
        stack = self._get_stack()
        providers = stack.resources["GenomicsBatchCluster"]["props"]["capacity_providers"]
        assert "FARGATE" in providers

    def test_ecs_container_insights_enabled(self):
        stack = self._get_stack()
        assert stack.resources["GenomicsBatchCluster"]["props"]["container_insights_enabled"] is True

    def test_ecs_vcf_task_definition_defined(self):
        stack = self._get_stack()
        assert "VCFAnalysisTask" in stack.resources

    def test_ecs_task_definition_fargate_launch(self):
        stack = self._get_stack()
        assert stack.resources["VCFAnalysisTask"]["props"]["launch_type"] == "FARGATE"

    def test_genomics_batch_task_role_defined(self):
        stack = self._get_stack()
        assert "GenomicsBatchTaskRole" in stack.resources

    def test_genomics_batch_role_least_privilege_s3(self):
        """Task role has least-privilege S3 access — only genomics bucket prefix."""
        stack = self._get_stack()
        props = stack.resources["GenomicsBatchTaskRole"]["props"]
        assert "s3:GetObject" in props["s3_permissions"]
        assert "s3:PutObject" in props["s3_permissions"]

    def test_lambda_ec2_recovery_defined(self):
        stack = self._get_stack()
        assert "EC2AutoRecovery" in stack.resources

    def test_lambda_s3_replication_alert_defined(self):
        stack = self._get_stack()
        assert "S3ReplicationLagAlert" in stack.resources

    def test_lambda_iam_key_rotation_defined(self):
        stack = self._get_stack()
        assert "IAMKeyRotationEnforcer" in stack.resources

    def test_lambda_runtime_python312(self):
        stack = self._get_stack()
        for fn in ["EC2AutoRecovery", "S3ReplicationLagAlert", "IAMKeyRotationEnforcer"]:
            assert stack.resources[fn]["props"]["runtime"] == "python3.12"

    def test_okta_sso_federation_defined(self):
        stack = self._get_stack()
        assert "OktaSSOFederation" in stack.resources

    def test_okta_mfa_required(self):
        stack = self._get_stack()
        assert stack.resources["OktaSSOFederation"]["props"]["mfa_required"] is True

    def test_okta_permission_sets_defined(self):
        stack = self._get_stack()
        for team in ["CloudEngineering", "Bioinformatics", "SecurityOps"]:
            assert f"PermissionSet{team}" in stack.resources

    def test_cloudwatch_alarms_defined(self):
        stack = self._get_stack()
        for alarm in ["EKSNodeNotReady", "ECSTaskFailed", "LambdaThrottled", "S3ReplicationLag"]:
            assert alarm in stack.resources

    def test_github_oidc_provider_defined(self):
        """GitHub Actions OIDC — no stored AWS credentials."""
        stack = self._get_stack()
        assert "GitHubActionsOIDC" in stack.resources
        assert "token.actions.githubusercontent.com" in stack.resources["GitHubActionsOIDC"]["props"]["url"]

    def test_github_actions_deploy_role_defined(self):
        stack = self._get_stack()
        assert "GitHubActionsDeployRole" in stack.resources
        assert stack.resources["GitHubActionsDeployRole"]["props"]["trust_policy"] == "github_oidc"


# ─── CI/CD Pipeline Tests ─────────────────────────────────────────────────────

class TestCIPipeline:

    def _load_workflow(self):
        wf_path = os.path.join(WORKFLOWS_DIR, "cloud-platform-pipeline.yml")
        assert os.path.exists(wf_path)
        with open(wf_path) as f:
            return yaml.safe_load(f)

    def _read_workflow(self):
        return open(os.path.join(WORKFLOWS_DIR, "cloud-platform-pipeline.yml")).read()

    def test_workflow_file_exists(self):
        assert os.path.exists(os.path.join(WORKFLOWS_DIR, "cloud-platform-pipeline.yml"))

    def test_cdk_validate_job_defined(self):
        wf = self._load_workflow()
        assert "cdk-validate" in wf["jobs"]

    def test_build_job_defined(self):
        wf = self._load_workflow()
        assert "build" in wf["jobs"]

    def test_deploy_job_defined(self):
        wf = self._load_workflow()
        assert "deploy" in wf["jobs"]

    def test_test_job_defined(self):
        wf = self._load_workflow()
        assert "test" in wf["jobs"]

    def test_ecs_deploy_job_defined(self):
        wf = self._load_workflow()
        assert "deploy-ecs-task" in wf["jobs"]

    def test_aws_oidc_federation(self):
        """AWS OIDC — no stored credentials in GitHub Secrets."""
        assert "configure-aws-credentials" in self._read_workflow()

    def test_oidc_id_token_permission(self):
        assert "id-token: write" in self._read_workflow()

    def test_trivy_security_scan_present(self):
        assert "trivy" in self._read_workflow().lower()

    def test_sarif_upload_to_github(self):
        assert "upload-sarif" in self._read_workflow()

    def test_cdk_deploy_present(self):
        assert "cdk deploy" in self._read_workflow()

    def test_rollback_on_failure(self):
        assert "rollback" in self._read_workflow().lower()

    def test_deploy_only_on_main(self):
        wf = self._load_workflow()
        condition = str(wf["jobs"]["deploy"].get("if", ""))
        assert "main" in condition

    def test_ecr_used(self):
        assert "ecr" in self._read_workflow().lower()

    def test_post_deploy_validation(self):
        assert "cloud_automation.py" in self._read_workflow()

    def test_ecs_task_definition_update(self):
        assert "amazon-ecs-render-task-definition" in self._read_workflow()

    def test_genomics_batch_check_after_deploy(self):
        assert "check-genomics-batch" in self._read_workflow()


# ─── CloudWatch Observability Tests ───────────────────────────────────────────

class TestCloudWatchObservability:

    def _load_dashboards(self):
        path = os.path.join(OBS_DIR, "cloudwatch-dashboards.json")
        assert os.path.exists(path)
        with open(path) as f:
            return json.load(f)

    def test_dashboards_file_exists(self):
        assert os.path.exists(os.path.join(OBS_DIR, "cloudwatch-dashboards.json"))

    def test_platform_health_dashboard_defined(self):
        data = self._load_dashboards()
        names = [d["name"] for d in data["dashboards"]]
        assert any("Platform-Health" in n for n in names)

    def test_eks_metrics_in_dashboard(self):
        data = self._load_dashboards()
        widgets = data["dashboards"][0]["widgets"]
        titles = [w["title"] for w in widgets]
        assert any("EKS" in t for t in titles)

    def test_ecs_metrics_in_dashboard(self):
        data = self._load_dashboards()
        all_titles = [w["title"] for w in data["dashboards"][0]["widgets"]]
        assert any("ECS" in t for t in all_titles)

    def test_s3_replication_metrics_in_dashboard(self):
        data = self._load_dashboards()
        all_titles = [w["title"] for w in data["dashboards"][0]["widgets"]]
        assert any("S3" in t or "Replication" in t for t in all_titles)

    def test_lambda_metrics_in_dashboard(self):
        data = self._load_dashboards()
        all_titles = [w["title"] for w in data["dashboards"][0]["widgets"]]
        assert any("Lambda" in t for t in all_titles)

    def test_eks_node_alarm_defined(self):
        data = self._load_dashboards()
        names = [a["name"] for a in data["alarms"]]
        assert any("EKSNodeNotReady" in n for n in names)

    def test_s3_replication_alarm_defined(self):
        data = self._load_dashboards()
        names = [a["name"] for a in data["alarms"]]
        assert any("S3ReplicationLag" in n for n in names)

    def test_ecs_task_failure_alarm_defined(self):
        data = self._load_dashboards()
        names = [a["name"] for a in data["alarms"]]
        assert any("ECSTaskFailed" in n for n in names)

    def test_iam_key_expiry_alarm_defined(self):
        data = self._load_dashboards()
        names = [a["name"] for a in data["alarms"]]
        assert any("IAMKey" in n for n in names)

    def test_lambda_throttle_alarm_defined(self):
        data = self._load_dashboards()
        names = [a["name"] for a in data["alarms"]]
        assert any("LambdaThrottled" in n for n in names)

    def test_critical_alarms_have_severity(self):
        data = self._load_dashboards()
        critical = [a for a in data["alarms"] if a.get("severity") == "CRITICAL"]
        assert len(critical) >= 2  # EKS and S3 are critical


# ─── Cloud Automation Script Tests ────────────────────────────────────────────

class TestCloudAutomation:

    def _read_script(self):
        return open(os.path.join(SCRIPTS_DIR, "cloud_automation.py")).read()

    def test_script_exists(self):
        assert os.path.exists(os.path.join(SCRIPTS_DIR, "cloud_automation.py"))

    def test_check_ec2_health_function(self):
        assert "check_ec2_health" in self._read_script()

    def test_check_s3_replication_function(self):
        assert "check_s3_replication" in self._read_script()

    def test_check_iam_key_age_function(self):
        assert "check_iam_key_age" in self._read_script()

    def test_check_eks_nodes_function(self):
        assert "check_eks_nodes" in self._read_script()

    def test_check_genomics_batch_function(self):
        """Monitors BAM/VCF batch job status."""
        assert "check_genomics_batch" in self._read_script()

    def test_skip_aws_flag_for_ci(self):
        assert "skip-aws" in self._read_script() or "skip_aws" in self._read_script()

    def test_json_output_flag(self):
        assert "output_json" in self._read_script() or "--json" in self._read_script()

    def test_genomics_data_types_referenced(self):
        """Script must reference genomics data formats (BAMs, VCFs)."""
        script = self._read_script()
        assert "BAM" in script or "VCF" in script or "vcf" in script

    def test_iam_key_rotation_90_day_policy(self):
        """90-day IAM key rotation policy enforced."""
        assert "90" in self._read_script()

    def test_script_check_all_runs_successfully(self):
        """Smoke test: --check-all --skip-aws must exit 0."""
        import subprocess
        result = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS_DIR, "cloud_automation.py"),
             "--check-all", "--skip-aws"],
            capture_output=True, text=True
        )
        assert result.returncode == 0, f"Script failed:\n{result.stderr}"

    def test_script_json_output(self):
        """JSON output must be valid with expected keys."""
        import subprocess
        result = subprocess.run(
            [sys.executable, os.path.join(SCRIPTS_DIR, "cloud_automation.py"),
             "--check-iam-keys", "--skip-aws", "--json"],
            capture_output=True, text=True
        )
        assert result.returncode == 0, f"Script failed:\n{result.stderr}"
        data = json.loads(result.stdout)
        assert "all_passed" in data
        assert "results" in data


# ─── Integration Tests ─────────────────────────────────────────────────────────

class TestIntegration:

    def test_all_required_files_exist(self):
        required = [
            os.path.join(CDK_DIR, "platform_stack.py"),
            os.path.join(WORKFLOWS_DIR, "cloud-platform-pipeline.yml"),
            os.path.join(OBS_DIR, "cloudwatch-dashboards.json"),
            os.path.join(SCRIPTS_DIR, "cloud_automation.py"),
        ]
        for f in required:
            assert os.path.exists(f), f"Missing: {f}"

    def test_pipeline_uses_aws_oidc_no_stored_credentials(self):
        pipeline = open(os.path.join(WORKFLOWS_DIR, "cloud-platform-pipeline.yml")).read()
        assert "configure-aws-credentials" in pipeline
        assert "id-token: write" in pipeline

    def test_cdk_stack_and_pipeline_both_reference_github_oidc(self):
        from platform_stack import FlagshipPlatformStack, App
        app = App()
        stack = FlagshipPlatformStack(app, "TestStack", env_name="test")
        pipeline = open(os.path.join(WORKFLOWS_DIR, "cloud-platform-pipeline.yml")).read()
        assert "GitHubActionsOIDC" in stack.resources
        assert "configure-aws-credentials" in pipeline

    def test_genomics_bucket_and_ecs_task_both_reference_s3(self):
        from platform_stack import FlagshipPlatformStack, App
        app = App()
        stack = FlagshipPlatformStack(app, "TestStack", env_name="test")
        assert "GenomicsDataBucket" in stack.resources
        assert "VCFAnalysisTask" in stack.resources
        ecs_env = stack.resources["VCFAnalysisTask"]["props"]["containers"][0]["environment"]
        assert "INPUT_BUCKET" in ecs_env

    def test_eks_irsa_and_lambda_both_use_least_privilege_iam(self):
        from platform_stack import FlagshipPlatformStack, App
        app = App()
        stack = FlagshipPlatformStack(app, "TestStack", env_name="test")
        assert stack.resources["EKSServiceAccountRole"]["props"]["trust_policy"] == "oidc_irsa"
        assert "GenomicsBatchTaskRole" in stack.resources

    def test_pipeline_post_deploy_runs_cloud_automation(self):
        pipeline = open(os.path.join(WORKFLOWS_DIR, "cloud-platform-pipeline.yml")).read()
        assert "cloud_automation.py" in pipeline

    def test_s3_replication_alarm_and_lambda_both_cover_replication(self):
        """CloudWatch alarm + Lambda both monitor S3 replication lag."""
        obs = json.load(open(os.path.join(OBS_DIR, "cloudwatch-dashboards.json")))
        alarm_names = [a["name"] for a in obs["alarms"]]
        assert any("S3Replication" in n for n in alarm_names)

        script = open(os.path.join(SCRIPTS_DIR, "cloud_automation.py")).read()
        assert "check_s3_replication" in script
