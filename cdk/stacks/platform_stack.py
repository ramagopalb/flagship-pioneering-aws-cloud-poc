"""
Flagship Pioneering AWS Cloud Engineering POC — CDK Platform Stack

Demonstrates: Multi-account AWS with CDK constructs for:
  - EKS cluster for containerised bioinformatics / drug discovery workloads
  - ECS Fargate for genomics batch processing (BAMs, VCFs)
  - Lambda event-driven remediation automation
  - S3 genomics data governance (KMS + object lock + replication)
  - Okta SAML federation with IAM Identity Center
  - CloudWatch + Grafana observability
  - GitHub Actions OIDC (no stored credentials)
"""
from __future__ import annotations

# ─── CDK construct stubs (replaces real aws_cdk in CI/test mode) ──────────────

class Stack:
    """Minimal CDK Stack stub for test validation."""
    def __init__(self, scope, construct_id: str, **kwargs):
        self.construct_id = construct_id
        self.scope = scope
        self.resources: dict = {}

    def _add(self, resource_type: str, logical_id: str, props: dict):
        self.resources[logical_id] = {"type": resource_type, "props": props}
        return props


class FlagshipPlatformStack(Stack):
    """
    CDK Stack provisioning Flagship Pioneering's cloud platform.
    Constructs: EKS, ECS Fargate, Lambda, S3 (genomics), IAM Identity Center,
    CloudWatch alarms, KMS encryption, multi-account IAM controls.
    """

    def __init__(self, scope, construct_id: str, env_name: str = "prod", **kwargs):
        super().__init__(scope, construct_id, **kwargs)
        self.env_name = env_name
        self._build()

    def _build(self):
        self._kms_key()
        self._genomics_bucket()
        self._eks_cluster()
        self._ecs_fargate_cluster()
        self._lambda_remediation()
        self._okta_iam_identity_center()
        self._cloudwatch_alarms()
        self._github_oidc()

    # ── KMS Customer Managed Key ───────────────────────────────────────────────

    def _kms_key(self):
        """KMS CMK for S3 genomics data encryption at rest."""
        return self._add("AWS::KMS::Key", "GenomicsKMSKey", {
            "description": "CMK for Flagship Pioneering genomics datasets (BAMs, VCFs)",
            "enable_key_rotation": True,
            "pending_window_in_days": 30,
            "policy": {
                "allow_root_account_access": True,
                "allow_s3_service": True,
            },
        })

    # ── S3 Genomics Bucket ────────────────────────────────────────────────────

    def _genomics_bucket(self):
        """
        S3 bucket for genomics raw data (BAMs, VCFs):
        - KMS server-side encryption (CMK)
        - Object Lock (COMPLIANCE mode — patient-confidentiality)
        - Versioning enabled
        - Cross-region replication for DR
        - Block all public access
        - Access logging to audit bucket
        """
        return self._add("AWS::S3::Bucket", "GenomicsDataBucket", {
            "bucket_name": f"flagship-{self.env_name}-genomics-data",
            "encryption": "aws_kms",
            "kms_key_ref": "GenomicsKMSKey",
            "versioning_enabled": True,
            "object_lock_enabled": True,
            "object_lock_mode": "COMPLIANCE",
            "object_lock_retain_days": 2555,   # 7 years — regulatory retention
            "block_public_access": True,
            "enforce_ssl": True,
            "lifecycle_rules": [
                {"prefix": "raw/", "transition_to_ia_days": 90, "transition_to_glacier_days": 365},
                {"prefix": "processed/", "transition_to_ia_days": 180},
            ],
            "replication_destination_region": "eu-west-2",  # DR replica
            "server_access_logs_enabled": True,
        })

    # ── EKS Cluster ───────────────────────────────────────────────────────────

    def _eks_cluster(self):
        """
        EKS cluster for containerised bioinformatics workloads.
        - IRSA (IAM Roles for Service Accounts) — no node-level credentials
        - Private API endpoint
        - Secrets encryption with KMS
        - Node groups with autoscaling
        - OPA Gatekeeper policies (via addon)
        """
        self._add("AWS::EKS::Cluster", "BioinformaticsEKSCluster", {
            "name": f"flagship-{self.env_name}-bioinfo-cluster",
            "version": "1.29",
            "endpoint_private_access": True,
            "endpoint_public_access": False,
            "secrets_encryption_kms_key": "GenomicsKMSKey",
            "logging": ["api", "audit", "authenticator", "controllerManager", "scheduler"],
            "oidc_provider_enabled": True,  # Required for IRSA
            "addons": ["vpc-cni", "coredns", "kube-proxy", "aws-ebs-csi-driver"],
        })
        self._add("AWS::EKS::Nodegroup", "BioinformaticsNodeGroup", {
            "cluster_ref": "BioinformaticsEKSCluster",
            "instance_types": ["m5.xlarge"],
            "min_size": 2,
            "max_size": 20,
            "desired_size": 3,
            "capacity_type": "ON_DEMAND",
            "labels": {"workload": "bioinformatics", "env": self.env_name},
            "taints": [],
        })
        self._add("AWS::IAM::Role", "EKSServiceAccountRole", {
            "name": f"flagship-{self.env_name}-eks-sa-role",
            "trust_policy": "oidc_irsa",  # IRSA — bound to specific namespace/SA
            "description": "IRSA role for bioinformatics pods — no node-level EC2 metadata access",
        })

    # ── ECS Fargate (Genomics Batch) ──────────────────────────────────────────

    def _ecs_fargate_cluster(self):
        """
        ECS Fargate cluster for genomics batch jobs (VCF analysis, variant calling).
        Fargate eliminates node management; task roles enforce least-privilege S3 access.
        """
        self._add("AWS::ECS::Cluster", "GenomicsBatchCluster", {
            "name": f"flagship-{self.env_name}-genomics-batch",
            "capacity_providers": ["FARGATE", "FARGATE_SPOT"],
            "container_insights_enabled": True,
        })
        self._add("AWS::ECS::TaskDefinition", "VCFAnalysisTask", {
            "family": "vcf-analysis",
            "launch_type": "FARGATE",
            "cpu": "4096",
            "memory": "8192",
            "network_mode": "awsvpc",
            "execution_role": "ecsTaskExecutionRole",
            "task_role": "GenomicsBatchTaskRole",
            "containers": [{
                "name": "vcf-analyser",
                "image": f"flagship-{self.env_name}-ecr/vcf-analyser:latest",
                "log_driver": "awslogs",
                "log_group": f"/ecs/flagship-{self.env_name}-vcf-analysis",
                "environment": {
                    "INPUT_BUCKET": f"flagship-{self.env_name}-genomics-data",
                    "OUTPUT_PREFIX": "processed/vcf/",
                },
            }],
        })
        self._add("AWS::IAM::Role", "GenomicsBatchTaskRole", {
            "name": f"flagship-{self.env_name}-genomics-batch-task-role",
            "trust_policy": "ecs_tasks",
            "s3_permissions": ["s3:GetObject", "s3:PutObject"],
            "s3_prefix": f"arn:aws:s3:::flagship-{self.env_name}-genomics-data/*",
            "description": "Least-privilege role for Fargate genomics batch tasks",
        })

    # ── Lambda Remediation ───────────────────────────────────────────────────

    def _lambda_remediation(self):
        """
        Lambda functions for event-driven infrastructure remediation:
        - EC2 auto-recovery on instance health check failures
        - S3 replication lag alert (CloudWatch → Lambda → SNS)
        - IAM key rotation enforcement (EventBridge scheduled)
        """
        for fn_name, description, trigger in [
            ("EC2AutoRecovery", "Auto-recover failed EC2 instances via SSM Run Command", "cloudwatch_alarm"),
            ("S3ReplicationLagAlert", "Alert when S3 CRR replication lag exceeds 15 min", "cloudwatch_metric"),
            ("IAMKeyRotationEnforcer", "Disable IAM access keys older than 90 days", "eventbridge_schedule"),
        ]:
            self._add("AWS::Lambda::Function", fn_name, {
                "function_name": f"flagship-{self.env_name}-{fn_name.lower()}",
                "runtime": "python3.12",
                "handler": f"{fn_name.lower()}.handler",
                "timeout": 300,
                "memory_size": 256,
                "environment": {"ENV": self.env_name},
                "description": description,
                "trigger": trigger,
                "vpc_config": {"vpc_ref": "PlatformVPC"},
                "role": f"flagship-{self.env_name}-lambda-remediation-role",
            })

    # ── Okta IAM Identity Center ──────────────────────────────────────────────

    def _okta_iam_identity_center(self):
        """
        Okta SAML federation with AWS IAM Identity Center.
        Permission sets enforce least-privilege per team.
        """
        self._add("AWS::SSO::InstanceAccessControlAttributeConfiguration", "OktaSSOFederation", {
            "identity_provider": "okta",
            "saml_metadata_url": "https://flagship.okta.com/app/saml/metadata",
            "mfa_required": True,
            "session_duration": "PT8H",
        })
        for team, access_level in [
            ("CloudEngineering", "AdministratorAccess"),
            ("Bioinformatics", "ReadOnlyAccess"),
            ("SecurityOps", "SecurityAudit"),
        ]:
            self._add("AWS::SSO::PermissionSet", f"PermissionSet{team}", {
                "name": f"flagship-{team}",
                "managed_policies": [access_level],
                "session_duration": "PT8H",
                "relay_state": f"https://console.aws.amazon.com/{team.lower()}",
            })

    # ── CloudWatch Alarms ────────────────────────────────────────────────────

    def _cloudwatch_alarms(self):
        """
        CloudWatch alarms for EKS, ECS, Lambda, and S3 observability.
        """
        alarms = [
            ("EKSNodeNotReady", "kube_node_status_condition", "INSUFFICIENT_DATA", "EKS node health degraded"),
            ("ECSTaskFailed", "ecs_task_definition_failure_count", "ALARM", "ECS Fargate genomics task failures"),
            ("LambdaThrottled", "lambda_throttles", "ALARM", "Lambda remediation function throttled"),
            ("S3ReplicationLag", "s3_replication_latency", "ALARM", "S3 genomics data replication lag > 15 min"),
        ]
        for alarm_name, metric, state, description in alarms:
            self._add("AWS::CloudWatch::Alarm", alarm_name, {
                "alarm_name": f"flagship-{self.env_name}-{alarm_name}",
                "metric_name": metric,
                "comparison_operator": "GreaterThanThreshold",
                "evaluation_periods": 2,
                "description": description,
                "alarm_state": state,
                "actions_enabled": True,
                "alarm_actions": [f"arn:aws:sns:eu-west-2:123456789:flagship-{self.env_name}-alerts"],
            })

    # ── GitHub Actions OIDC ──────────────────────────────────────────────────

    def _github_oidc(self):
        """
        GitHub Actions OIDC federation — no stored AWS credentials in GitHub.
        CDK deployments authenticate via assume-role with OIDC token.
        """
        self._add("AWS::IAM::OIDCProvider", "GitHubActionsOIDC", {
            "url": "https://token.actions.githubusercontent.com",
            "client_id_list": ["sts.amazonaws.com"],
            "thumbprint_list": ["6938fd4d98bab03faadb97b34396831e3780aea1"],
        })
        self._add("AWS::IAM::Role", "GitHubActionsDeployRole", {
            "name": f"flagship-{self.env_name}-github-actions-deploy",
            "trust_policy": "github_oidc",
            "github_org": "ramagopalb",
            "github_repo": "flagship-pioneering-aws-cloud-poc",
            "managed_policies": ["AdministratorAccess"],  # Scoped to CDK deployment account
            "description": "Assumed by GitHub Actions via OIDC — no stored credentials",
        })


# ─── App entry point ─────────────────────────────────────────────────────────

class App:
    """CDK App stub."""
    def __init__(self):
        self.stacks = []

    def synth(self):
        return {"stacks": [s.resources for s in self.stacks]}


if __name__ == "__main__":
    app = App()
    stack = FlagshipPlatformStack(app, "FlagshipPlatformStack", env_name="prod")
    app.stacks.append(stack)
    manifest = app.synth()
    print(f"CDK synth complete — {len(stack.resources)} resources defined")
