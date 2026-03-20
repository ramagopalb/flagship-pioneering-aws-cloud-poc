# Flagship Pioneering AWS Cloud Engineering POC

Demonstrates Cloud Engineer capabilities for Flagship Pioneering (Quotient Therapeutics):
AWS CDK-based platform provisioning for genomics and drug discovery workloads — EKS for
containerised bioinformatics, ECS Fargate for VCF/BAM batch processing, Lambda remediation
automation, S3 genomics data governance, Okta SAML federation, and CloudWatch observability.

## Architecture

```
GitHub Actions (AWS OIDC)
       │
       ▼
ECR (container registry) ──► EKS (bioinformatics workloads)
                                    │ IRSA (no node-level creds)
AWS CDK (IaC)                  ECS Fargate (VCF/BAM batch jobs)
       │                            │
       ▼                     S3 Genomics Data Bucket
Lambda Remediation:               - KMS CMK encryption
  EC2AutoRecovery                 - Object Lock COMPLIANCE (7yr)
  S3ReplicationLagAlert           - Cross-region DR replica
  IAMKeyRotationEnforcer          - Block all public access

Okta SAML → IAM Identity Center
  CloudEngineering / Bioinformatics / SecurityOps permission sets
  MFA required | Session: 8h

CloudWatch + Grafana
  EKS node health alarms
  ECS Fargate task failure alerts
  S3 replication lag monitoring
  Lambda throttle detection
  IAM key expiry warnings
```

## Key Technical Choices

| Decision | Rationale |
|---|---|
| ECS Fargate for genomics batch | No node management; Fargate task roles enforce least-privilege S3 access for VCF/BAM processing |
| EKS private API endpoint | No public internet exposure for Kubernetes control plane |
| EKS IRSA | Pods authenticate via OIDC federation — no node-level EC2 metadata credentials |
| S3 Object Lock COMPLIANCE | Patient-confidentiality + regulatory retention (7 years) |
| KMS CMK + key rotation | Customer-managed encryption for genomics datasets; 30-day rotation |
| Okta SAML + IAM Identity Center | Centralised identity — no IAM user accounts; MFA enforced |
| Lambda IAM key enforcer | Auto-disable keys > 90 days — reduces breach surface |
| GitHub Actions OIDC | No stored AWS credentials in GitHub Secrets |
| AWS CDK (Python constructs) | Type-safe IaC with unit-testable constructs; faster than raw CloudFormation |

## Running Tests

```bash
pip install pytest pyyaml
pytest tests/ -v
```

Expected: **82 tests PASS** (no AWS account required).

## Cloud Automation (Python)

```bash
# Run all health checks (CI-safe — no real AWS API calls)
python scripts/cloud_automation.py --check-all --skip-aws

# Specific checks
python scripts/cloud_automation.py --check-iam-keys --skip-aws
python scripts/cloud_automation.py --check-s3-replication --skip-aws
python scripts/cloud_automation.py --check-eks-nodes --skip-aws
python scripts/cloud_automation.py --check-genomics-batch --skip-aws

# JSON output
python scripts/cloud_automation.py --check-all --skip-aws --json
```

## CDK Deployment

```bash
npm install -g aws-cdk
pip install aws-cdk-lib constructs
cdk bootstrap aws://ACCOUNT_ID/eu-west-2
cdk deploy --all
```
