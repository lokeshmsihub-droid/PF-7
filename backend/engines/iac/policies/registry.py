"""
Native IaC Rule Registry.
Curated built-in security policies for Terraform, Kubernetes, CloudFormation, and Dockerfile.
Native IaC policy specifications for enterprise cloud infrastructure.
Supports both attribute-level policies and cross-resource graph policies.
"""
from typing import Dict, List, Optional
from .schema import IaCRule


class IaCPolicyRegistry:
    """Registry of platform-owned declarative IaC security policies."""

    _RULES: List[IaCRule] = [
        # --- Terraform / CloudFormation AWS (Attribute Policies) ---
        IaCRule(
            id="aws-ebs-enable-volume-encryption",
            check_id="CKV_AWS_3",
            avd_id="AVD-AWS-0026",
            title="Ensure all data stored in the EBS is securely encrypted",
            description="EBS volumes should be encrypted at rest to protect sensitive data.",
            severity="HIGH",
            provider="aws",
            service="ebs",
            resource_type="aws_ebs_volume",
            applicable_formats=["terraform", "cloudformation"],
            rule_type="attribute",
            condition={
                "field": "encrypted",
                "operator": "equals",
                "value": True,
                "fail_if": False,
            },
            impact="Unencrypted EBS volumes risk exposing data if snapshots or disks are accessed improperly.",
            remediation="Set encrypted = true in aws_ebs_volume resource block.",
            references=["https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/EBSEncryption.html"],
            frameworks={"CIS": ["CIS AWS 2.2.1"], "NIST": ["SC-13", "SC-28"]},
        ),
        IaCRule(
            id="aws-s3-no-public-read",
            check_id="CKV_AWS_20",
            avd_id="AVD-AWS-0089",
            title="Ensure S3 bucket does not allow public READ access",
            description="S3 bucket ACL should not be public-read.",
            severity="CRITICAL",
            provider="aws",
            service="s3",
            resource_type="aws_s3_bucket",
            applicable_formats=["terraform", "cloudformation"],
            rule_type="attribute",
            condition={
                "field": "acl",
                "operator": "in",
                "value": ["public-read", "public-read-write"],
                "fail_if": True,
            },
            impact="Public read access on S3 buckets exposes confidential files to unauthorized parties.",
            remediation="Set acl = 'private' or remove public ACL.",
            references=["https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"],
            frameworks={"CIS": ["CIS AWS 2.1.5"], "OWASP": ["A01:2021-Broken Access Control"]},
        ),
        IaCRule(
            id="aws-s3-enable-bucket-encryption",
            check_id="CKV_AWS_19",
            avd_id="AVD-AWS-0088",
            title="Ensure S3 bucket has server-side-encryption enabled",
            description="S3 buckets should be encrypted at rest using KMS or AWS-managed keys.",
            severity="HIGH",
            provider="aws",
            service="s3",
            resource_type="aws_s3_bucket",
            applicable_formats=["terraform", "cloudformation"],
            rule_type="attribute",
            condition={
                "field": "server_side_encryption_configuration",
                "operator": "is_not_empty",
                "fail_if": False,
            },
            impact="Unencrypted S3 objects are stored in plaintext on disk.",
            remediation="Configure server_side_encryption_configuration in aws_s3_bucket.",
            references=["https://docs.aws.amazon.com/AmazonS3/latest/userguide/UsingServerSideEncryption.html"],
        ),

        # --- Terraform AWS (Graph Connection Policies) ---
        IaCRule(
            id="aws-s3-public-access-block",
            check_id="CKV_AWS_53",
            avd_id="AVD-AWS-0093",
            title="Ensure S3 bucket has Public Access Block configuration",
            description="S3 buckets should be protected by an associated aws_s3_bucket_public_access_block resource.",
            severity="HIGH",
            provider="aws",
            service="s3",
            resource_type="aws_s3_bucket",
            applicable_formats=["terraform"],
            rule_type="graph",
            graph_definition={
                "type": "connection",
                "operator": "exists",
                "connected_resource_types": ["aws_s3_bucket_public_access_block"],
                "connected_conditions": [
                    {
                        "attribute": "block_public_acls",
                        "operator": "equals",
                        "value": True,
                    },
                ],
            },
            impact="Without a public access block, bucket permissions can inadvertently allow global internet access.",
            remediation="Add an aws_s3_bucket_public_access_block resource referencing this bucket.",
            references=["https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-control-block-public-access.html"],
            frameworks={"CIS": ["CIS AWS 2.1.4"], "SOC2": ["CC6.1"]},
        ),
        IaCRule(
            id="aws-cloudwatch-log-group-unencrypted",
            check_id="CKV_AWS_158",
            avd_id="AVD-AWS-0017",
            title="Ensure CloudWatch Log Group is encrypted using KMS CMKs",
            description="CloudWatch log groups should be encrypted with customer managed KMS keys rather than AWS default keys.",
            severity="MEDIUM",
            provider="aws",
            service="logs",
            resource_type="aws_cloudwatch_log_group",
            applicable_formats=["terraform", "cloudformation"],
            rule_type="attribute",
            condition={
                "field": "kms_key_id",
                "operator": "is_not_empty",
                "fail_if": False,
            },
            impact="Using AWS-managed keys lacks fine-grained access control and separation of duties for log auditing.",
            remediation="Configure kms_key_id with the ARN of an aws_kms_key.",
            references=["https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html"],
            frameworks={"CIS": ["CIS AWS 3.1"], "PCI-DSS": ["PCI 3.4"]},
        ),

        # --- Kubernetes ---
        IaCRule(
            id="kubernetes-container-non-root-user",
            check_id="CKV_K8S_40",
            avd_id="AVD-KSV-0012",
            title="Ensure container is not running as root",
            description="Containers should run with non-root privileges to minimize container escape impact.",
            severity="HIGH",
            provider="kubernetes",
            service="workload",
            resource_type="*",
            applicable_formats=["kubernetes"],
            rule_type="attribute",
            condition={
                "field": "podSecurityContext.runAsNonRoot",
                "operator": "equals",
                "value": True,
                "fail_if": False,
            },
            impact="Running as root provides full access if a process breakout vulnerability is exploited.",
            remediation="Set securityContext.runAsNonRoot: true in the pod or container spec.",
            references=["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
            frameworks={"CIS": ["CIS Kubernetes 5.2.6"]},
        ),
        IaCRule(
            id="kubernetes-container-host-pid",
            check_id="CKV_K8S_16",
            avd_id="AVD-KSV-0001",
            title="Ensure containers do not share the host PID namespace",
            description="Sharing the host process ID namespace allows container processes to inspect or kill host processes.",
            severity="CRITICAL",
            provider="kubernetes",
            service="workload",
            resource_type="*",
            applicable_formats=["kubernetes"],
            rule_type="attribute",
            condition={
                "field": "hostPID",
                "operator": "equals",
                "value": True,
                "fail_if": True,
            },
            impact="Processes inside the container can see all processes on the host node.",
            remediation="Set hostPID: false or remove the hostPID field.",
            references=["https://kubernetes.io/docs/concepts/security/pod-security-standards/"],
            frameworks={"CIS": ["CIS Kubernetes 5.2.2"]},
        ),

        # --- Dockerfile ---
        IaCRule(
            id="dockerfile-no-port-22",
            check_id="CKV_DOCKER_1",
            avd_id="AVD-DS-0004",
            title="Ensure port 22 is not exposed",
            description="Exposing SSH port 22 inside containers increases the attack surface.",
            severity="HIGH",
            provider="docker",
            service="image",
            resource_type="dockerfile",
            applicable_formats=["dockerfile"],
            rule_type="attribute",
            condition={
                "field": "exposes_port_22",
                "operator": "equals",
                "value": False,
                "fail_if": False,
            },
            impact="Exposing SSH port 22 allows remote SSH brute-force attempts if credentials or keys are weak.",
            remediation="Do not expose port 22 in Dockerfile. Use container orchestrator or exec for debugging.",
            references=["https://docs.docker.com/engine/reference/builder/#expose"],
        ),
        IaCRule(
            id="dockerfile-healthcheck",
            check_id="CKV_DOCKER_2",
            avd_id="AVD-DS-0003",
            title="Ensure that HEALTHCHECK instructions have been added to container images",
            description="HEALTHCHECK instructions instruct Docker how to test a container to check that it is still working.",
            severity="LOW",
            provider="docker",
            service="image",
            resource_type="dockerfile",
            applicable_formats=["dockerfile"],
            rule_type="attribute",
            condition={
                "field": "has_healthcheck",
                "operator": "equals",
                "value": True,
                "fail_if": False,
            },
            impact="Without a HEALTHCHECK instruction, the container runtime cannot monitor the service's internal health status.",
            remediation="Add a HEALTHCHECK instruction to the Dockerfile.",
            references=["https://docs.docker.com/engine/reference/builder/#healthcheck"],
        ),
        IaCRule(
            id="dockerfile-pinned-base-image",
            check_id="CKV_DOCKER_7",
            avd_id="AVD-DS-0001",
            title="Ensure the base image uses a non latest version tag",
            description="Using mutable image tags like 'latest' can introduce unexpected breaking changes and vulnerabilities.",
            severity="HIGH",
            provider="docker",
            service="image",
            resource_type="dockerfile",
            applicable_formats=["dockerfile"],
            rule_type="attribute",
            condition={
                "field": "primary_base_image.tag",
                "operator": "not_equals",
                "value": "latest",
                "fail_if": False,
            },
            impact="Unpinned base images mean builds are non-deterministic and can pull vulnerable versions silently.",
            remediation="Pin the base image using an explicit version tag or digest (e.g. python:3.12-slim or python@sha256:...).",
            references=["https://docs.docker.com/develop/develop-images/dockerfile_best-practices/"],
        ),
        IaCRule(
            id="dockerfile-specify-user",
            check_id="CKV_DOCKER_3",
            avd_id="AVD-DS-0002",
            title="Ensure that a user for the container has been created",
            description="Running containers as root exposes host systems if containers are compromised.",
            severity="HIGH",
            provider="docker",
            service="image",
            resource_type="dockerfile",
            applicable_formats=["dockerfile"],
            rule_type="attribute",
            condition={
                "field": "has_user",
                "operator": "equals",
                "value": True,
                "fail_if": False,
            },
            impact="Processes inside the container execute with UID 0 (root).",
            remediation="Add a USER instruction in the Dockerfile specifying a non-root user.",
            references=["https://docs.docker.com/develop/develop-images/dockerfile_best-practices/#user"],
        ),
        IaCRule(
            id="dockerfile-vulnerable-php-php2shell",
            check_id="CKV_DOCKER_99",
            avd_id="AVD-DS-0099",
            title="Ensure PHP base image is patched against PHP2Shell (CVE-2026-109618)",
            description="Detects Dockerfiles using unpatched PHP base image versions susceptible to PHP2Shell pre-auth RCE.",
            severity="CRITICAL",
            provider="docker",
            service="image",
            resource_type="dockerfile",
            applicable_formats=["dockerfile"],
            rule_type="attribute",
            condition={
                "field": "has_vulnerable_php_base",
                "operator": "equals",
                "value": False,
                "fail_if": False,
            },
            impact="An unauthenticated remote attacker can trigger use-after-free memory corruption in the PHP runtime to obtain complete remote shell access.",
            remediation="Pin the base image to a patched release: php:8.2.35+, php:8.3.36+, php:8.4.27+, or php:8.5.12+.",
            references=["https://php2shell.com", "https://nvd.nist.gov/vuln/detail/CVE-2026-109618"],
            frameworks={"CIS": ["CIS Docker 4.1"], "OWASP": ["A06:2021-Vulnerable and Outdated Components"]},
        ),
    ]

    @classmethod
    def get_all_rules(cls) -> List[IaCRule]:
        return list(cls._RULES)

    @classmethod
    def get_rules_for_format(cls, iac_format: str) -> List[IaCRule]:
        return [r for r in cls._RULES if iac_format in r.applicable_formats]

    @classmethod
    def get_attribute_rules_for_format(cls, iac_format: str) -> List[IaCRule]:
        return [r for r in cls._RULES if iac_format in r.applicable_formats and r.rule_type == "attribute"]

    @classmethod
    def get_graph_rules_for_format(cls, iac_format: str) -> List[IaCRule]:
        return [r for r in cls._RULES if iac_format in r.applicable_formats and r.rule_type == "graph"]
