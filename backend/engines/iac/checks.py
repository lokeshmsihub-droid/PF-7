"""
Native IaC Security Conditions.
Native declarative policy engine rules (CKV_AWS_3, CKV_AWS_20, CKV_AWS_24).
"""
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
from engines.iac.parser import TerraformResource


@dataclass
class IaCCheckResult:
    passed: bool
    check_id: str
    resource_id: str
    file_path: str
    start_line: int
    end_line: int
    title: str
    description: str
    severity: str
    remediation: str


class BaseIaCCheck:
    check_id: str
    title: str
    description: str
    severity: str = "HIGH"
    remediation: str = ""
    supported_resources: List[str] = []

    def evaluate(self, resource: TerraformResource) -> Optional[IaCCheckResult]:
        if resource.resource_type not in self.supported_resources:
            return None
        passed = self.check_resource(resource)
        return IaCCheckResult(
            passed=passed,
            check_id=self.check_id,
            resource_id=resource.id,
            file_path=resource.file_path,
            start_line=resource.start_line,
            end_line=resource.end_line,
            title=self.title,
            description=self.description,
            severity=self.severity,
            remediation=self.remediation,
        )

    def check_resource(self, resource: TerraformResource) -> bool:
        raise NotImplementedError


class CheckEBSEncryption(BaseIaCCheck):
    check_id = "CKV_AWS_3"
    title = "Ensure all data stored in the EBS is securely encrypted"
    description = "EBS volumes should be encrypted at rest to protect sensitive data."
    severity = "HIGH"
    remediation = "Set encrypted = true in aws_ebs_volume resource block."
    supported_resources = ["aws_ebs_volume"]

    def check_resource(self, resource: TerraformResource) -> bool:
        return resource.attributes.get("encrypted") is True


class CheckS3BucketPublicRead(BaseIaCCheck):
    check_id = "CKV_AWS_20"
    title = "Ensure S3 bucket does not allow public READ access"
    description = "S3 bucket ACL should not be public-read."
    severity = "CRITICAL"
    remediation = "Set acl = 'private' or remove public ACL."
    supported_resources = ["aws_s3_bucket"]

    def check_resource(self, resource: TerraformResource) -> bool:
        acl = resource.attributes.get("acl", "private")
        return acl != "public-read"
