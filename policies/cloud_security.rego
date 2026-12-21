package cloud_security

import rego.v1

# ---------- helpers ----------
as_array(x) := x if is_array(x)
as_array(x) := [x] if not is_array(x)

managed contains rc if {
	some rc in input.resource_changes
	not "delete" in rc.change.actions
}

# ---------- Rule 1: S3 encryption ----------
# Provider >= 4: standalone SSE resource referencing the bucket.
# References live in `configuration`, because bucket.id is unknown at plan time.
bucket_has_sse_resource(addr) if {
	some r in input.configuration.root_module.resources
	r.type == "aws_s3_bucket_server_side_encryption_configuration"
	some ref in r.expressions.bucket.references
	ref == addr
}

# Legacy inline block
bucket_has_inline_sse(rc) if {
	count(rc.change.after.server_side_encryption_configuration) > 0
}

deny contains msg if {
	some rc in managed
	rc.type == "aws_s3_bucket"
	not bucket_has_sse_resource(rc.address)
	not bucket_has_inline_sse(rc)
	msg := sprintf("[S3_ENCRYPTION] %s: S3 bucket has no server-side encryption configuration", [rc.address])
}

# ---------- Rule 2: SG hardening (22 / 3389 from 0.0.0.0/0) ----------
admin_ports := {22, 3389}

open_cidr(rule) if {
	some c in rule.cidr_blocks
	c == "0.0.0.0/0"
}

open_cidr(rule) if {
	some c in rule.ipv6_cidr_blocks
	c == "::/0"
}

exposes_admin(rule) if {
	some p in admin_ports
	rule.from_port <= p
	p <= rule.to_port
}

exposes_admin(rule) if rule.protocol == "-1"

deny contains msg if {
	some rc in managed
	rc.type == "aws_security_group"
	some rule in rc.change.after.ingress
	open_cidr(rule)
	exposes_admin(rule)
	msg := sprintf("[SG_OPEN_ADMIN] %s: ingress %v-%v open to the internet", [rc.address, rule.from_port, rule.to_port])
}

deny contains msg if {
	some rc in managed
	rc.type == "aws_security_group_rule"
	rc.change.after.type == "ingress"
	open_cidr(rc.change.after)
	exposes_admin(rc.change.after)
	msg := sprintf("[SG_OPEN_ADMIN] %s: ingress %v-%v open to the internet", [rc.address, rc.change.after.from_port, rc.change.after.to_port])
}

# ---------- Dedicated security-group ingress rules ----------

dedicated_ingress_open(rc) if {
    rc.change.after.cidr_ipv4 == "0.0.0.0/0"
}

dedicated_ingress_open(rc) if {
    rc.change.after.cidr_ipv6 == "::/0"
}

dedicated_ingress_admin(rc) if {
    rc.change.after.ip_protocol == "-1"
}

dedicated_ingress_admin(rc) if {
    some p in admin_ports
    is_number(rc.change.after.from_port)
    is_number(rc.change.after.to_port)
    rc.change.after.from_port <= p
    p <= rc.change.after.to_port
}

deny contains msg if {
    some rc in input.resource_changes
    rc.mode == "managed"
    rc.type == "aws_vpc_security_group_ingress_rule"
    rc.change.actions != ["delete"]
    dedicated_ingress_open(rc)
    dedicated_ingress_admin(rc)
    msg := sprintf("[SG_OPEN_ADMIN] %s: dedicated ingress rule exposes administrative access to the internet", [rc.address])
}

# ---------- Rule 3: IAM least privilege ----------
iam_policy_types := {
	"aws_iam_role_policy", "aws_iam_user_policy",
	"aws_iam_group_policy", "aws_iam_policy",
}

# `warn` flags without blocking, because it needs human remediation.
warn contains msg if {
	some rc in managed
	rc.type in iam_policy_types
	doc := json.unmarshal(rc.change.after.policy)
	some stmt in as_array(doc.Statement)
	stmt.Effect == "Allow"
	"*" in as_array(stmt.Action)
	"*" in as_array(stmt.Resource)
	msg := sprintf("[IAM_WILDCARD] %s: Allow Action:* on Resource:* (needs manual least-privilege rewrite)", [rc.address])
}

# ---------- Phase 17 Rule 1: Public S3 ACL ----------

public_s3_acl_values := {
    "public-read",
    "public-read-write",
    "authenticated-read",
}

public_s3_acl(rc) if {
    rc.type == "aws_s3_bucket"
    rc.change.after.acl in public_s3_acl_values
}

public_s3_acl(rc) if {
    rc.type == "aws_s3_bucket_acl"
    rc.change.after.acl in public_s3_acl_values
}

public_s3_acl(rc) if {
    rc.type == "aws_s3_bucket_acl"
    some grant in as_array(rc.change.after.access_control_policy.grant)
    grant.grantee.type == "Group"
    grant.grantee.uri in {
        "http://acs.amazonaws.com/groups/global/AllUsers",
        "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
    }
}

deny contains msg if {
    some rc in managed
    public_s3_acl(rc)
    msg := sprintf("[S3_PUBLIC_ACL] %s: S3 bucket grants public or authenticated-user access", [rc.address])
}

# ---------- Phase 17 Rule 2: IAM wildcard trust ----------

deny contains msg if {
    some rc in managed
    rc.type == "aws_iam_role"
    doc := json.unmarshal(rc.change.after.assume_role_policy)
    some stmt in as_array(doc.Statement)
    stmt.Effect == "Allow"
    stmt.Principal == "*"
    msg := sprintf("[IAM_WILDCARD_TRUST] %s: IAM role trusts any principal", [rc.address])
}

deny contains msg if {
    some rc in managed
    rc.type == "aws_iam_role"
    doc := json.unmarshal(rc.change.after.assume_role_policy)
    some stmt in as_array(doc.Statement)
    stmt.Effect == "Allow"
    stmt.Principal.AWS == "*"
    msg := sprintf("[IAM_WILDCARD_TRUST] %s: IAM role trusts any AWS principal", [rc.address])
}

# ---------- Phase 17 Rule 3: Unencrypted RDS snapshots ----------

deny contains msg if {
    some rc in managed
    rc.type == "aws_db_snapshot"
    not rc.change.after.encrypted == true
    msg := sprintf("[RDS_SNAPSHOT_UNENCRYPTED] %s: RDS snapshot encryption is not enabled", [rc.address])
}

deny contains msg if {
    some rc in managed
    rc.type == "aws_db_cluster_snapshot"
    not rc.change.after.storage_encrypted == true
    msg := sprintf("[RDS_SNAPSHOT_UNENCRYPTED] %s: RDS cluster snapshot encryption is not enabled", [rc.address])
}
