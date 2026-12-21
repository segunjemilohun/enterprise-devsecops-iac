package phase17_security

import rego.v1

# Detect a CloudTrail resource whose planned configuration
# explicitly verifies logging is enabled.

cloudtrail_logging_enabled(rc) if {
    after := object.get(rc.change, "after", {})
    object.get(after, "enable_logging", false) == true

    unknown := object.get(rc.change, "after_unknown", {})
    object.get(unknown, "enable_logging", false) != true
}

# Check resources that have planned changes.
cloudtrail_present if {
    some rc in input.resource_changes
    rc.type == "aws_cloudtrail"
    rc.mode == "managed"
    not "delete" in rc.change.actions
    cloudtrail_logging_enabled(rc)
}

# Also check unchanged resources in planned_values,
# including resources nested in child modules.
cloudtrail_present if {
    planned := object.get(input, "planned_values", {})
    root := object.get(planned, "root_module", {})

    [_, resource] := walk(root)
    resource.type == "aws_cloudtrail"
    resource.mode == "managed"
    object.get(
        object.get(resource, "values", {}),
        "enable_logging",
        false,
    ) == true
}


deny contains msg if {
	not cloudtrail_present
	msg := "[CLOUDTRAIL_LOGGING_UNVERIFIED] No active managed aws_cloudtrail resource with verified logging enabled exists in this Terraform plan"
}

# Case 6: Every active managed KMS key must have verified key rotation.

kms_rotation_enabled(rc) if {
	object.get(
		object.get(rc.change, "after", {}),
		"enable_key_rotation",
		false,
	) == true

	object.get(
		object.get(rc.change, "after_unknown", {}),
		"enable_key_rotation",
		false,
	) != true
}

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_kms_key"
	rc.mode == "managed"
	rc.change.actions != ["delete"]
	not kms_rotation_enabled(rc)

	msg := sprintf(
		"[KMS_ROTATION_DISABLED] Managed KMS key %s does not have verified key rotation enabled",
		[rc.address],
	)
}

# Case 7: EC2 instances must enforce IMDSv2.

imds_v2_enforced(rc) if {
	options := object.get(rc.change.after, "metadata_options", [])
	count(options) > 0

	options[0].http_endpoint == "enabled"
	options[0].http_tokens == "required"

	unknown := object.get(rc.change, "after_unknown", {})
	unknown_options := object.get(unknown, "metadata_options", [])

	not imds_metadata_unknown(unknown_options)
}

imds_metadata_unknown(unknown_options) if {
	unknown_options == true
}

imds_metadata_unknown(unknown_options) if {
	count(unknown_options) > 0
	object.get(unknown_options[0], "http_endpoint", false) == true
}

imds_metadata_unknown(unknown_options) if {
	count(unknown_options) > 0
	object.get(unknown_options[0], "http_tokens", false) == true
}

# Deny active EC2 instances that do not enforce verified IMDSv2.

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_instance"
	rc.mode == "managed"
	rc.change.actions != ["delete"]
	not imds_v2_enforced(rc)

	msg := sprintf(
		"[IMDSV1_ENABLED] EC2 instance %s does not enforce verified IMDSv2 settings",
		[rc.address],
	)
}

# Case 8: Lambda permissions must not allow public or unrestricted invocation.

lambda_permission_core_safe(rc) if {
	after := object.get(rc.change, "after", {})
	principal := object.get(after, "principal", "")
	action := object.get(after, "action", "")

	is_string(principal)
	principal != ""
	principal != "*"
	not lambda_permission_unknown(rc, "principal")

	is_string(action)
	lower(action) == "lambda:invokefunction"
	not lambda_permission_unknown(rc, "action")
}

lambda_permission_unknown(rc, key) if {
	unknown := object.get(rc.change, "after_unknown", {})
	object.get(unknown, key, false) == true
}

lambda_service_principal(principal) if {
	endswith(lower(principal), ".amazonaws.com")
}

lambda_service_principal(principal) if {
	endswith(lower(principal), ".amazonaws.com.cn")
}

lambda_source_arn_component_valid(component) if {
    is_string(component)
    not contains(component, "*")
    not contains(component, "?")
}

lambda_source_arn_optional_component_valid(component) if {
    component == ""
}

lambda_source_arn_optional_component_valid(component) if {
    component != ""
    lambda_source_arn_component_valid(component)
}

lambda_source_arn_valid(source_arn) if {
    is_string(source_arn)
    startswith(source_arn, "arn:")

    parts := split(source_arn, ":")
    count(parts) >= 6

    parts[0] == "arn"
    lambda_source_arn_component_valid(parts[1])
    lambda_source_arn_component_valid(parts[2])
    lambda_source_arn_optional_component_valid(parts[3])
    lambda_source_arn_optional_component_valid(parts[4])

    resource := concat(":", array.slice(parts, 5, count(parts)))
    lambda_source_arn_component_valid(resource)
    resource != ""
}

lambda_source_account_valid(source_account) if {
    is_string(source_account)
    regex.match("^[0-9]{12}$", source_account)
}

lambda_source_restricted(rc) if {
    after := object.get(rc.change, "after", {})
    source_arn := object.get(after, "source_arn", "")

    lambda_source_arn_valid(source_arn)
    not lambda_permission_unknown(rc, "source_arn")
}

lambda_source_restricted(rc) if {
    after := object.get(rc.change, "after", {})
    source_account := object.get(after, "source_account", "")

    lambda_source_account_valid(source_account)
    not lambda_permission_unknown(rc, "source_account")
}
# Deny public, wildcard-action, missing, or unresolved Lambda permissions.

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_lambda_permission"
	rc.mode == "managed"
	rc.change.actions != ["delete"]
	not lambda_permission_core_safe(rc)

	msg := sprintf(
		"[LAMBDA_PERMISSION_TOO_BROAD] Lambda permission %s has a public, wildcard, missing, or unresolved principal/action",
		[rc.address],
	)
}

# AWS service principals must be restricted to a source ARN or account.

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_lambda_permission"
	rc.mode == "managed"
	rc.change.actions != ["delete"]

	after := object.get(rc.change, "after", {})
	principal := object.get(after, "principal", "")
	is_string(principal)
	lambda_service_principal(principal)

	not lambda_source_restricted(rc)

	msg := sprintf(
		"[LAMBDA_SERVICE_PERMISSION_UNSCOPED] Lambda service permission %s has no verified source ARN or source account",
		[rc.address],
	)
}

# Case 10: EBS snapshots must not be shared publicly.

ebs_snapshot_permission_account_known(rc) if {
    after := object.get(rc.change, "after", {})
    account_id := object.get(after, "account_id", "")

    is_string(account_id)
    regex.match("^[0-9]{12}$", account_id)

    unknown := object.get(rc.change, "after_unknown", {})
    object.get(unknown, "account_id", false) != true
}

# Reject public snapshot sharing through the special "all" account ID

deny contains msg if {
    some rc in input.resource_changes
    rc.type == "aws_snapshot_create_volume_permission"
    rc.mode == "managed"
    rc.change.actions != ["delete"]

    after := object.get(rc.change, "after", {})
    account_id := object.get(after, "account_id", "")

    is_string(account_id)
    lower(account_id) == "all"

    unknown := object.get(rc.change, "after_unknown", {})
    object.get(unknown, "account_id", false) != true

    msg := sprintf(
        "[EBS_SNAPSHOT_PUBLIC_SHARING] EBS snapshot permission %s grants public access",
        [rc.address],
    )
}

# Reject permissions whose target account cannot be verified.

deny contains msg if {
	some rc in input.resource_changes
	rc.type == "aws_snapshot_create_volume_permission"
	rc.mode == "managed"
	rc.change.actions != ["delete"]

	not ebs_snapshot_permission_account_known(rc)

	msg := sprintf(
		"[EBS_SNAPSHOT_PERMISSION_UNVERIFIED] EBS snapshot permission %s has a missing or unresolved account ID",
		[rc.address],
	)
}
