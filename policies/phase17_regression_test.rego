package cloud_security_test

import data.cloud_security
import data.graph_security
import data.phase17_security
import rego.v1

# Shared Terraform plan helpers

plan_of(rcs) := {
	"resource_changes": rcs,
	"configuration": {
		"root_module": {
			"resources": [],
		},
	},
}

resource_rc(type, name, after) := {
	"address": sprintf("%s.%s", [type, name]),
	"mode": "managed",
	"type": type,
	"name": name,
	"change": {
		"actions": ["create"],
		"after": after,
		"after_unknown": {},
	},
}

# ---------- Phase 17 regression tests: first three controls ----------

test_public_s3_acl_denied if {
	some msg in cloud_security.deny
		with input as plan_of([
			resource_rc("aws_s3_bucket_acl", "public", {
				"acl": "public-read",
			}),
		])
	startswith(msg, "[S3_PUBLIC_ACL]")
}

test_private_s3_acl_allowed if {
	count(cloud_security.deny) == 0
		with input as plan_of([
			resource_rc("aws_s3_bucket_acl", "private", {
				"acl": "private",
			}),
		])
}

test_iam_wildcard_trust_denied if {
	some msg in cloud_security.deny
		with input as plan_of([
			resource_rc("aws_iam_role", "unsafe", {
				"assume_role_policy": json.marshal({
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": "*",
						"Action": "sts:AssumeRole",
					}],
				}),
			}),
		])
	startswith(msg, "[IAM_WILDCARD_TRUST]")
}

test_iam_service_trust_allowed if {
	count(cloud_security.deny) == 0
		with input as plan_of([
			resource_rc("aws_iam_role", "safe", {
				"assume_role_policy": json.marshal({
					"Version": "2012-10-17",
					"Statement": [{
						"Effect": "Allow",
						"Principal": {"Service": "lambda.amazonaws.com"},
						"Action": "sts:AssumeRole",
					}],
				}),
			}),
		])
}

test_unencrypted_rds_snapshot_denied if {
	some msg in cloud_security.deny
		with input as plan_of([
			resource_rc("aws_db_snapshot", "unsafe", {
				"encrypted": false,
			}),
		])
	startswith(msg, "[RDS_SNAPSHOT_UNENCRYPTED]")
}

test_encrypted_rds_snapshot_allowed if {
	count(cloud_security.deny) == 0
		with input as plan_of([
			resource_rc("aws_db_snapshot", "safe", {
				"encrypted": true,
			}),
		])
}

# ---------- Case 3: Open SSH ingress ----------

test_open_ssh_ingress_denied if {
	p := {
		"resource_changes": [{
			"address": "aws_security_group.test",
			"type": "aws_security_group",
			"change": {
				"actions": ["create"],
				"after": {
					"ingress": [{
						"from_port": 22,
						"to_port": 22,
						"protocol": "tcp",
						"cidr_blocks": ["0.0.0.0/0"],
						"ipv6_cidr_blocks": [],
					}],
				},
			},
		}],
	}
	some msg in cloud_security.deny with input as p
	startswith(msg, "[SG_OPEN_ADMIN]")
}

test_restricted_ssh_ingress_allowed if {
	p := {
		"resource_changes": [{
			"address": "aws_security_group.test",
			"type": "aws_security_group",
			"change": {
				"actions": ["create"],
				"after": {
					"ingress": [{
						"from_port": 22,
						"to_port": 22,
						"protocol": "tcp",
						"cidr_blocks": ["10.0.0.0/8"],
						"ipv6_cidr_blocks": [],
					}],
				},
			},
		}],
	}
	count(cloud_security.deny) == 0 with input as p
}

# ---------- Case 9: Unrestricted outbound egress ----------

test_unrestricted_egress_denied if {
	p := {
		"resource_changes": [{
			"address": "aws_security_group.test",
			"mode": "managed",
			"type": "aws_security_group",
			"change": {
				"actions": ["create"],
				"after": {
					"egress": [{
						"protocol": "-1",
						"from_port": 0,
						"to_port": 0,
						"cidr_blocks": ["0.0.0.0/0"],
						"ipv6_cidr_blocks": [],
					}],
				},
				"after_unknown": {},
			},
		}],
	}
	some msg in graph_security.deny with input as p
	startswith(msg, "G3:")
}

test_restricted_egress_allowed if {
	p := {
		"resource_changes": [{
			"address": "aws_security_group.test",
			"mode": "managed",
			"type": "aws_security_group",
			"change": {
				"actions": ["create"],
				"after": {
					"egress": [{
						"protocol": "tcp",
						"from_port": 443,
						"to_port": 443,
						"cidr_blocks": ["0.0.0.0/0"],
						"ipv6_cidr_blocks": [],
					}],
				},
				"after_unknown": {},
			},
		}],
	}
	count(graph_security.deny) == 0 with input as p
}
test_standalone_egress_rule_ipv4_denied if {
    p := plan_of([
        resource_rc("aws_security_group_rule", "open_v4", {
            "type": "egress",
            "protocol": "-1",
            "from_port": 0,
            "to_port": 0,
            "cidr_blocks": ["0.0.0.0/0"],
            "ipv6_cidr_blocks": [],
        }),
    ])
    some msg in graph_security.deny with input as p
    startswith(msg, "G3:")
}

test_standalone_egress_rule_ipv6_denied if {
    p := plan_of([
        resource_rc("aws_security_group_rule", "open_v6", {
            "type": "egress",
            "protocol": "-1",
            "from_port": 0,
            "to_port": 0,
            "cidr_blocks": [],
            "ipv6_cidr_blocks": ["::/0"],
        }),
    ])
    some msg in graph_security.deny with input as p
    startswith(msg, "G3:")
}

test_dedicated_egress_rule_ipv4_denied if {
    p := plan_of([
        resource_rc("aws_vpc_security_group_egress_rule", "open_v4", {
            "cidr_ipv4": "0.0.0.0/0",
            "ip_protocol": "-1",
            "from_port": 0,
            "to_port": 0,
        }),
    ])
    some msg in graph_security.deny with input as p
    startswith(msg, "G3:")
}

test_dedicated_egress_rule_ipv6_denied if {
    p := plan_of([
        resource_rc("aws_vpc_security_group_egress_rule", "open_v6", {
            "cidr_ipv6": "::/0",
            "ip_protocol": "-1",
            "from_port": 0,
            "to_port": 0,
        }),
    ])
    some msg in graph_security.deny with input as p
    startswith(msg, "G3:")
}

test_standalone_ssh_ingress_ipv6_denied if {
    p := plan_of([
        resource_rc("aws_security_group_rule", "open_ssh_v6", {
            "type": "ingress",
            "protocol": "tcp",
            "from_port": 22,
            "to_port": 22,
            "cidr_blocks": [],
            "ipv6_cidr_blocks": ["::/0"],
        }),
    ])
    some msg in cloud_security.deny with input as p
    startswith(msg, "[SG_OPEN_ADMIN]")
}

test_restricted_rdp_ingress_allowed if {
    p := plan_of([
        resource_rc("aws_security_group", "restricted_rdp", {
            "ingress": [{
                "from_port": 3389,
                "to_port": 3389,
                "protocol": "tcp",
                "cidr_blocks": ["10.0.0.0/8"],
                "ipv6_cidr_blocks": [],
            }],
        }),
    ])
    count(cloud_security.deny) == 0 with input as p
}

# Case 5: Missing CloudTrail must be denied.

test_missing_cloudtrail_denied if {
	count(phase17_security.deny) == 1 with input as plan_of([])
}

test_cloudtrail_present_allowed if {
	p := plan_of([
		resource_rc("aws_cloudtrail", "secure", {
			"enable_logging": true,
			"is_multi_region_trail": true,
		}),
	])
	count(phase17_security.deny) == 0 with input as p
}


test_unchanged_cloudtrail_logging_enabled_allowed if {
    p := {
        "resource_changes": [],
        "planned_values": {
            "root_module": {
                "resources": [{
                    "address": "aws_cloudtrail.existing",
                    "mode": "managed",
                    "type": "aws_cloudtrail",
                    "name": "existing",
                    "values": {
                        "enable_logging": true,
                    },
                }],
            },
        },
    }

    count(phase17_security.deny) == 0 with input as p
}

test_unchanged_cloudtrail_logging_disabled_denied if {
    p := {
        "resource_changes": [],
        "planned_values": {
            "root_module": {
                "resources": [{
                    "address": "aws_cloudtrail.disabled",
                    "mode": "managed",
                    "type": "aws_cloudtrail",
                    "name": "disabled",
                    "values": {
                        "enable_logging": false,
                    },
                }],
            },
        },
    }

    some msg in phase17_security.deny with input as p
    startswith(msg, "[CLOUDTRAIL_LOGGING_UNVERIFIED]")
}

test_unchanged_cloudtrail_nested_module_allowed if {
    p := {
        "resource_changes": [],
        "planned_values": {
            "root_module": {
                "child_modules": [{
                    "resources": [{
                        "address": "module.audit.aws_cloudtrail.existing",
                        "mode": "managed",
                        "type": "aws_cloudtrail",
                        "name": "existing",
                        "values": {
                            "enable_logging": true,
                        },
                    }],
                }],
            },
        },
    }

    count(phase17_security.deny) == 0 with input as p
}

test_cloudtrail_logging_disabled_denied if {
	p := plan_of([
		resource_rc("aws_cloudtrail", "disabled", {
			"enable_logging": false,
		}),
	])
	count(phase17_security.deny) == 1 with input as p
}

test_cloudtrail_logging_missing_denied if {
	p := plan_of([
		resource_rc("aws_cloudtrail", "missing", {}),
	])
	count(phase17_security.deny) == 1 with input as p
}

test_cloudtrail_logging_unknown_denied if {
	p := plan_of([{
		"address": "aws_cloudtrail.unknown",
		"mode": "managed",
		"type": "aws_cloudtrail",
		"change": {
			"actions": ["create"],
			"after": {"enable_logging": true},
			"after_unknown": {"enable_logging": true},
		},
	}])
	count(phase17_security.deny) == 1 with input as p
}

# ---------- Case 6: KMS key rotation ----------

test_kms_rotation_disabled_denied if {
	p := plan_of([
		resource_rc("aws_kms_key", "unsafe", {
			"enable_key_rotation": false,
		}),
		resource_rc("aws_cloudtrail", "secure", {
			"enable_logging": true,
		}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[KMS_ROTATION_DISABLED]")
	}) == 1
}

test_kms_rotation_enabled_allowed if {
	p := plan_of([
		resource_rc("aws_kms_key", "secure", {
			"enable_key_rotation": true,
		}),
		resource_rc("aws_cloudtrail", "secure", {
			"enable_logging": true,
		}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[KMS_ROTATION_DISABLED]")
	}) == 0
}

test_kms_rotation_missing_denied if {
	p := plan_of([
		resource_rc("aws_kms_key", "missing", {}),
		resource_rc("aws_cloudtrail", "secure", {
			"enable_logging": true,
		}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[KMS_ROTATION_DISABLED]")
}

test_kms_rotation_unknown_denied if {
	p := plan_of([
		{
			"address": "aws_kms_key.unknown",
			"mode": "managed",
			"type": "aws_kms_key",
			"name": "unknown",
			"change": {
				"actions": ["create"],
				"after": {
					"enable_key_rotation": true,
				},
				"after_unknown": {
					"enable_key_rotation": true,
				},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {
			"enable_logging": true,
		}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[KMS_ROTATION_DISABLED]")
}

test_kms_delete_only_ignored if {
	p := plan_of([
		{
			"address": "aws_kms_key.deleted",
			"mode": "managed",
			"type": "aws_kms_key",
			"name": "deleted",
			"change": {
				"actions": ["delete"],
				"after": null,
				"after_unknown": {},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {
			"enable_logging": true,
		}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[KMS_ROTATION_DISABLED]")
	}) == 0
}

test_kms_replacement_with_rotation_disabled_denied if {
	p := plan_of([
		{
			"address": "aws_kms_key.replacement",
			"mode": "managed",
			"type": "aws_kms_key",
			"name": "replacement",
			"change": {
				"actions": ["delete", "create"],
				"after": {
					"enable_key_rotation": false,
				},
				"after_unknown": {},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {
			"enable_logging": true,
		}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[KMS_ROTATION_DISABLED]")
}

# Case 7 regression tests: IMDSv2 enforcement.

test_imdsv1_optional_tokens_denied if {
	p := plan_of([
		resource_rc("aws_instance", "unsafe", {
			"metadata_options": [{
				"http_endpoint": "enabled",
				"http_tokens": "optional",
			}],
		}),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[IMDSV1_ENABLED]")
}

test_imdsv2_required_tokens_allowed if {
	p := plan_of([
		resource_rc("aws_instance", "secure", {
			"metadata_options": [{
				"http_endpoint": "enabled",
				"http_tokens": "required",
			}],
		}),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[IMDSV1_ENABLED]")
	}) == 0
}

test_imds_metadata_options_missing_denied if {
	p := plan_of([
		resource_rc("aws_instance", "missing", {}),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[IMDSV1_ENABLED]")
}

test_imds_unknown_http_tokens_denied if {
	p := plan_of([
		{
			"address": "aws_instance.unknown_tokens",
			"mode": "managed",
			"type": "aws_instance",
			"name": "unknown_tokens",
			"change": {
				"actions": ["create"],
				"after": {
					"metadata_options": [{
						"http_endpoint": "enabled",
						"http_tokens": "required",
					}],
				},
				"after_unknown": {
					"metadata_options": [{
						"http_tokens": true,
					}],
				},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[IMDSV1_ENABLED]")
}

test_imds_unknown_http_endpoint_denied if {
	p := plan_of([
		{
			"address": "aws_instance.unknown_endpoint",
			"mode": "managed",
			"type": "aws_instance",
			"name": "unknown_endpoint",
			"change": {
				"actions": ["create"],
				"after": {
					"metadata_options": [{
						"http_endpoint": "enabled",
						"http_tokens": "required",
					}],
				},
				"after_unknown": {
					"metadata_options": [{
						"http_endpoint": true,
					}],
				},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[IMDSV1_ENABLED]")
}

test_imds_unrelated_unknown_metadata_allowed if {
	p := plan_of([
		{
			"address": "aws_instance.unknown_hop_limit",
			"mode": "managed",
			"type": "aws_instance",
			"name": "unknown_hop_limit",
			"change": {
				"actions": ["create"],
				"after": {
					"metadata_options": [{
						"http_endpoint": "enabled",
						"http_tokens": "required",
					}],
				},
				"after_unknown": {
					"metadata_options": [{
						"http_put_response_hop_limit": true,
					}],
				},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[IMDSV1_ENABLED]")
	}) == 0
}

test_imds_delete_only_ignored if {
	p := plan_of([
		{
			"address": "aws_instance.deleted",
			"mode": "managed",
			"type": "aws_instance",
			"name": "deleted",
			"change": {
				"actions": ["delete"],
				"after": null,
				"after_unknown": {},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[IMDSV1_ENABLED]")
	}) == 0
}

test_imds_replacement_with_v1_denied if {
	p := plan_of([
		{
			"address": "aws_instance.replacement",
			"mode": "managed",
			"type": "aws_instance",
			"name": "replacement",
			"change": {
				"actions": ["delete", "create"],
				"after": {
					"metadata_options": [{
						"http_endpoint": "enabled",
						"http_tokens": "optional",
					}],
				},
				"after_unknown": {},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[IMDSV1_ENABLED]")
}

# ---------- Case 8: Lambda permission security ----------

lambda_permission_rc(name, after, after_unknown) := {
	"address": sprintf("aws_lambda_permission.%s", [name]),
	"mode": "managed",
	"type": "aws_lambda_permission",
	"name": name,
	"change": {
		"actions": ["create"],
		"after": after,
		"after_unknown": after_unknown,
	},
}

test_lambda_public_principal_denied if {
	p := plan_of([
		lambda_permission_rc(
			"public", {
				"principal": "*",
				"action": "lambda:InvokeFunction",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[LAMBDA_PERMISSION_TOO_BROAD]")
}

test_lambda_wildcard_action_denied if {
	p := plan_of([
		lambda_permission_rc(
			"wildcard_action", {
				"principal": "123456789012",
				"action": "*",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[LAMBDA_PERMISSION_TOO_BROAD]")
}

test_lambda_unsupported_action_denied if {
	p := plan_of([
		lambda_permission_rc(
			"unsupported_action", {
				"principal": "123456789012",
				"action": "s3:GetObject",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[LAMBDA_PERMISSION_TOO_BROAD]")
}

test_lambda_unknown_action_denied if {
	p := plan_of([
		lambda_permission_rc(
			"unknown_action", {
				"principal": "123456789012",
				"action": "lambda:InvokeFunction",
			},
			{
				"action": true,
			},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[LAMBDA_PERMISSION_TOO_BROAD]")
}

test_lambda_service_without_source_denied if {
	p := plan_of([
		lambda_permission_rc(
			"unscoped_service", {
				"principal": "s3.amazonaws.com",
				"action": "lambda:InvokeFunction",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[LAMBDA_SERVICE_PERMISSION_UNSCOPED]")
}

test_lambda_service_with_source_arn_allowed if {
	p := plan_of([
		lambda_permission_rc(
			"scoped_arn", {
				"principal": "s3.amazonaws.com",
				"action": "lambda:InvokeFunction",
				"source_arn": "arn:aws:s3:::example-bucket",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[LAMBDA_")
	}) == 0
}

test_lambda_service_with_source_account_allowed if {
	p := plan_of([
		lambda_permission_rc(
			"scoped_account", {
				"principal": "events.amazonaws.com",
				"action": "lambda:InvokeFunction",
				"source_account": "123456789012",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[LAMBDA_")
	}) == 0
}

test_lambda_service_with_wildcard_source_arn_denied if {
    p := plan_of([
        lambda_permission_rc(
            "wildcard_source", {
                "principal": "s3.amazonaws.com",
                "action": "lambda:InvokeFunction",
                "source_arn": "arn:aws:s3:::*",
            },
            {},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[LAMBDA_SERVICE_PERMISSION_UNSCOPED]")
}

test_lambda_service_with_wildcard_region_source_arn_denied if {
    p := plan_of([
        lambda_permission_rc(
            "wildcard_region", {
                "principal": "events.amazonaws.com",
                "action": "lambda:InvokeFunction",
                "source_arn": "arn:aws:events:*:123456789012:rule/example",
            },
            {},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[LAMBDA_SERVICE_PERMISSION_UNSCOPED]")
}

test_lambda_service_with_wildcard_account_source_arn_denied if {
    p := plan_of([
        lambda_permission_rc(
            "wildcard_account", {
                "principal": "events.amazonaws.com",
                "action": "lambda:InvokeFunction",
                "source_arn": "arn:aws:events:us-east-1:*:rule/example",
            },
            {},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[LAMBDA_SERVICE_PERMISSION_UNSCOPED]")
}

test_lambda_service_with_malformed_source_account_denied if {
    p := plan_of([
        lambda_permission_rc(
            "malformed_account", {
                "principal": "events.amazonaws.com",
                "action": "lambda:InvokeFunction",
                "source_account": "12345",
            },
            {},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[LAMBDA_SERVICE_PERMISSION_UNSCOPED]")
}

test_lambda_service_with_nonnumeric_source_account_denied if {
    p := plan_of([
        lambda_permission_rc(
            "nonnumeric_account", {
                "principal": "events.amazonaws.com",
                "action": "lambda:InvokeFunction",
                "source_account": "12345678901x",
            },
            {},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[LAMBDA_SERVICE_PERMISSION_UNSCOPED]")
}

test_lambda_unknown_source_account_denied if {
    p := plan_of([
        lambda_permission_rc(
            "unknown_account", {
                "principal": "events.amazonaws.com",
                "action": "lambda:InvokeFunction",
                "source_account": "123456789012",
            },
            {"source_account": true},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[LAMBDA_SERVICE_PERMISSION_UNSCOPED]")
}

test_lambda_specific_account_principal_allowed if {
	p := plan_of([
		lambda_permission_rc(
			"account", {
				"principal": "123456789012",
				"action": "lambda:InvokeFunction",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[LAMBDA_")
	}) == 0
}

test_lambda_missing_principal_denied if {
	p := plan_of([
		lambda_permission_rc(
			"missing_principal", {
				"action": "lambda:InvokeFunction",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[LAMBDA_PERMISSION_TOO_BROAD]")
}

test_lambda_unknown_principal_denied if {
	p := plan_of([
		lambda_permission_rc(
			"unknown_principal", {
				"principal": "123456789012",
				"action": "lambda:InvokeFunction",
			},
			{
				"principal": true,
			},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[LAMBDA_PERMISSION_TOO_BROAD]")
}

test_lambda_unknown_source_arn_denied if {
	p := plan_of([
		lambda_permission_rc(
			"unknown_source", {
				"principal": "s3.amazonaws.com",
				"action": "lambda:InvokeFunction",
				"source_arn": "arn:aws:s3:::example-bucket",
			},
			{
				"source_arn": true,
			},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[LAMBDA_SERVICE_PERMISSION_UNSCOPED]")
}

test_lambda_delete_only_ignored if {
	p := plan_of([
		{
			"address": "aws_lambda_permission.deleted",
			"mode": "managed",
			"type": "aws_lambda_permission",
			"name": "deleted",
			"change": {
				"actions": ["delete"],
				"after": null,
				"after_unknown": {},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[LAMBDA_")
	}) == 0
}

test_lambda_replacement_with_public_principal_denied if {
    rc := lambda_permission_rc(
        "replacement_public",
        {
            "principal": "*",
            "action": "lambda:InvokeFunction",
        },
        {},
    )

    replacement := object.union(rc, {
        "change": object.union(rc.change, {
            "actions": ["delete", "create"],
        }),
    })

    p := plan_of([
        replacement,
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[LAMBDA_PERMISSION_TOO_BROAD]")
}

# Case 10: EBS snapshot public-sharing regression tests.

snapshot_permission_rc(name, after, after_unknown) := {
	"address": sprintf("aws_snapshot_create_volume_permission.%s", [name]),
	"mode": "managed",
	"type": "aws_snapshot_create_volume_permission",
	"name": name,
	"change": {
		"actions": ["create"],
		"after": after,
		"after_unknown": after_unknown,
	},
}

test_ebs_snapshot_replacement_with_public_account_denied if {
    rc := snapshot_permission_rc(
        "replacement_public",
        {
            "account_id": "all",
            "snapshot_id": "snap-0123456789abcdef0",
        },
        {},
    )

    replacement := object.union(rc, {
        "change": object.union(rc.change, {
            "actions": ["delete", "create"],
        }),
    })

    p := plan_of([
        replacement,
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[EBS_SNAPSHOT_PUBLIC_SHARING]")
}

test_ebs_snapshot_specific_account_allowed if {
	p := plan_of([
		snapshot_permission_rc(
			"restricted", {
				"account_id": "123456789012",
				"snapshot_id": "snap-0123456789abcdef0",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[EBS_SNAPSHOT_")
	}) == 0
}

test_ebs_snapshot_missing_account_denied if {
	p := plan_of([
		snapshot_permission_rc(
			"missing", {
				"snapshot_id": "snap-0123456789abcdef0",
			},
			{},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[EBS_SNAPSHOT_PERMISSION_UNVERIFIED]")
}

test_ebs_snapshot_unknown_account_denied if {
	p := plan_of([
		snapshot_permission_rc(
			"unknown", {
				"account_id": "123456789012",
				"snapshot_id": "snap-0123456789abcdef0",
			},
			{
				"account_id": true,
			},
		),
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	some msg in phase17_security.deny with input as p
	startswith(msg, "[EBS_SNAPSHOT_PERMISSION_UNVERIFIED]")
}

test_ebs_snapshot_malformed_account_denied if {
    p := plan_of([
        snapshot_permission_rc(
            "malformed", {
                "account_id": "12345",
                "snapshot_id": "snap-0123456789abcdef0",
            },
            {},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[EBS_SNAPSHOT_PERMISSION_UNVERIFIED]")
}

test_ebs_snapshot_empty_account_denied if {
    p := plan_of([
        snapshot_permission_rc(
            "empty", {
                "account_id": "",
                "snapshot_id": "snap-0123456789abcdef0",
            },
            {},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[EBS_SNAPSHOT_PERMISSION_UNVERIFIED]")
}

test_ebs_snapshot_nonnumeric_account_denied if {
    p := plan_of([
        snapshot_permission_rc(
            "nonnumeric", {
                "account_id": 123456789012,
                "snapshot_id": "snap-0123456789abcdef0",
            },
            {},
        ),
        resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
    ])

    some msg in phase17_security.deny with input as p
    startswith(msg, "[EBS_SNAPSHOT_PERMISSION_UNVERIFIED]")
}

test_ebs_snapshot_delete_only_ignored if {
	p := plan_of([
		{
			"address": "aws_snapshot_create_volume_permission.deleted",
			"mode": "managed",
			"type": "aws_snapshot_create_volume_permission",
			"name": "deleted",
			"change": {
				"actions": ["delete"],
				"after": null,
				"after_unknown": {},
			},
		},
		resource_rc("aws_cloudtrail", "secure", {"enable_logging": true}),
	])

	count({
	msg |
		some msg in phase17_security.deny with input as p
		startswith(msg, "[EBS_SNAPSHOT_")
	}) == 0
}

# D48: dedicated aws_vpc_security_group_ingress_rule coverage

dedicated_ingress_rc(name, actions, after) := {
    "address": sprintf("aws_vpc_security_group_ingress_rule.%s", [name]),
    "mode": "managed",
    "type": "aws_vpc_security_group_ingress_rule",
    "name": name,
    "change": {
        "actions": actions,
        "after": after,
        "after_unknown": {},
    },
}

test_d48_public_ipv4_ssh_denied_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("public_ssh", ["create"], {
            "cidr_ipv4": "0.0.0.0/0",
            "ip_protocol": "tcp",
            "from_port": 22,
            "to_port": 22,
        }),
    ])

    some msg in cloud_security.deny with input as p
    some graph_msg in graph_security.deny with input as p
}

test_d48_public_ipv4_rdp_denied_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("public_rdp", ["create"], {
            "cidr_ipv4": "0.0.0.0/0",
            "ip_protocol": "tcp",
            "from_port": 3389,
            "to_port": 3389,
        }),
    ])

    some msg in cloud_security.deny with input as p
    some graph_msg in graph_security.deny with input as p
}

test_d48_public_ipv6_ssh_denied_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("public_ssh_v6", ["create"], {
            "cidr_ipv6": "::/0",
            "ip_protocol": "tcp",
            "from_port": 22,
            "to_port": 22,
        }),
    ])

    some msg in cloud_security.deny with input as p
    some graph_msg in graph_security.deny with input as p
}

test_d48_public_ipv6_rdp_denied_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("public_rdp_v6", ["create"], {
            "cidr_ipv6": "::/0",
            "ip_protocol": "tcp",
            "from_port": 3389,
            "to_port": 3389,
        }),
    ])

    some msg in cloud_security.deny with input as p
    some graph_msg in graph_security.deny with input as p
}

test_d48_public_ipv4_all_protocols_denied_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("public_all", ["create"], {
            "cidr_ipv4": "0.0.0.0/0",
            "ip_protocol": "-1",
        }),
    ])

    some msg in cloud_security.deny with input as p
    some graph_msg in graph_security.deny with input as p
}

test_d48_public_ipv6_all_protocols_denied_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("public_all_v6", ["create"], {
            "cidr_ipv6": "::/0",
            "ip_protocol": "-1",
        }),
    ])

    some msg in cloud_security.deny with input as p
    some graph_msg in graph_security.deny with input as p
}

test_d48_restricted_ssh_allowed_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("restricted_ssh", ["create"], {
            "cidr_ipv4": "10.20.0.0/16",
            "ip_protocol": "tcp",
            "from_port": 22,
            "to_port": 22,
        }),
    ])

    count(cloud_security.deny) == 0 with input as p
    count(graph_security.deny) == 0 with input as p
}

test_d48_public_https_allowed_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("public_https", ["create"], {
            "cidr_ipv4": "0.0.0.0/0",
            "ip_protocol": "tcp",
            "from_port": 443,
            "to_port": 443,
        }),
    ])

    count(cloud_security.deny) == 0 with input as p
    count(graph_security.deny) == 0 with input as p
}

test_d48_public_ssh_replacement_denied_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("public_ssh_replacement", ["delete", "create"], {
            "cidr_ipv4": "0.0.0.0/0",
            "ip_protocol": "tcp",
            "from_port": 22,
            "to_port": 22,
        }),
    ])

    some msg in cloud_security.deny with input as p
    some graph_msg in graph_security.deny with input as p
}

test_d48_deleted_ingress_rule_ignored_by_both_packages if {
    p := plan_of([
        dedicated_ingress_rc("deleted", ["delete"], null),
    ])

    count(cloud_security.deny) == 0 with input as p
    count(graph_security.deny) == 0 with input as p
}
