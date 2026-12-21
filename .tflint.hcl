# Local tflint config. The bundled terraform ruleset needs no network access.
# Only the built-in Terraform ruleset is enabled; the AWS ruleset is not configured.
config {
  call_module_type = "local"
}

plugin "terraform" {
  enabled = true
  preset  = "recommended"
}
