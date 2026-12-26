# CI only: point the sandbox at a local moto server instead of AWS. ci/smoke.sh copies this next
# to main.tf in a temp copy of the sandbox. Never copy it into a repo that talks to real AWS.
provider "aws" {
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true
  s3_use_path_style           = true

  endpoints {
    ec2  = "http://127.0.0.1:5055"
    iam  = "http://127.0.0.1:5055"
    logs = "http://127.0.0.1:5055"
    s3   = "http://127.0.0.1:5055"
    ssm  = "http://127.0.0.1:5055"
    sts  = "http://127.0.0.1:5055"
  }
}
