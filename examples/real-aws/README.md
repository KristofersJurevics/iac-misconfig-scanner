# Plans captured from real `terraform plan` runs

The plans in `../vulnerable` and `../hardened` are modelled by hand in `tools/build_examples.py`. These two
are not. They are the AWS half of the same configurations, planned by Terraform itself:

| | |
|---|---|
| Terraform | 1.9.1 |
| Provider | `hashicorp/aws` 5.100.0 |
| Credentials | mock values with `skip_credentials_validation`, `skip_requesting_account_id`, `skip_metadata_api_check` (see `provider.tf`). Planning resources that do not exist yet makes no AWS API calls, so no account is involved. |
| Result | `vulnerable`: 9 findings, the same 9 AWS findings the hand-built plan gives. `hardened`: 0 findings, including the security group inside `module.network`. |

`tests/test_real_plans.py` asserts those results on every CI run.

## Recapturing

```bash
cd examples/real-aws/vulnerable        # or hardened
terraform init
terraform plan -refresh=false -out tfplan
terraform show -json tfplan > tfplan.json
rm tfplan
```

Never run `terraform apply` here. The provider block points at mock credentials on purpose.

The Azure half is not here yet. The azurerm provider tries to authenticate even for a plan, and I do not
want a test that depends on a signed-in Azure CLI. Getting an azurerm plan without real credentials is an
open issue.
