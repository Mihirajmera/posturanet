# Running PosturaNet across an AWS Organization

Each PosturaNet run reads **one AWS account** with that account's read-only role. To cover an
Organization, run it once per account. In GitHub Actions that is a matrix: one job per account,
each with its own role, each opening its own fix PRs. Nothing is shared between jobs and nothing
leaves your CI.

## 1. Create the role in each account

```bash
posturanet init > policy.json   # the read-only policy; add --s3-bucket for state and access-log buckets
```

Create a role from `policy.json` in every account you want covered, trusted by your GitHub OIDC
provider. Name it the same everywhere (for example `posturanet-readonly`) so the workflow can
build the ARN from the account id.

## 2. The workflow

Copy to `.github/workflows/posturanet-org.yml` in the repository that holds the Terraform (or
CloudFormation, CDK or Pulumi) for those accounts. Edit the account list.

```yaml
name: PosturaNet (all accounts)
on:
  schedule:
    - cron: "0 7 * * 1"   # weekly
  workflow_dispatch:

permissions:
  contents: write        # push posturanet/... branches
  pull-requests: write   # open the fix PRs
  id-token: write        # AWS OIDC

jobs:
  fix:
    runs-on: ubuntu-latest
    strategy:
      fail-fast: false     # one account's stop must not hide the others
      max-parallel: 4
      matrix:
        account: ["111111111111", "222222222222", "333333333333"]
    steps:
      - uses: actions/checkout@v4
      - uses: hashicorp/setup-terraform@v3
        with:
          terraform_wrapper: false
      - uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: arn:aws:iam::${{ matrix.account }}:role/posturanet-readonly
          aws-region: us-east-1
      - run: pip install posturanet
      - name: Failed Security Hub findings for this account
        run: |
          aws securityhub get-findings --max-items 1000 --output json --filters '{
            "AwsAccountId":[{"Value":"${{ matrix.account }}","Comparison":"EQUALS"}],
            "ComplianceStatus":[{"Value":"FAILED","Comparison":"EQUALS"}],
            "RecordState":[{"Value":"ACTIVE","Comparison":"EQUALS"}]}' > findings.json
      - name: Fix PRs
        env:
          GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          posturanet findings list findings.json --all
          posturanet findings split findings.json --out split/
          for f in split/*.json; do
            [ -e "$f" ] || continue
            posturanet fix "$f" --open-pr || true   # a stop is reported in the log; carry on
          done
      - name: Summary for this account
        if: always()
        run: posturanet findings list findings.json --format json > summary-${{ matrix.account }}.json
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: posturanet-${{ matrix.account }}
          path: summary-${{ matrix.account }}.json
```

Notes:

- **Delegated administrator.** If Security Hub aggregates findings in one admin account, you
  can pull every account's findings there with the `AwsAccountId` filter, but each `fix` still
  needs the role in the account that owns the resource, because evidence (flow logs, IAM
  last-accessed, S3 access logs) is read where the resource lives.
- **Several regions.** Add `region` to the matrix and pass it to `aws-region`.
- **PR limits and duplicates.** Each finding gets at most one open PR (the idempotency key),
  so reruns update the existing PR instead of opening another. `delivery.max_open_prs` in
  `.posturanet.yml` caps the total.
- **One summary across accounts.** Download the `posturanet-*` artifacts and merge the JSON
  files; each row carries the finding id (a Security Hub ARN names the account) and control.

## Limits today

- One account per run. A built-in `aws.accounts` list with one merged summary is planned, not
  built.
- The matrix runs in your CI, so its cost and concurrency are your runner's.
