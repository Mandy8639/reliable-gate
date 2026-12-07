# Terraform model: demo site hosting

The live demo is served by GitHub Pages from `docs/`. This module
models the same static hosting in an AWS shape, as a small,
reviewable infrastructure artefact:

- `aws_s3_bucket` for the static demo artefacts
- versioning enabled, so a bad publish can roll back
- server-side encryption by default (AES256)
- a public access block with every setting on (the bucket is
  private; a distribution would front it, not open it)
- a bucket policy whose only statement denies non-TLS requests

Nothing here is ever applied. There is no backend block, no
`apply` step in CI, and no credentials are configured. CI runs
`terraform init -backend=false`, `terraform validate`, and
`terraform fmt -check` on every push to main (see the
`appsec-infra` job in `.github/workflows/tests.yml`), which proves
the module is well formed and consistently formatted, and nothing
more. Treat any plan or apply against a real account as out of
scope for this exercise.
