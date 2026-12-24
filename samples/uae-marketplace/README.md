# Dunes Properties: fictional demo platform

**Dunes Properties is a made-up company.** These files describe a fictional UAE property marketplace and are
deliberately insecure. They are not based on, and say nothing about, any real company's systems.

| Layer | Files |
|---|---|
| AWS (me-central-1, UAE) via Terraform | `terraform/` : VPC security groups, S3 bucket for tenancy contracts and Emirates ID scans, RDS PostgreSQL, EKS, IAM |
| Kubernetes on EKS | `k8s/listings-api.yaml` |
| Go listings API, Node.js enquiries API | `services/*/Dockerfile`, `go.mod`, `package-lock.json` |
| GitHub Actions | `.github/workflows/` : pull request checks and production deployment |

- `baseline/` : the platform before the assessment (score F)
- `remediated/` : the same platform after the recommended fixes

Try it:

```bash
cd backend
python -m app.cli.main scan ../samples/uae-marketplace/baseline --profile full --pdf dunes-baseline.pdf
python -m app.cli.main scan ../samples/uae-marketplace/baseline --profile cicd
python -m app.cli.main scan ../samples/uae-marketplace/remediated --fail-on high
```

The lockfiles contain old package versions with published CVEs. Dependency findings need Trivy installed.
