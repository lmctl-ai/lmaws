# lmaws agent guide

lmaws is an AWS read-only inventory and safely owned test-resource tool for lmscript, built on the AWS SDK for Java v2 (Maven, GraalVM native image).

- Durable memory: start at [durable-memory/index.md](durable-memory/index.md). Architecture is chapter 01, build and test is chapter 02, release status and open items is chapter 05.
- Build and test: `bash test.sh` (JVM, fake endpoints, examples). CI is `.github/workflows/ci.yml` (push to main builds, tests and releases).
- Live AWS: `.github/workflows/live-aws.yml` is dispatch-only. Do not touch AWS, credentials or secrets from an agent session; see chapter 03.
- No secrets in the repo, logs or memory. Never force-push.
