# Custom SAST Rule Pack: Design

Date: 2026-11-26
Status: draft, awaiting approval

## Intent

A portfolio project that makes these two resume bullets true and demonstrable:

> - Authored custom Semgrep rules and CodeQL queries for Python (FastAPI) and Java (Spring Boot) covering SQL injection, SSRF, missing authorization checks, insecure deserialization, and secrets in logs, with test fixtures to keep false positives low.
> - Packaged the rules as a reusable GitHub Actions workflow emitting SARIF to GitHub code scanning, so findings surface inline on pull requests with fix guidance.

The owner is learning SAST through this project, so the code and rules should be readable and the README should explain decisions. Success means the project is finished: every item under "Done" below works and can be shown.

## Done

The project is done when all 6 goals below work and can be shown, and:
- `semgrep --test` and `codeql test run` pass in the rule pack's CI.
- The demo PR shows at least one Semgrep alert and one CodeQL alert inline, each with fix guidance.
- Every finding on the 2 public repos has been checked by hand. Each false positive is either removed by tuning the rule or explained in the README results table. There is no numeric target.

## Goals

1. Custom Semgrep rules for 5 vulnerability classes × 2 stacks (FastAPI, Spring Boot).
2. Custom CodeQL queries for the cases Semgrep Community Edition handles poorly: data flow across files and functions. There is no requirement to cover every class in both tools.
3. A test fixture for every rule and query, run in CI, with cases that must be flagged and cases that must not be.
4. A reusable GitHub Actions workflow (`workflow_call`) that runs both tools and uploads SARIF to GitHub code scanning.
5. A demo repo that calls the workflow by version tag, plus one open demo PR showing inline alerts with fix guidance.
6. A README with results on the demo apps and on 2 real public repos (false-positive check).

## Non-goals

- Linking multiple repos into one service, or AI-based triage. This is the owner's planned next project. Nothing here should block it, but nothing is built for it.
- Languages other than Python and Java. Frameworks other than FastAPI and Spring Boot.
- Copying or redistributing rules from the Semgrep Registry. The Semgrep Rules License forbids it, and the pack must be 100% original.
- Semgrep Pro, Semgrep AppSec Platform, paid GitHub features, self-hosted runners.
- Polished, production-quality demo apps.

## Anti-goals (a failure even if it technically works)

- Any recurring cost. Both repos are public and use only free tools.
- Rules so noisy they flag most of the code in a well-written public repo.
- The rule pack's CI flagging its own test fixtures in code scanning.
- Real secrets anywhere in either repo. Fixtures use obviously fake values (e.g. `AKIAFAKEFAKEFAKEFAKE`).

## Constraints

- Owner develops on Windows 11. Semgrep's native Windows support is still maturing; WSL or Docker is the fallback for local runs. CI runs on `ubuntu-latest`.
- GitHub code scanning for a repo is free only when the repo is public.
- Custom Semgrep rules must be original work.
- CodeQL custom queries need a CodeQL pack (`qlpack.yml`) and are tested with `codeql test run` (`.expected` files).

## Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| **A. One repo** (rules, apps and workflow together) | Simplest, but "reusable" is never demonstrated, and the workflow must exclude its own fixtures | Rejected |
| **B. Two repos**: `sast-rule-pack` (rules + reusable workflow) and `sast-demo-apps` (calls it via `uses: …@v1`) | Two repos plus version tagging, but reusability is proven the way companies use it, and the demo PR is clean | **Chosen by owner** |
| C. Package as a GitHub Action (composite or Docker) | More packaging work, no portfolio gain | Dropped |

## Decided

### Repo layout

Both repos sit side by side in the workspace folder, each with its own git history.

```
sast-rule-pack/
  semgrep/
    python/   <rule>.yaml + <rule>.py      (test fixture, same base name)
    java/     <rule>.yaml + <rule>.java
  codeql/
    python/   qlpack.yml, queries/*.ql, test/<query>/ (code + .expected)
    java/     qlpack.yml, queries/*.ql, test/<query>/
  .github/workflows/
    sast.yml       reusable workflow (on: workflow_call)
    ci.yml         tests the pack itself: semgrep --test, codeql test run
  docs/
  README.md

sast-demo-apps/
  fastapi-app/
  spring-app/
  .github/workflows/sast.yml   one job: uses: <owner>/sast-rule-pack/.github/workflows/sast.yml@v1
  README.md
```

### Vulnerability coverage

| Class | CWE | FastAPI source → sink | Spring Boot source → sink |
|---|---|---|---|
| SQL injection | CWE-89 | route param → `cursor.execute`, `text()`, project's `run_sql()` helper | `@RequestParam`/`@PathVariable` → `JdbcTemplate.query*`, `Statement.execute*`, string-built JPQL |
| SSRF | CWE-918 | route param → `requests`/`httpx` get/post | request param → `RestTemplate`, `WebClient`, `new URL(...).openConnection()` |
| Insecure deserialization | CWE-502 | request data → `pickle.loads`, `yaml.load` without SafeLoader | request body/stream → `ObjectInputStream.readObject` |
| Secrets in logs | CWE-532 | variable/attribute named like password, token, secret, api_key → `logging`/`logger` calls, including f-strings | same names → SLF4J/Log4j `log.*` calls |
| Missing authorization | CWE-862 | route handler with no project auth dependency (`Depends(get_current_user)` or equivalent) | `@*Mapping` handler with no `@PreAuthorize`/`@Secured` on method or class |

Semgrep covers all 10 cells. CodeQL queries import GitHub's standard CodeQL libraries for sources and data flow (e.g. `RemoteFlowSource`, `TaintTracking`). That is the normal, licensed way to write CodeQL, and the originality rule applies only to Semgrep rules. The custom queries add value by modelling sinks the defaults don't know, such as project helpers and string-built JPQL. The workflow runs **only the custom packs, not GitHub's default suite**, so every alert comes from this pack. CodeQL covers at least 3 queries where data crosses files or functions:
1. Java SQL injection, controller → service → repository.
2. Java SSRF, controller → helper class.
3. Python SQL injection, route → `run_sql()` helper in another module.

### Rule quality bar

- Every rule has metadata: `cwe`, `owasp`, `confidence`, `references`.
- Every message says what is wrong and how to fix it, with a one-line safe example. This text appears on the PR.
- Rule IDs follow `<lang>-<framework>-<class>-<variant>`, e.g. `python-fastapi-sqli-fstring`.
- Every rule's fixture has ≥2 `ruleid:` (must flag) cases and ≥2 `ok:` (must not flag) cases. The `ok:` cases include the realistic safe fix (parameterized query, allow-listed URL, `yaml.safe_load`, an auth dependency present).
- **Missing-authorization rules must not fire on apps that have no auth scheme at all.** Otherwise every route in Spring PetClinic would be flagged. The rule is scoped to files that use the project's auth mechanism: Python files that import or define the auth dependency, Java controllers in a codebase that uses method security. The builder picks the exact scoping technique and documents its limit in the rule's comment.
- **Project helpers are recognized by common patterns built into the rules, not by configuration** (owner's choice). Rules match typical names and shapes, not only the demo apps' names:
  - auth: parameters or dependencies matching `current_user`/`CurrentUser`, `Depends(...)` on an auth-like name, and router-level `dependencies=[...]`; in Java, `@PreAuthorize`/`@Secured`/`@RolesAllowed`
  - SQL helpers: `run_sql`/`execute_sql`/`raw_query`-style names.
  
  They must work on both the demo apps and `full-stack-fastapi-template` (which uses an `Annotated` alias `CurrentUser` and router-level dependencies). The README has a "Customize for your codebase" section showing where to add a project's own names. The workflow has no settings for this.
- **Intentionally public routes** (login, signup, health) are suppressed with an inline `# nosemgrep: <rule-id> -- public endpoint` comment (`// nosemgrep` in Java). The README documents this. Public-repo results count these as suppressed rather than as false positives, and the table says so.

### Reusable workflow (`sast.yml`)

- Trigger: `on: workflow_call`. Inputs: `rules-ref` (the rule-pack ref to check out, default `v1`; needed because a called workflow cannot reliably detect its own ref), `python-paths`, `java-paths`, and whether to run CodeQL.
- Permissions: `contents: read`, `security-events: write`.
- Semgrep job: check out the caller's repo, check out `sast-rule-pack` at `rules-ref` into a subfolder, `pip install semgrep==<pinned>`, `semgrep scan --config <pack>/semgrep --sarif --output semgrep.sarif`, upload with `github/codeql-action/upload-sarif` (`category: semgrep`). The job does not fail on findings; code scanning handles alerts.
- CodeQL job: matrix over `python` and `java`. Uses `github/codeql-action/init` with the custom packs from the checked-out rule pack, then `analyze`. Java uses `build-mode: none`, so the caller needs no build setup.

### Rule pack CI (`ci.yml`)

Runs on every push and PR: `semgrep --test semgrep/` and `codeql test run codeql/`. It does **not** upload SARIF, so fixtures never appear as alerts.

### Demo apps

- Small and readable: about 5–10 endpoints per app, a vulnerable and a safe version for each class.
- FastAPI app: SQLite. A custom `get_current_user` dependency. A `run_sql()` helper in `db.py` so the cross-module flow exists.
- Spring app: H2 in-memory database, method security with `@PreAuthorize`, controller → service → repository layers so the cross-file flow exists.
- Both apps run locally with one command each (`uvicorn …`, `mvn spring-boot:run`). Nothing external is needed.
- Demo PR: a branch adding one new vulnerable endpoint, left open. A screenshot of the inline alert goes in the README.

### Public-repo false-positive check

- Targets: `fastapi/full-stack-fastapi-template` and `spring-projects/spring-petclinic`, pinned to a recorded commit SHA. They are cloned locally, never forked or modified.
- Run Semgrep and CodeQL locally, triage every finding as a true or false positive, and tune rules where a false positive reveals a rule flaw.
- The README holds a results table: repo, commit, findings per rule, true/false positives, and what was tuned.

### Publishing

Everything is built and tested locally first: Semgrep tests, CodeQL tests, local scans. When GitHub is needed (workflow runs, code scanning, the demo PR), the owner creates the two public repos and hands over the details. Until then, the workflow files are written but not yet exercised. The builder asks before each push, tag and PR.

### Versioning

`sast-rule-pack` uses tags `v1.0.0` plus a moving `v1` tag. The demo repo pins `@v1`.

## Left to the builder

- Exact Semgrep patterns, and the choice between taint mode and pattern mode per rule.
- How missing-authorization rules are scoped (within the rule above).
- Exact Semgrep and CodeQL CLI versions to pin.
- Demo app endpoint names and data model.
- Whether local public-repo scans are a script or documented commands.
- README structure.
