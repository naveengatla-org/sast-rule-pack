# sast-rule-pack

Custom **Semgrep rules** and **CodeQL queries** for **Python (FastAPI)** and **Java (Spring Boot)**,
packaged as a **reusable GitHub Actions workflow** that uploads SARIF to GitHub code scanning, so
findings appear inline on pull requests with fix guidance.

Covers SQL injection, SSRF, missing authorization, insecure deserialization and secrets in logs.
Every rule has test fixtures that keep false positives low, and the pack was checked against two
real open-source projects ([results](#results)).

All rules and queries are original work.

**See it on a pull request:** [sast-demo-apps PR #1](https://github.com/naveengatla/sast-demo-apps/pull/1)

![Inline Semgrep and CodeQL alerts on a pull request](https://raw.githubusercontent.com/naveengatla/sast-demo-apps/main/docs/demo-pr.png)

## Rules

| Class | CWE | Semgrep (Python) | Semgrep (Java) |
|---|---|---|---|
| SQL injection | CWE-89 | `python-fastapi-sqli-taint` | `java-spring-sqli-taint` |
| SSRF | CWE-918 | `python-fastapi-ssrf-taint` | `java-spring-ssrf-taint` |
| Insecure deserialization | CWE-502 | `python-fastapi-deser-untrusted` | `java-spring-deser-objectinputstream` |
| Secrets in logs | CWE-532 | `python-fastapi-secrets-in-logs-sensitive-name` | `java-spring-secrets-in-logs-sensitive-name` |
| Missing authorization | CWE-862 | `python-fastapi-missing-auth-route` | `java-spring-missing-auth-handler` |

CodeQL queries cover what Semgrep Community Edition can't see, which is data flowing across files and functions:

| Query ID | What it finds |
|---|---|
| `sast-pack/java/sqli-cross-layer` | Request input → controller → service → repository → raw SQL (JDBC, JPA, `rawQuery`-style helpers) |
| `sast-pack/java/ssrf-helper` | Request input → an HTTP helper class in another file → `RestTemplate`/`WebClient`/`URL`, with an allow-list barrier |
| `sast-pack/python/sqli-run-sql-helper` | FastAPI input → a project `run_sql`/`execute_sql`/`raw_query` helper in another module |

**Why both tools?** Semgrep rules look like the code they match, so they're quick to write and
read, but taint tracking in Community Edition stays inside one file. CodeQL builds a database
of the code and follows data across classes and modules. The workflow runs **only these custom
queries** (`disable-default-queries: true`), so every alert comes from this pack.

## Usage

In any repo (public repos get code scanning for free):

```yaml
# .github/workflows/sast.yml
name: SAST
on: [pull_request, push, workflow_dispatch]
permissions:
  contents: read
  security-events: write
  actions: read
jobs:
  sast:
    uses: naveengatla-org/sast-rule-pack/.github/workflows/sast.yml@v1
    # with:
    #   run-codeql: false                # Semgrep only
```

CodeQL languages with no files in your repo are skipped automatically, with a notice in the log,
so a Python-only repo works without any settings.

| Input | Default | Meaning |
|---|---|---|
| `rules-ref` | `v1` | Rule-pack ref to scan with. Keep it equal to the `@ref` you call. |
| `rules-repo` | `naveengatla-org/sast-rule-pack` | Set this if you use a fork of the pack. |
| `run-codeql` | `true` | Also run the CodeQL queries. |
| `codeql-languages` | `'["python","java"]'` | JSON list of languages to analyze. Languages with no files are skipped. |

The workflow never fails the build because of findings. They become code scanning alerts, which
you can make required in branch protection if you want.

## Customize for your codebase

The rules recognize common names out of the box. If your project names things differently, add
your names to these regexes:

| What | Where | Default names |
|---|---|---|
| Raw-SQL helpers (Python) | `semgrep/python/python-fastapi-sqli-taint.yaml`, `$HELPER` regex; `codeql/python/queries/SqliRunSqlHelper.ql`, `isSqlHelperCall` | `run_sql`, `execute_sql`, `raw_query` |
| Raw-SQL helpers (Java) | `codeql/java/queries/SqliCrossLayer.ql`, `isSqlHelper` | `runSql`, `executeSql`, `rawQuery` (any case, `_` optional) |
| Auth dependency (FastAPI) | `semgrep/python/python-fastapi-missing-auth-route.yaml`, `$AUTHNAME` and `$...PARAMS` regexes | `Depends(...)` or `Security(...)` on `get_current_user`, `get_current_active_user` (any `current…user`), `*auth*`, `*login*`, `verify*`, `require*`, `*superuser*`, `*principal*`; a `: CurrentUser`-style type; `APIRouter(dependencies=...)`, `FastAPI(dependencies=...)` |
| Auth annotations (Spring) | `semgrep/java/java-spring-missing-auth-handler.yaml` | `@PreAuthorize`, `@Secured`, `@RolesAllowed` |
| Allow-list names (SSRF) | both `*-ssrf-taint.yaml`; `SsrfHelper.ql`, `allowListCheck` | collections named `*allow*`, `*whitelist*`, `*permitted*`, `*trusted*` |
| Secret-looking names | both `*-secrets-in-logs-*.yaml` | `password`, `passwd`, `secret`, `token`, `api_key`, `credential`, `private_key` |

## Suppressing intentionally public endpoints

Login, signup and health checks are meant to be reachable without auth. Mark them on the line
before the route:

```python
# nosemgrep: python-fastapi-missing-auth-route -- public endpoint
@router.post("/login")
```

```java
// nosemgrep: java-spring-missing-auth-handler -- public endpoint
@PostMapping("/login")
```

Always write the reason after `--`, so a reviewer can tell a deliberate exception from a hidden finding.

## Running the tests locally

Tool versions are pinned in [TOOLS.md](TOOLS.md).

```powershell
python -m venv .venv; .venv\Scripts\pip install -r requirements-dev.txt

# On Windows, set PYTHONUTF8=1 first for `semgrep scan` (Semgrep's console output needs UTF-8):
#   $env:PYTHONUTF8 = "1"
# Semgrep fixtures. On Windows use the wrapper (works around a Semgrep settings-file race):
powershell -ExecutionPolicy Bypass -File scripts\test-semgrep.ps1 semgrep
# Linux/macOS: semgrep --test semgrep/

# "No auth scheme" apps must produce zero findings:
semgrep scan --error --config semgrep/python semgrep/python/noauth/
semgrep scan --error --config semgrep/java semgrep/java/noauth/

# CodeQL query tests (needs JDK 17 on PATH for the Java tests):
codeql pack install codeql/java/queries; codeql pack install codeql/java/test
codeql pack install codeql/python/queries; codeql pack install codeql/python/test
codeql test run codeql/java/test codeql/python/test
```

How the fixtures work: next to `rule.yaml` is `rule.py` (or `.java`), where `# ruleid: <id>` means
the next line **must** be reported and `# ok: <id>` means it **must not**. CodeQL tests compare
query output with a hand-checked `.expected` file. CI ([ci.yml](.github/workflows/ci.yml)) runs all
of this and never uploads SARIF, because the fixtures are vulnerable on purpose.

## Results

### Demo apps ([sast-demo-apps](https://github.com/naveengatla/sast-demo-apps))

| App | Planted bugs | Semgrep caught | Unexpected | CodeQL |
|---|---|---|---|---|
| FastAPI | 5 same-file + 1 cross-module | 5 / 5 | 0 | 1 / 1 cross-module SQLi (route → `services` → `db.run_sql`) |
| Spring Boot | 5 same-file + 2 cross-file | 5 / 5 | 0 | 2 / 2 cross-file (SQLi, SSRF), plus the 2 same-file ones |

Semgrep can't follow the cross-file bugs; only CodeQL catches them. That is the reason the pack
uses both tools.

### Real open-source projects (false-positive check)

Each finding was checked by hand.

| Repo | Commit | Tool | Findings | True pos. | False pos. | Would be suppressed | Notes |
|---|---|---|---|---|---|---|---|
| [fastapi/full-stack-fastapi-template](https://github.com/fastapi/full-stack-fastapi-template) | `f8c6c14` | Semgrep | 5 | 0 | 0 | 5 | All 5 are intentionally public routes (login, password recovery/reset, signup, health). Routes using `CurrentUser` or router-level `dependencies=[...]` are correctly not reported. |
| | | CodeQL | 0 | 0 | 0 | 0 | Queries are SQLModel ORM calls, with no raw-SQL helpers, so 0 is correct. |
| [spring-projects/spring-petclinic](https://github.com/spring-projects/spring-petclinic) | `3aae6cc` | Semgrep | 0 | 0 | 0 | 0 | No auth scheme, so the missing-auth rule correctly stays quiet. |
| | | CodeQL | 0 | 0 | 0 | 0 | Spring Data JPA repositories only, and no outgoing HTTP calls, so 0 is correct. |

**Tuning that came out of this check:**
- **SSRF (Python).** The first version treated any variable named like `session` as an HTTP
  client. That flagged 3 SQLAlchemy `session.delete(item)` calls in the template. HTTP clients
  are now recognized by how they are created (`requests.Session()`, `httpx.Client()`,
  `httpx.AsyncClient()`), not by name. Fixture cases were added for both directions.
- **SQLi (Python)** (found on the demo app). A module-qualified helper call `db.run_sql(...)`
  was missed. The helper regex now accepts a `module.` or `object.` prefix.
- **`nosemgrep` on GitHub** (found on the first real run, v1.0.1). Semgrep keeps suppressed
  findings in its SARIF, marked `suppressions`, and code scanning still opened alerts for them.
  The workflow now drops suppressed results before upload.

**Fixes from the final code review**, each with a fixture case that failed first:
- **SQLi (Python):** SQLAlchemy 2.0 builders (`select(...).where(...)`, `update(...).values(...)`)
  were reported, because route parameters tainted the query object. These builders bind values
  as parameters, so they are now sanitizers.
- **Missing auth (Python):** FastAPI's tutorial names were reported: `get_current_active_user`,
  `Security(...)`, and app-level `FastAPI(dependencies=[...])`. All three are now recognized.
  A path parameter called `current_user_id` no longer counts as auth.
- **SQLi and SSRF (Java, Semgrep and CodeQL):** Spring 6.1+ `JdbcClient.sql(...)` and
  `RestClient...uri(...)` were missed. They are now sinks.

## Known limits

These are marked `shortcut:` in the rule files:
- **Missing auth is scoped per file.** A route file that imports no auth name is skipped, and
  router-level dependencies are only seen when the router is created in the same file. Spring
  `SecurityFilterChain` URL rules are not read.
- **Python SSRF clients** passed in as parameters or globals aren't tracked. Neither are
  `requests.request("GET", url)` and `client.stream(...)`, because the URL is their second argument.
- **SSRF allow-list guards** count as sanitizers even if the `if` body doesn't raise or return.
- **Secrets in logs** is name-based, so ID-like names (`token_id`, `tokenId`) are reported too.
- **Java missing auth** knows `@PreAuthorize`, `@Secured` and `@RolesAllowed`, but not
  `@PostAuthorize` or custom meta-annotations (e.g. `@IsAdmin`). Mark those with `nosemgrep`
  or add them to the rule.
- **Python deserialization** doesn't cover `yaml.unsafe_load`, `yaml.load_all`, `pickle.Unpickler`
  or `dill.load`/`marshal.load`.
- **On Windows,** Semgrep 1.187.0 has a settings-file race when running tests in parallel, which
  `scripts/test-semgrep.ps1` works around. CI on Linux doesn't need the workaround.

## Layout

```
semgrep/python/, semgrep/java/   rule.yaml + fixture with the same name; noauth/ = negative controls
codeql/<lang>/queries/           query pack (sast-pack/<lang>-queries)
codeql/<lang>/test/              test pack: sources + .qlref + .expected (Java uses source stubs in stubs/)
.github/workflows/sast.yml       reusable workflow (workflow_call)
.github/workflows/ci.yml         tests for the pack itself
```
