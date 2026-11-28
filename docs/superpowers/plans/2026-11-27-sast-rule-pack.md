# Custom SAST Rule Pack Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build original Semgrep rules and CodeQL queries for FastAPI and Spring Boot (SQLi, SSRF, missing auth, insecure deserialization, secrets in logs), with test fixtures, a reusable GitHub Actions workflow that uploads SARIF, demo apps, and a false-positive check against 2 public repos.

**Architecture:** There are two sibling git repos in the workspace:
- `sast-rule-pack/` holds the rules, the queries, their tests, the reusable `sast.yml` workflow and its own `ci.yml`.
- `sast-demo-apps/` holds a FastAPI app and a Spring Boot app with planted bugs. Its workflow calls the reusable one via `uses: …@v1`.

Semgrep fixtures act as the tests: `# ruleid:` / `# ok:` annotations checked by `semgrep --test`. CodeQL queries are tested with `codeql test run` against `.expected` files.

**Tech Stack:** Semgrep CE (pip), CodeQL CLI bundle, Python 3.12 + FastAPI, Java 17 + Spring Boot 3 (Maven wrapper), GitHub Actions (`workflow_call`, `github/codeql-action` v3).

**Spec:** `sast-rule-pack/docs/superpowers/specs/2026-11-26-sast-rule-pack-design.md`

## Global Constraints

- Both repos public, free tools only; no Semgrep Pro / AppSec Platform, no paid GitHub features, no self-hosted runners.
- Custom Semgrep rules are 100% original; never copy from the Semgrep Registry (Semgrep Rules License).
- CodeQL queries may import GitHub's standard CodeQL libraries (`RemoteFlowSource`, `TaintTracking`, …).
- No real secrets anywhere; fixtures use obviously fake values like `AKIAFAKEFAKEFAKEFAKE`.
- Rule IDs follow `<lang>-<framework>-<class>-<variant>`.
- Every rule: metadata `cwe`, `owasp`, `confidence`, `references`; the message says what is wrong and how to fix it, with a one-line safe example.
- Every rule fixture: ≥2 `ruleid:` cases and ≥2 `ok:` cases; `ok:` cases include the realistic safe fix.
- Missing-auth rules must not fire on apps with no auth scheme at all.
- Project helpers are recognized by common built-in patterns, not configuration (auth: `current_user`/`CurrentUser`, `Depends(<auth-like name>)`, router-level `dependencies=[...]`, `@PreAuthorize`/`@Secured`/`@RolesAllowed`; SQL helpers: `run_sql`/`execute_sql`/`raw_query`).
- Public routes are suppressed with `# nosemgrep: <rule-id> -- public endpoint` (`// nosemgrep: …` in Java).
- The workflow runs only the custom CodeQL packs (`disable-default-queries: true`).
- The reusable workflow never fails the job on findings; `ci.yml` never uploads SARIF.
- Local first. **Ask the owner before any `git push`, tag push or PR.** Local `git commit` is fine.
- Dev machine is Windows 11 (PowerShell); CI runs on `ubuntu-latest`.

## Review Focus

1. **`async def` route handlers.** FastAPI apps mix `def` and `async def`. Every Python rule must flag both. Pinned by a `ruleid:` case on an `async def` handler in each Python fixture (Tasks 2–6).
2. **`APIRouter` and the FastAPI template's auth style** (`@router.get`, `CurrentUser` as an `Annotated` alias, `APIRouter(dependencies=[Depends(...)])`). These must be matched and must not cause false alarms. Pinned in Task 6's fixture.
3. **Class-level Java security annotations.** A controller with `@PreAuthorize` on the class has protected methods. Pinned in Task 11's fixture.
4. **Caller repo with only one language.** A Python-only caller must not fail the CodeQL Java job. Pinned by the `codeql-languages` input and verification in Task 16.
5. **Rule-pack fixtures leaking into a caller's scan.** The pack is checked out inside the caller's workspace, and its intentionally vulnerable fixtures must never become alerts. Pinned by the exclude flag / `paths-ignore` and the local check in Task 19.

---

## File Structure

```
<workspace>/
  sast-rule-pack/                     (git repo)
    .gitignore                        .venv/, codeql-bundle/, *.sarif, codeql-db*/
    requirements-dev.txt              semgrep==<pinned in Task 1>
    TOOLS.md                          pinned tool versions + Windows install notes
    semgrep/python/<rule-id>.yaml + <rule-id>.py
    semgrep/java/<rule-id>.yaml   + <rule-id>.java
    codeql/java/queries/   qlpack.yml (sast-pack/java-queries), *.ql, codeql-pack.lock.yml
    codeql/java/test/      qlpack.yml (sast-pack/java-tests), <QueryName>/{*.java, *.qlref, *.expected}, stubs/
    codeql/python/queries/ qlpack.yml (sast-pack/python-queries), *.ql, codeql-pack.lock.yml
    codeql/python/test/    qlpack.yml (sast-pack/python-tests), <QueryName>/{*.py, *.qlref, *.expected}
    .github/workflows/ci.yml
    .github/workflows/sast.yml
    README.md
    docs/superpowers/{specs,plans}/
  sast-demo-apps/                     (git repo)
    fastapi-app/  app/{main.py, auth.py, db.py, routes_*.py}, requirements.txt, tests/test_smoke.py
    spring-app/   (Spring Initializr project, mvnw) src/main/java/demo/{controller,service,repository,config}/
    .github/workflows/sast.yml
    README.md
  targets/                            (NOT a repo; gitignored by nobody, never committed)
    full-stack-fastapi-template/  spring-petclinic/
```

## Rule and query IDs (shared interface)

Every later task, the workflow and the READMEs use exactly these:

| Class | Python Semgrep ID | Java Semgrep ID |
|---|---|---|
| SQLi | `python-fastapi-sqli-taint` | `java-spring-sqli-taint` |
| SSRF | `python-fastapi-ssrf-taint` | `java-spring-ssrf-taint` |
| Deserialization | `python-fastapi-deser-untrusted` | `java-spring-deser-objectinputstream` |
| Secrets in logs | `python-fastapi-secrets-in-logs-sensitive-name` | `java-spring-secrets-in-logs-sensitive-name` |
| Missing auth | `python-fastapi-missing-auth-route` | `java-spring-missing-auth-handler` |

| CodeQL query file | `@id` |
|---|---|
| `codeql/java/queries/SqliCrossLayer.ql` | `sast-pack/java/sqli-cross-layer` |
| `codeql/java/queries/SsrfHelper.ql` | `sast-pack/java/ssrf-helper` |
| `codeql/python/queries/SqliRunSqlHelper.ql` | `sast-pack/python/sqli-run-sql-helper` |

---

### Task 1: Tooling and repo setup

**Files:**
- Create: `sast-rule-pack/.gitignore`, `sast-rule-pack/requirements-dev.txt`, `sast-rule-pack/TOOLS.md`
- Create: `sast-demo-apps/.gitignore` (`.venv/`, `__pycache__/`, `target/`, `*.db`, `*.sarif`, `codeql-db*/`)

**Interfaces:**
- Produces: `sast-rule-pack/.venv` with `semgrep` on PATH after activation. A `codeql` binary at `sast-rule-pack/codeql-bundle/codeql/codeql.exe`, referred to as `$CODEQL` below. JDK 17 on PATH.

- [ ] **Step 1:** `git init` in `sast-rule-pack/` and in `sast-demo-apps/` (default branch `main`).
- [ ] **Step 2:** Install Semgrep:
  - `python -m venv .venv`, activate it, then `pip install semgrep`.
  - Run `semgrep --version`. Write the exact version as `semgrep==X.Y.Z` in `requirements-dev.txt`.
  - **If Semgrep fails on native Windows,** use Docker instead (`docker run --rm -v "${PWD}:/src" semgrep/semgrep:<same version> semgrep …`) and note it in `TOOLS.md`.
- [ ] **Step 3:** Install Temurin JDK 17 with `winget install EclipseAdoptium.Temurin.17.JDK`, then open a new shell. Expected: `java -version` shows 17.
- [ ] **Step 4:** Install the CodeQL bundle (CLI plus standard libraries):
  - `gh release download -R github/codeql-action --pattern "codeql-bundle-win64.tar.gz"` (latest release).
  - Extract it into `sast-rule-pack/codeql-bundle/`.
  - Expected: `& .\codeql-bundle\codeql\codeql.exe version` prints a version.
  - Record the bundle tag (e.g. `codeql-bundle-v2.x.y`) in `TOOLS.md`. CI uses the same tag.
- [ ] **Step 5:** Smoke-test Semgrep with a throwaway rule:
  - `semgrep --test semgrep/` on an empty `semgrep/` exits 0, or reports no tests.
  - Expected: no crash.
- [ ] **Step 6:** Commit the spec, plan, `.gitignore`, `requirements-dev.txt` and `TOOLS.md` in `sast-rule-pack` with the message `chore: project setup, spec and plan`. Commit `.gitignore` in `sast-demo-apps` with `chore: init`.

### Task 2: Python SQL injection rule (`python-fastapi-sqli-taint`)

**Files:**
- Create: `semgrep/python/python-fastapi-sqli-taint.yaml`, `semgrep/python/python-fastapi-sqli-taint.py`

**Interfaces:**
- Produces: a shared **FastAPI route-parameter source** shape that Tasks 3–4 copy:
  - a parameter of a function decorated `@$R.$M(...)`, where `$M` matches `^(get|post|put|patch|delete)$`
  - both `def` and `async def`
  - plus `$REQ.query_params`, `await $REQ.json()` and `await $REQ.body()`

- [ ] **Step 1: Write the fixture (failing test)**

```python
from fastapi import FastAPI, APIRouter
from sqlalchemy import text
app = FastAPI(); router = APIRouter()

@app.get("/users")
def get_user(user_id: str, db=None):
    # ruleid: python-fastapi-sqli-taint
    db.execute(f"SELECT * FROM users WHERE id = {user_id}")

@router.get("/search")
async def search(q: str, cursor=None):
    # ruleid: python-fastapi-sqli-taint
    cursor.execute("SELECT * FROM items WHERE name = '" + q + "'")

@app.get("/report")
def report(name: str, conn=None):
    # ruleid: python-fastapi-sqli-taint
    run_sql("SELECT * FROM r WHERE n = '%s'" % name)

@app.get("/ok1")
def ok1(user_id: str, cursor=None):
    # ok: python-fastapi-sqli-taint
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))

@app.get("/ok2")
def ok2(user_id: str, db=None):
    # ok: python-fastapi-sqli-taint
    db.execute(text("SELECT * FROM users WHERE id = :id"), {"id": user_id})

@app.get("/ok3")
def ok3(user_id: str, cursor=None):
    # ok: python-fastapi-sqli-taint
    cursor.execute(f"SELECT * FROM users WHERE id = {int(user_id)}")
```

- [ ] **Step 2:** Run `semgrep --test semgrep/python/`. Expected: FAIL (rule file missing or no matches).
- [ ] **Step 3: Write the rule.**
  - Taint mode. Sources: the shared route-parameter shape.
  - Sinks: the first argument of `$X.execute(...)`, `$X.executemany(...)`, `text(...)`, `run_sql(...)`, `execute_sql(...)` and `raw_query(...)`, using `focus-metavariable`.
  - Sanitizers: `int(...)`, `float(...)`, `uuid.UUID(...)`.
  - Metadata: `cwe: "CWE-89: SQL Injection"`, `owasp: "A03:2021 - Injection"`, `confidence: HIGH`, and a link to the OWASP SQL Injection Prevention Cheat Sheet in `references`.
  - The message has a one-line parameterized-query example.
- [ ] **Step 4:** Run `semgrep --test semgrep/python/`. Expected: `python-fastapi-sqli-taint` passes with all annotations matched.
- [ ] **Step 5:** Commit with `feat(semgrep): python fastapi sqli rule`.

### Task 3: Python SSRF rule (`python-fastapi-ssrf-taint`)

**Files:** Create `semgrep/python/python-fastapi-ssrf-taint.{yaml,py}`

- [ ] **Step 1: Fixture.**
  - `ruleid` cases:
    - `requests.get(url)` where `url` is a route param, in a `def` handler
    - `httpx.AsyncClient().get(target)` in an `async def` handler
    - `requests.post(f"http://{host}/x")` with `host` a route param
  - `ok` cases:
    - `requests.get("https://api.example.com/fixed")`
    - `requests.get(url)` guarded by `if url not in ALLOWED_URLS: raise HTTPException(400)` (the allow-list is the sanitizer)
    - `requests.get(BASE + "/v1/" + str(int(item_id)))`
- [ ] **Step 2:** Run `semgrep --test semgrep/python/`. Expected: FAIL for this rule.
- [ ] **Step 3: Rule.**
  - Taint mode with the Task 2 source shape.
  - Sinks: the URL argument of `requests.{get,post,put,delete,request}`, `httpx.{get,post}`, `$CLIENT.{get,post}` and `urllib.request.urlopen`.
  - Sanitizers: `int(...)`, and the `$X in ALLOWED...` membership pattern (`pattern-sanitizers` with `by-side-effect` or an `if` guard; builder's choice, documented in a rule comment).
  - Metadata: `cwe: "CWE-918: Server-Side Request Forgery (SSRF)"`, `owasp: "A10:2021 - Server-Side Request Forgery"`.
  - The message suggests an allow-list.
- [ ] **Step 4:** Run `semgrep --test semgrep/python/`. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(semgrep): python fastapi ssrf rule`.

### Task 4: Python insecure deserialization rule (`python-fastapi-deser-untrusted`)

**Files:** Create `semgrep/python/python-fastapi-deser-untrusted.{yaml,py}`

- [ ] **Step 1: Fixture.**
  - `ruleid` cases:
    - `pickle.loads(await request.body())` in an `async def`
    - `yaml.load(payload)` with no Loader, where `payload` is a route param
    - `yaml.load(data, Loader=yaml.Loader)`
  - `ok` cases:
    - `yaml.safe_load(payload)`
    - `yaml.load(payload, Loader=yaml.SafeLoader)`
    - `json.loads(payload)`
    - `pickle.loads(open("model.pkl","rb").read())` (not request data)
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Rule.**
  - Taint mode with the Task 2 sources.
  - Sinks: `pickle.loads`, `pickle.load`, `dill.loads`, `marshal.loads`, and `yaml.load` without a `SafeLoader`/`CSafeLoader` argument (use `pattern-not` for those).
  - Metadata: `cwe: "CWE-502: Deserialization of Untrusted Data"`, `owasp: "A08:2021 - Software and Data Integrity Failures"`.
  - The message suggests `json` or `yaml.safe_load`.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(semgrep): python deserialization rule`.

### Task 5: Python secrets-in-logs rule (`python-fastapi-secrets-in-logs-sensitive-name`)

**Files:** Create `semgrep/python/python-fastapi-secrets-in-logs-sensitive-name.{yaml,py}`

- [ ] **Step 1: Fixture.**
  - `ruleid` cases:
    - `logger.info("login %s", password)`
    - `logging.debug(f"token={api_token}")`
    - `log.warning("key: " + user.secret_key)`
    - `logger.error("creds %s", settings.AWS_SECRET)` (with fake value `AKIAFAKEFAKEFAKEFAKE` assigned)
  - `ok` cases:
    - `logger.info("login ok for %s", username)`
    - `logger.info("password reset requested")` (a word inside a string literal, not a variable)
    - `logger.info("token length %d", len(token))`
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Rule.**
  - Pattern mode. Match `$LOG.$LEVEL(..., $X, ...)` and f-string or concatenation arguments containing `$X`.
  - `$LEVEL` matches `^(debug|info|warning|warn|error|exception|critical)$`.
  - `metavariable-regex` on `$X` (a name or attribute) with `(?i)(password|passwd|secret|token|api_?key|credential|private_?key)`.
  - Use `pattern-not` for `len($X)`.
  - Metadata: `cwe: "CWE-532: Insertion of Sensitive Information into Log File"`, `owasp: "A09:2021 - Security Logging and Monitoring Failures"`, `confidence: MEDIUM`.
  - The message suggests logging an ID or a masked value instead.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(semgrep): python secrets-in-logs rule`.

### Task 6: Python missing-authorization rule (`python-fastapi-missing-auth-route`)

**Files:** Create `semgrep/python/python-fastapi-missing-auth-route.{yaml,py}`. For the "no auth scheme" case, also create `semgrep/python/python-fastapi-missing-auth-route-noauth.py` as a second target file.

- [ ] **Step 1: Fixture.** The main fixture imports `from .auth import get_current_user` and defines `CurrentUser = Annotated[User, Depends(get_current_user)]`.
  - `ruleid` cases:
    - `@app.get("/admin") def admin(): ...`
    - `@router.delete("/items/{id}") async def delete_item(id: int): ...`
    - `@app.post("/x") def x(q: str = Depends(get_db)): ...` (a non-auth dependency only)
  - `ok` cases:
    - `def me(user = Depends(get_current_user))`
    - `async def items(current_user: CurrentUser)`
    - a handler on `secure = APIRouter(dependencies=[Depends(get_current_user)])`
    - `@app.get("/health")` preceded by `# nosemgrep: python-fastapi-missing-auth-route -- public endpoint`
  - The `-noauth.py` file has 2 routes with no auth imports at all, both annotated `# ok:`.
  - **Checks Review Focus #2.**
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Rule.**
  - Pattern mode. Match a route-decorated function, with `pattern-not` for each of these:
    - a parameter defaulting to `Depends($AUTH)` where `$AUTH` matches `(?i)(current_user|auth|login|token|verify|require)`
    - a parameter whose annotation matches `(?i)current_?user`
  - Use `pattern-not-inside` for routes on a router created with `dependencies=[...]`. **Known limit:** if the router is created in another file, Semgrep CE can't see it. Document this in a rule comment as `shortcut: router-level deps only seen in same file, use CodeQL or nosemgrep if needed`.
  - Scope it to files with an auth mechanism: `pattern-inside` a module that contains an import or definition matching the auth-name regex. The builder picks the exact construct and documents its limit.
  - Metadata: `cwe: "CWE-862: Missing Authorization"`, `owasp: "A01:2021 - Broken Access Control"`, `confidence: MEDIUM`.
  - The message shows `Depends(get_current_user)` and mentions `nosemgrep` for public routes.
- [ ] **Step 4:** Run the tests. Expected: PASS for both target files.
- [ ] **Step 5:** Commit with `feat(semgrep): python missing-auth rule`.

### Task 7: Java SQL injection rule (`java-spring-sqli-taint`)

**Files:** Create `semgrep/java/java-spring-sqli-taint.{yaml,java}`

**Interfaces:**
- Produces: a shared **Spring source** shape that Tasks 8–9 copy: method parameters annotated `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader` or `@CookieValue`, in a `@RestController` or `@Controller` class. Also `$REQ.getParameter(...)` on `HttpServletRequest`.

- [ ] **Step 1: Fixture.**
  - `ruleid` cases:
    - `jdbcTemplate.queryForList("SELECT * FROM users WHERE name = '" + name + "'")`
    - `stmt.executeQuery("... " + id)`
    - `em.createQuery("FROM User u WHERE u.email = '" + email + "'")`
    - `jdbcTemplate.query(String.format("... %s", q), mapper)`
  - `ok` cases:
    - `jdbcTemplate.queryForList("SELECT * FROM users WHERE name = ?", name)`
    - `em.createQuery("FROM User u WHERE u.email = :e").setParameter("e", email)`
    - `"... " + Integer.parseInt(id)`
- [ ] **Step 2:** Run `semgrep --test semgrep/java/`. Expected: FAIL.
- [ ] **Step 3: Rule.**
  - Taint mode with the Spring source shape.
  - Sinks: the first argument of `JdbcTemplate` `query*`/`update`/`execute`, `Statement` `execute*`, and `EntityManager.createQuery`/`createNativeQuery`.
  - Sanitizers: `Integer.parseInt`, `Long.parseLong`, `UUID.fromString`.
  - Metadata: CWE-89 / A03:2021, as in Task 2.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(semgrep): java spring sqli rule`.

### Task 8: Java SSRF rule (`java-spring-ssrf-taint`)

**Files:** Create `semgrep/java/java-spring-ssrf-taint.{yaml,java}`

- [ ] **Step 1: Fixture.**
  - `ruleid` cases:
    - `restTemplate.getForObject(url, String.class)`
    - `webClient.get().uri(target)`
    - `new URL(u).openConnection()`
  - `ok` cases:
    - a constant URL
    - a URL guarded by `if (!ALLOWED_HOSTS.contains(URI.create(u).getHost())) throw …`
    - `restTemplate.getForObject(BASE + "/items/" + Long.parseLong(id), …)`
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Rule.**
  - Taint mode with the Spring sources.
  - Sinks: the URL argument of `RestTemplate` `getForObject`/`getForEntity`/`postForObject`/`exchange`, `WebClient` `.uri(...)`, and `new URL(...)`.
  - Sanitizers: `Long.parseLong`, `Integer.parseInt`, and the allow-list `contains` guard.
  - Metadata: CWE-918 / A10:2021.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(semgrep): java spring ssrf rule`.

### Task 9: Java deserialization rule (`java-spring-deser-objectinputstream`)

**Files:** Create `semgrep/java/java-spring-deser-objectinputstream.{yaml,java}`

- [ ] **Step 1: Fixture.**
  - `ruleid` cases:
    - `new ObjectInputStream(request.getInputStream()).readObject()`
    - `new ObjectInputStream(new ByteArrayInputStream(body)).readObject()`, where `body` is a `@RequestBody byte[]`
  - `ok` cases:
    - `objectMapper.readValue(body, Order.class)`
    - an `ObjectInputStream` with `ois.setObjectInputFilter(...)` called before `readObject()`
    - `ObjectInputStream` over `new FileInputStream("local.bin")`
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Rule.**
  - Taint mode. Sources: Spring sources plus `$REQ.getInputStream()`.
  - Sink: the argument of `new ObjectInputStream(...)`.
  - Use `pattern-not-inside` for blocks that call `setObjectInputFilter`.
  - Metadata: CWE-502 / A08:2021.
  - The message suggests JSON with a typed class, or an `ObjectInputFilter`.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(semgrep): java deserialization rule`.

### Task 10: Java secrets-in-logs rule (`java-spring-secrets-in-logs-sensitive-name`)

**Files:** Create `semgrep/java/java-spring-secrets-in-logs-sensitive-name.{yaml,java}`

- [ ] **Step 1: Fixture.**
  - `ruleid` cases:
    - `log.info("login {}", password)`
    - `logger.debug("token=" + apiToken)`
    - `log.warn("key {}", user.getSecretKey())`
  - `ok` cases:
    - `log.info("login ok {}", username)`
    - `log.info("password reset requested")`
    - `log.debug("token length {}", token.length())`
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Rule.** Pattern mode, mirroring Task 5:
  - `$LOG.$LEVEL(...)` with `$LEVEL` matching `^(trace|debug|info|warn|error)$`.
  - A `$X` argument or concatenation operand whose name, or getter name, matches the Task 5 regex.
  - Use `pattern-not` for `$X.length()`.
  - Metadata: CWE-532 / A09:2021, `confidence: MEDIUM`.
- [ ] **Step 4:** Run the tests. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(semgrep): java secrets-in-logs rule`.

### Task 11: Java missing-authorization rule (`java-spring-missing-auth-handler`)

**Files:** Create `semgrep/java/java-spring-missing-auth-handler.{yaml,java}` and `semgrep/java/java-spring-missing-auth-handler-noauth.java`.

- [ ] **Step 1: Fixture.**
  - The main fixture is a file that imports `org.springframework.security.access.prepost.PreAuthorize`.
  - `ruleid` cases (a `@RestController` with no class-level annotation):
    - a `@GetMapping("/admin")` method with no annotation
    - a `@DeleteMapping` method with no annotation
  - `ok` cases:
    - `@PreAuthorize("hasRole('ADMIN')")` on the method
    - `@Secured("ROLE_USER")` on the method
    - every method in a second controller that has **class-level** `@PreAuthorize` (**checks Review Focus #3**)
    - `// nosemgrep: java-spring-missing-auth-handler -- public endpoint` on `/login`
  - The `-noauth.java` file is a controller with no Spring Security imports; all its methods are `// ok:`.
- [ ] **Step 2:** Run the tests. Expected: FAIL.
- [ ] **Step 3: Rule.**
  - Pattern mode: a method annotated `@(Get|Post|Put|Patch|Delete|Request)Mapping` inside a `@(Rest)?Controller` class.
  - `pattern-not` for method-level `@PreAuthorize`/`@Secured`/`@RolesAllowed`.
  - `pattern-not-inside` for a class with those annotations.
  - Scoped to files that import `org.springframework.security` or `jakarta.annotation.security`.
  - Metadata: CWE-862 / A01:2021, `confidence: MEDIUM`.
- [ ] **Step 4:** Run `semgrep --test semgrep/`. Expected: all 10 rules pass.
- [ ] **Step 5:** Commit with `feat(semgrep): java missing-auth rule`.

### Task 12: CodeQL Java packs and `SqliCrossLayer.ql`

**Files:**
- Create: `codeql/java/queries/qlpack.yml`
  ```yaml
  name: sast-pack/java-queries
  version: 0.1.0
  dependencies: { codeql/java-all: "*" }
  ```
- Create: `codeql/java/queries/SqliCrossLayer.ql`
- Create: `codeql/java/test/qlpack.yml`
  ```yaml
  name: sast-pack/java-tests
  extractor: java
  dependencies: { sast-pack/java-queries: "*", codeql/java-all: "*" }
  ```
- Create: `codeql/java/test/stubs/` with minimal Spring stubs: `RequestParam`, `PathVariable`, `RestController`, `GetMapping`, and a `JdbcTemplate` class with `queryForList(String, Object...)`, each in its real package.
- Create: `codeql/java/test/SqliCrossLayer/{Controller.java, UserService.java, UserRepository.java, SqliCrossLayer.qlref, SqliCrossLayer.expected, options}`. `options` holds `//semmle-extractor-options: --javac-args -cp ${testdir}/../stubs`, or the builder adds the stubs to the same compile set.

**Interfaces:**
- Produces: pack names `sast-pack/java-queries` and `sast-pack/java-tests`, and the query `@id sast-pack/java/sqli-cross-layer` with `@kind path-problem`, `@problem.severity error`, `@security-severity 9.8` and `@tags security external/cwe/cwe-089`.

- [ ] **Step 1: Write the test sources.**
  - `Controller.getUser(@RequestParam String name)` calls `service.find(name)`, which calls `repo.findByName(name)`.
  - `repo.findByName` builds `"SELECT … '" + name + "'"` and passes it to a `run`/`rawQuery(String sql)` wrapper method that calls `jdbcTemplate.queryForList(sql)`.
  - A second path passes `name` as a `?` bind argument. That path must not be reported.
  - In `.expected`, mark the vulnerable line as the only result. Fill this in after the first run, then check by hand that it is exactly the vulnerable path.
- [ ] **Step 2:** Run `$CODEQL pack install codeql/java/queries; $CODEQL pack install codeql/java/test; $CODEQL test run codeql/java/test/SqliCrossLayer`. Expected: FAIL (query missing).
- [ ] **Step 3: Write `SqliCrossLayer.ql`.**
  - `TaintTracking::Global<Config>`. The source is `RemoteFlowSource`.
  - The sink is the first argument of any method whose name matches `(?i)(run_?sql|execute_?sql|raw_?query|runSql|rawQuery)`, plus `JdbcTemplate` `query*`/`update`/`execute` and `EntityManager.createQuery`.
  - The message says what is wrong and gives the fix, with a `?` bind-parameter example.
  - Commit `codeql-pack.lock.yml`.
- [ ] **Step 4:** Run `$CODEQL test run codeql/java/test/SqliCrossLayer`. Expected: `All 1 tests passed.`
- [ ] **Step 5:** Commit with `feat(codeql): java cross-layer sqli query`.

### Task 13: CodeQL `SsrfHelper.ql` (Java)

**Files:** Create `codeql/java/queries/SsrfHelper.ql` and `codeql/java/test/SsrfHelper/{Controller.java, HttpHelper.java, SsrfHelper.qlref, SsrfHelper.expected}`. Add a `RestTemplate` stub (`getForObject(String, Class)`) to `stubs/`.

- [ ] **Step 1: Test sources.**
  - `Controller.fetch(@RequestParam String url)` calls `HttpHelper.download(url)`, which calls `restTemplate.getForObject(url, String.class)`. This is reported.
  - A second method validates `url` against `ALLOWED_HOSTS.contains(new URI(url).getHost())` before calling. This is **not** reported.
- [ ] **Step 2:** Run `$CODEQL test run codeql/java/test/SsrfHelper`. Expected: FAIL.
- [ ] **Step 3: Query.**
  - `@id sast-pack/java/ssrf-helper`, `@tags security external/cwe/cwe-918`.
  - The source is `RemoteFlowSource`. Sinks are the URL argument of `RestTemplate` methods, `WebClient.RequestHeadersUriSpec.uri` and the `java.net.URL` constructor.
  - The barrier is a guard on `$set.contains(...)`, written as a `BarrierGuard` or an equivalent sanitizer.
- [ ] **Step 4:** Run the test. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(codeql): java ssrf helper query`.

### Task 14: CodeQL `SqliRunSqlHelper.ql` (Python)

**Files:**
- Create: `codeql/python/queries/qlpack.yml` (`sast-pack/python-queries`, depends on `codeql/python-all`)
- Create: `codeql/python/queries/SqliRunSqlHelper.ql`
- Create: `codeql/python/test/qlpack.yml` (`sast-pack/python-tests`, `extractor: python`)
- Create: `codeql/python/test/SqliRunSqlHelper/{routes.py, db.py, SqliRunSqlHelper.qlref, SqliRunSqlHelper.expected}`

- [ ] **Step 1: Test sources.**
  - In `routes.py`, a FastAPI handler `def report(name: str)` calls `db.run_sql(f"SELECT … '{name}'")`.
  - `db.py` defines `run_sql(sql)` as `conn.execute(sql)`.
  - A safe handler calls `db.run_sql_params("… ?", (name,))` and is not reported.
- [ ] **Step 2:** Run the test. Expected: FAIL.
- [ ] **Step 3: Query.**
  - `@id sast-pack/python/sqli-run-sql-helper`, `@tags security external/cwe/cwe-089`.
  - The source is `RemoteFlowSource`; CodeQL's FastAPI model already covers route parameters.
  - The sink is the first argument of a call whose function name matches `(?i)^(run_sql|execute_sql|raw_query)$`.
  - Commit `codeql-pack.lock.yml`.
- [ ] **Step 4:** Run the test. Expected: PASS.
- [ ] **Step 5:** Commit with `feat(codeql): python run_sql helper query`.

### Task 15: Rule pack CI (`.github/workflows/ci.yml`)

**Files:** Create `.github/workflows/ci.yml`

- [ ] **Step 1: Write the workflow.**
  - Runs `on: [push, pull_request]` with `permissions: contents: read`.
  - Job `semgrep-tests`:
    - `actions/setup-python` (3.12)
    - `pip install -r requirements-dev.txt`
    - `semgrep --test semgrep/`
  - Job `codeql-tests`:
    - `actions/setup-java` (temurin 17)
    - `gh release download <bundle tag from TOOLS.md> -R github/codeql-action -p codeql-bundle-linux64.tar.gz`, then extract it
    - `codeql pack install` for each of the 4 packs
    - `codeql test run codeql/`
  - No SARIF upload.
- [ ] **Step 2:** Lint it locally with `docker run --rm -v "${PWD}:/repo" -w /repo rhysd/actionlint:latest`. Expected: no errors. A real run happens at publish time (Task 21).
- [ ] **Step 3:** Commit with `ci: test semgrep rules and codeql queries`.

### Task 16: Reusable workflow (`.github/workflows/sast.yml`)

**Files:** Create `.github/workflows/sast.yml`

**Interfaces:**
- Produces: `on: workflow_call` with these inputs:
  - `rules-ref` (string, default `v1`)
  - `rules-repo` (string, default `${{ github.repository_owner }}/sast-rule-pack`)
  - `run-codeql` (boolean, default `true`)
  - `codeql-languages` (string, a JSON array, default `'["python","java"]'`)
- Callers need `permissions: { contents: read, security-events: write }`.

- [ ] **Step 1: Job `semgrep`.**
  - `actions/checkout` the caller. `actions/checkout` `inputs.rules-repo`@`inputs.rules-ref` into `path: .sast-rule-pack`.
  - Set up Python and run `pip install -r .sast-rule-pack/requirements-dev.txt`.
  - Run `semgrep scan --config .sast-rule-pack/semgrep --exclude .sast-rule-pack --sarif --output semgrep.sarif` (exit 0 even with findings, so no `--error`).
  - Upload with `github/codeql-action/upload-sarif@v3`, using `sarif_file: semgrep.sarif` and `category: semgrep`.
- [ ] **Step 2: Job `codeql`.**
  - `if: inputs.run-codeql`, with `strategy.matrix.language: ${{ fromJSON(inputs.codeql-languages) }}`.
  - Check out the caller and the pack, as in Step 1.
  - `github/codeql-action/init@v3` with `languages: ${{ matrix.language }}`, `build-mode: none`, and:
    ```yaml
    config: |
      disable-default-queries: true
      queries:
        - uses: ./.sast-rule-pack/codeql/${{ matrix.language }}/queries
      paths-ignore:
        - .sast-rule-pack
    ```
  - Then `github/codeql-action/analyze@v3` with `category: codeql-${{ matrix.language }}`.
- [ ] **Step 3:** Lint with actionlint. Expected: no errors.
- [ ] **Step 4: Check Review Focus #4.** In the README "Usage" section, document that a Python-only caller passes `codeql-languages: '["python"]'`. Task 21 verifies it on GitHub once by temporarily setting that input on the demo repo.
- [ ] **Step 5:** Commit with `feat: reusable sast workflow`.

### Task 17: FastAPI demo app

**Files (in `sast-demo-apps/fastapi-app/`):**
- `requirements.txt`: fastapi, uvicorn, requests, pyyaml, httpx, pytest
- `app/main.py`: creates `app` and includes the routers
- `app/auth.py`: `get_current_user()` reads the `X-Token` header and checks it against a fake token map; `CurrentUser = Annotated[dict, Depends(get_current_user)]`
- `app/db.py`: SQLite in memory; `run_sql(sql)`, `run_sql_params(sql, params)`
- `app/routes_items.py`, `app/routes_admin.py`, `app/routes_misc.py`
- `tests/test_smoke.py`

**Endpoints.** Each vulnerable endpoint has a safe twin next to it.

| Class | Vulnerable | Safe twin |
|---|---|---|
| SQLi (same file) | `GET /items/search?q=` with an f-string into `cursor.execute` | parameterized |
| SQLi (cross-module, for CodeQL) | `GET /items/report?name=` via `run_sql(f"…")` | `run_sql_params` |
| SSRF | `GET /misc/fetch?url=` via `requests.get(url)` | allow-listed |
| Deserialization | `POST /misc/import` via `pickle.loads(await request.body())` | `json.loads` |
| Secrets in logs | `POST /login` logs `password` | logs `username` only |
| Missing auth | `DELETE /admin/users/{id}` with no dependency | `GET /admin/stats` with `CurrentUser` |

`/health` and `/login` are public and get `nosemgrep`.

- Every planted line gets a `# ruleid: <rule-id>` comment above it, and every safe twin gets `# ok: <rule-id>`. That lets `semgrep --test` act as the check that "all planted bugs are caught".

- [ ] **Step 1: Write `tests/test_smoke.py`.** It uses `TestClient(app)` and asserts:
  - `GET /health` returns 200
  - `GET /admin/stats` without `X-Token` returns 401
  - `GET /admin/stats` with `X-Token: demo-token-FAKE` returns 200
- [ ] **Step 2:** Run `pytest fastapi-app/tests`. Expected: FAIL (no app yet).
- [ ] **Step 3:** Write the app files listed above.
- [ ] **Step 4:** Run `pytest fastapi-app/tests`. Expected: 3 passed. Then run `semgrep --test --config ../sast-rule-pack/semgrep/python fastapi-app/app`. Expected: all annotations matched.
  - **If `--test` won't run on a non-fixture target:** run `semgrep scan --json` instead and compare the reported lines with the `ruleid` markers by hand. Note the result in the README.
- [ ] **Step 5:** Commit with `feat: fastapi demo app with planted vulnerabilities`.

### Task 18: Spring Boot demo app

**Files (in `sast-demo-apps/spring-app/`):**
- Generate the project:
  ```
  curl https://start.spring.io/starter.zip -d type=maven-project -d javaVersion=17 -d groupId=demo -d artifactId=spring-app -d packageName=demo -d dependencies=web,jdbc,h2,security -o spring-app.zip
  ```
  Unzip it. The zip includes `mvnw`, so no global Maven is needed.
- `config/SecurityConfig.java`: `@EnableMethodSecurity`, HTTP Basic, an in-memory user `demo` with password `{noop}demo-FAKE`, and `permitAll` at the filter level so method security decides.
- `controller/UserController.java`, `service/UserService.java`, `repository/UserRepository.java` (`rawQuery(String sql)` wraps `jdbcTemplate.queryForList`)
- `controller/FetchController.java` plus `service/HttpHelper.java`
- `controller/ImportController.java`
- `controller/AuthController.java`
- `controller/AdminController.java` (class-level `@PreAuthorize`)
- `controller/OpsController.java` (one unannotated `@DeleteMapping`)
- `src/test/java/demo/SmokeTest.java`

**Endpoints:** the same matrix as Task 17, using Spring sinks:
- SQLi: concatenated SQL into `JdbcTemplate`, going controller → service → repository
- SSRF: via `HttpHelper` and `RestTemplate`
- Deserialization: `ObjectInputStream` on the request body
- Secrets in logs: `log.info("login {}", password)`
- Missing auth: the `OpsController` delete

Each has a safe twin, and the code carries `// ruleid:` / `// ok:` annotations.

- [ ] **Step 1: Write `SmokeTest.java`** (`@SpringBootTest @AutoConfigureMockMvc`). It asserts:
  - `GET /health` returns 200
  - `GET /admin/stats` with no credentials returns 401
  - `GET /admin/stats` with `httpBasic("demo","demo-FAKE")` returns 200
- [ ] **Step 2:** Run `.\mvnw.cmd test`. Expected: FAIL.
- [ ] **Step 3:** Write the classes listed above.
- [ ] **Step 4:** Run these checks:
  1. `.\mvnw.cmd test`. Expected: tests pass.
  2. `semgrep --test --config ../sast-rule-pack/semgrep/java spring-app/src/main`. Expected: all annotations matched (with the Task 17 fallback if needed).
  3. `$CODEQL database create codeql-db-java --language=java --build-mode=none -s spring-app`, then `$CODEQL database analyze codeql-db-java ../sast-rule-pack/codeql/java/queries --format=sarif-latest --output java.sarif`. Expected: exactly the cross-layer SQLi and SSRF paths are reported.
  4. Do the same for Python on `fastapi-app` with the Python pack. Expected: the `run_sql` report path is reported.
- [ ] **Step 5:** Commit with `feat: spring boot demo app with planted vulnerabilities`.

### Task 19: Demo repo caller workflow and fixture-leak check

**Files:** Create `sast-demo-apps/.github/workflows/sast.yml`:

```yaml
name: SAST
on: [pull_request, push, workflow_dispatch]
permissions: { contents: read, security-events: write }
jobs:
  sast:
    uses: <OWNER>/sast-rule-pack/.github/workflows/sast.yml@v1
```

`<OWNER>` is replaced with the owner's GitHub username at publish time (Task 21).

- [ ] **Step 1: Check Review Focus #5 locally.**
  - Copy `sast-rule-pack` into `sast-demo-apps/.sast-rule-pack` (a temporary copy, not committed; add it to `.gitignore`).
  - Run `semgrep scan --config .sast-rule-pack/semgrep --exclude .sast-rule-pack --json`.
  - Expected: no result has a path that starts with `.sast-rule-pack`. Then delete the copy.
- [ ] **Step 2:** Run actionlint. Expected: no errors.
- [ ] **Step 3:** Commit with `ci: call reusable sast workflow`.

### Task 20: Public-repo false-positive check and tuning

**Files:**
- Modify: whichever Semgrep rules or queries need tuning
- Modify: their fixtures. Each tuned false positive becomes a new `ok:` case first, so the test fails before the fix.
- Create: the results section in `sast-rule-pack/README.md`

- [ ] **Step 1:** Clone the two repos into `<workspace>/targets/`: `git clone https://github.com/fastapi/full-stack-fastapi-template` and `https://github.com/spring-projects/spring-petclinic`. Record `git rev-parse HEAD` for each.
- [ ] **Step 2:** Run Semgrep with both rule sets and the 3 CodeQL queries (database create + analyze, as in Task 18) on each repo. Save the SARIF/JSON under `targets/results/`, which is never committed.
- [ ] **Step 3: Triage every finding** as a true positive, false positive or suppressed.
  - For each false positive caused by a rule flaw: add an `ok:` fixture case reproducing it, run `semgrep --test` (expected: FAIL), tune the rule, then run `semgrep --test` again (expected: PASS).
  - Expected outcomes:
    - On PetClinic, the missing-auth rule reports **0**, because there's no auth scheme.
    - On the FastAPI template, public routes such as login and password recovery are counted as "would be suppressed".
- [ ] **Step 4:** Write a results table in the README with these columns: repo, commit SHA, rule/query, findings, true positives, false positives, suppressed, notes/tuning. Add a row for each demo app ("planted N / caught N").
- [ ] **Step 5:** Commit with `test: public-repo false-positive check and rule tuning`.

### Task 21: READMEs and publishing (each push/tag/PR needs the owner's go-ahead)

**Files:**
- Create: `sast-rule-pack/README.md` with these sections:
  - What it is
  - Rules table (the IDs table above)
  - Usage: the caller snippet and the inputs
  - Customize for your codebase: where to add auth, helper and SQL-helper names
  - Suppressing public endpoints
  - Running tests locally
  - Results (from Task 20)
  - Limits: the `shortcut:` notes from the rules
- Create: `sast-demo-apps/README.md` covering what's planted, how to run each app, and a link to the demo PR.

- [ ] **Step 1:** Write both READMEs. Commit with `docs: readmes`.
- [ ] **Step 2: Stop and ask the owner** to create two public GitHub repos, `sast-rule-pack` and `sast-demo-apps`, and share their username. Replace `<OWNER>` in the demo workflow and commit.
- [ ] **Step 3 (after the owner approves):**
  - Push `sast-rule-pack`. Expected: `ci.yml` is green on GitHub.
  - Tag `v1.0.0` and `v1` and push the tags.
- [ ] **Step 4 (after the owner approves):** Push `sast-demo-apps`. Expected:
  - The SAST workflow is green.
  - The Security → Code scanning tab lists the planted bugs under the `semgrep`, `codeql-python` and `codeql-java` categories.
  - Nothing is reported from `.sast-rule-pack/`.
- [ ] **Step 5 (after the owner approves): Demo PR.**
  - Create branch `demo/new-vuln-endpoint`, adding one new vulnerable FastAPI endpoint (SSRF) and one Java endpoint (cross-layer SQLi), with no annotation comments.
  - Open the PR.
  - Expected: inline alerts from both Semgrep and CodeQL, each showing the fix-guidance message.
  - The owner takes a screenshot, which is saved as `sast-demo-apps/docs/demo-pr.png` and linked from both READMEs.
  - Leave the PR open.
- [ ] **Step 6: Check Review Focus #4 on GitHub.**
  - On a throwaway branch of the demo repo, set `codeql-languages: '["python"]'` and run the workflow with `workflow_dispatch`.
  - Expected: green, with no Java job. Then delete the branch.
