# Tools and versions

| Tool | Version | Install (Windows) |
|---|---|---|
| Python | 3.12 | python.org installer |
| Semgrep CE | 1.187.0 (pinned in `requirements-dev.txt`) | `python -m venv .venv` then `.venv\Scripts\pip install -r requirements-dev.txt` |
| CodeQL bundle | `codeql-bundle-v2.27.6` | `gh release download codeql-bundle-v2.27.6 -R github/codeql-action -p codeql-bundle-win64.tar.gz`, extract into `codeql-bundle/` |
| JDK | Temurin 17.0.21.1 (portable zip) | Extract the Adoptium zip (`api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/hotspot/normal/eclipse`) into `<workspace>/tools/`; set `JAVA_HOME` to it. (The winget MSI needs an admin prompt.) |

Semgrep runs natively on Windows for this project (`semgrep --test` verified). If it ever breaks,
use Docker: `docker run --rm -v "${PWD}:/src" semgrep/semgrep:1.187.0 semgrep --test /src/semgrep`.

CI (`ubuntu-latest`) uses the same Semgrep pin and the same CodeQL bundle tag (linux64 asset).
