# Hardcode Categories, Patterns, and Controls

## The six categories

| Category | Trigger | Examples |
| --- | --- | --- |
| `network` | URL/`localhost` literal, IPv4-shaped literal, endpoint-named variable with a string value | `https://api.example.com`, `localhost`, `192.168.1.50`, `DB_HOST = "db.internal"` |
| `port` | Name containing the `port` token with an integer value (0–65535) | `PORT = 8080`, `defaultPort := 5432`, `{ port: 6379 }` |
| `path` | Absolute path literal (`/var`, `/home`, `/etc`, `C:\...`) | `LOG_DIR = "/var/log/myapp"` |
| `time` | Name with a duration token (`timeout`, `ttl`, `delay`, `interval`, `deadline`) and a numeric value | `request_timeout = 30`, `cacheTtl := 3600` |
| `count` | Name with a quantity token (`retry`, `max`, `limit`, `size`, `capacity`, `batch`, `workers`) and a number > 1 | `max_retries = 5`, `POOL_SIZE = 20` |
| `identifier` | Email literal, or secret-named variable with a string value | `team@example.com`, `API_KEY = "sk-live-..."`, `authToken = "eyJ..."` |

Detection uses two nets that complement each other:

- **Name-shaped:** an assignment (`=`, `:=`, `:`) whose identifier, after
  snake-casing, contains a category token. Catches values that do not look
  special (`PORT = 8080`, `request_timeout = 30`).
- **Literal-shaped:** the literal itself is environment-shaped (URL, IP,
  absolute path, email) regardless of the variable name. Catches values
  hidden in unhelpfully named variables.

## Trivial allowlist (never flagged)

`0`, `1`, `-1`, `true`, `false`, `utf-8`, `utf8`, `ascii`, `json`, and HTTP
method names (`GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, `OPTIONS`).
Zero and one are structural, not environmental. Additional project-specific
exemptions go through `--allow VALUE` or `--allow NAME` — explicitly, never
silently.

## False-positive controls

- **Version strings vs IPs:** `1.2.3.4` is IPv4-shaped. Lines containing
  `version` (case-insensitive) are skipped for the IP pattern.
- **Config-sourced statements:** a line reading from `os.environ`,
  `getenv(...)`, `process.env`, `config.*`, `cfg.*`, `settings.*`, or typed
  getters is skipped — that is the sanctioned pattern.
- **Comments are read, not flagged:** comment-only lines never produce hits;
  they are where approval comments live.
- **Generic bare names are noise:** a count hit whose name is only
  `max`/`limit`/`size` (e.g. `max = 56`) is skipped; compound names like
  `MAX_MANIFEST_BYTES` or `max_retries` still trigger.
- **`*_key` needs a credential stem:** `headingKey = "charts"` is a
  dictionary key, not a secret; `apiKey`/`accessKey`/`signing_key` still
  trigger.
- **Documentation directories skipped:** `docs/` is content, not config.
- **Trailing comments are stripped** before the config-sourcing check (while
  preserving `://` inside URLs) so the word "config" in a comment cannot fake
  config access.
- **Test files excluded by default:** test fixtures hardcode values by
  design (patterns cover `test_*.py`, `*_test.go`, `test_*.gd`, `*.test.ts`,
  and more). Use `--include-tests` when tests must comply too.
- **Config formats never scanned:** YAML, TOML, JSON, INI, `.env` are where
  values are *supposed* to live.

## Language notes

- **GDScript (Godot):** `@export var timeout = 30.0` is the editor
  configuration surface — editor-adjustable defaults are **not** hardcodes
  and are skipped. `const PORT = 8080` (not editor-editable) is flagged.
  Config sourcing via `ProjectSettings.get_setting(...)` and
  `OS.get_environment(...)` is recognized.
- **Typed constants:** Rust (`const PORT: i32 = 8080`), Kotlin
  (`val PORT: Int = 8080`), Swift (`let PORT: Int = 8080`), and Java
  (`private static final int PORT = 8080`) are detected through the
  typed-assignment net.
- **Go:** `internal/` for app-private packages; one package per domain; no
  `utils` package — name it `strutil`, `timeutil` only if the domain really
  is string/time utilities.
- **Python:** prefer a module per domain (`<pkg>/textops.py`); a `common/`
  package must still have domain-shaped submodules.
- **TypeScript/JavaScript:** monorepo workspaces (`packages/<domain>`); in a
  single app, `src/lib/<domain>`; never a global `utils` with thirty exports.
- **Rust:** workspace crates for cross-binary reuse; keep the crate's public
  API narrow.
- **Java:** Maven/Gradle multi-module with a `-common` module; package by
  domain, not by layer-type dumping grounds.

## Known heuristic limits (v1)

- Multi-line statements: the value on a different line than the config access
  is missed (the scan is line-based).
- Name-shaped detection depends on the identifier carrying meaning; a variable
  named `x = 8080` is only caught if a literal-shaped rule matches.
- String concatenation or encoding that obscures a URL/IP evades the literal
  patterns. This is **not** a workaround — see the SKILL.md gotchas: hiding a
  value from the scanner violates the gate's intent.
- `timeout = 0` and similar zero values are skipped by the trivial allowlist
  here; unsafe zero-timeout *defaults* are the territory of
  `architecture-and-config-hygiene` (fail-fast config validation).

## Graduating repeated approvals into configuration

An approval comment is a recorded exception. When the same value needs
approval in a second place, that is the signal to move it into configuration
and delete both comments. The manifest makes this visible: repeated entries
with the same `value` should trigger the migration, not a third approval.
