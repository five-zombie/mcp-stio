# SQLite vendored

- Source: https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip
- Version: 3.54.1.0 (amalgamation)
- License: Public Domain (https://www.sqlite.org/copyright.html)
- File: `sqlite3.c`, `sqlite3.h`, `sqlite3ext.h` downloaded as-is without modification.
- `shell.c` is not vendored (the SQLite CLI is not needed).

Compilation (from `build.zig`):

- `SQLITE_OMIT_LOAD_EXTENSION` — deny by default (security).
- `SQLITE_DEFAULT_FOREIGN_KEYS=1` — FK on by default (data model invariant).
- `SQLITE_THREADSAFE=1` — serialized mode (default amalgamation).
