# SQLite vendored

- Sumber: https://www.sqlite.org/2026/sqlite-amalgamation-3540100.zip
- Versi: 3.54.1.0 (amalgamation)
- Lisensi: Public Domain (https://www.sqlite.org/copyright.html)
- File: `sqlite3.c`, `sqlite3.h`, `sqlite3ext.h` diunduh apa adanya tanpa modifikasi.
- `shell.c` tidak di-vendor (CLI SQLite tidak diperlukan).

Kompilasi (dari `build.zig`):

- `SQLITE_OMIT_LOAD_EXTENSION` — deny by default (keamanan).
- `SQLITE_DEFAULT_FOREIGN_KEYS=1` — FK aktif default (invariant data model).
- `SQLITE_THREADSAFE=1` — serialized mode (default amalgamation).
