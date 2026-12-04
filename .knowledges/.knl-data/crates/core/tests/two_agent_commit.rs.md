# crates/core/tests/two_agent_commit.rs

- imports: 0 exact, 0 lazy (16 specifiers unresolved)
- `temp_root` (function, line 22) calls 0 linked, 6 skipped (local-receiver 5, external-callee 1)
- `edit` (function, line 31) calls 0 linked, 6 skipped (local-receiver 6)
- `edit_a` (function, line 42) calls 1 linked, 0 skipped
- `edit_b` (function, line 46) calls 1 linked, 0 skipped
- `Env` (struct, line 51)
- `Env.new` (method, line 58) calls 4 linked, 17 skipped (ambiguous-callee 1, local-receiver 16)
- `Env.commit` (method, line 75) calls 0 linked, 3 skipped (local-receiver 2, external-callee 1)
- `Env.read` (method, line 92) calls 0 linked, 3 skipped (local-receiver 3)
- `Env.drop` (method, line 98) calls 0 linked, 1 skipped (local-receiver 1)
- `run_disjoint` (function, line 104) calls 3 linked, 11 skipped (ambiguous-callee 2, external-callee 1, local-receiver 8)
- `dua_agen_simbol_beda_tergabung_dan_urutan_independen` (function, line 124) calls 2 linked, 0 skipped
- `replay_deterministik_seratus_kali` (function, line 132)
- `run_same` (function, line 141) calls 3 linked, 10 skipped (ambiguous-callee 2, local-receiver 8)
- `simbol_sama_first_committer_wins_dengan_delta` (function, line 169) calls 2 linked, 0 skipped
- `quiesce_menahan_berkas_sama_dan_tidak_memblokir_berkas_lain` (function, line 190) calls 4 linked, 31 skipped (ambiguous-callee 1, local-receiver 30)
