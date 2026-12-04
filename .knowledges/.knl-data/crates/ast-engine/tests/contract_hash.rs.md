# crates/ast-engine/tests/contract_hash.rs

- imports: 0 exact, 0 lazy (3 specifiers unresolved)
- `hash` (function, line 26) calls 1 linked, 1 skipped (local-receiver 1)
- `private_and_missing_symbols_have_no_public_contract` (function, line 31)
- `detail_membedakan_publik_privat_dan_tidak_ada` (function, line 37)
- `internal_refactor_keeps_hash` (function, line 53) calls 1 linked, 2 skipped (local-receiver 2)
- `signature_change_changes_hash` (function, line 65) calls 1 linked, 4 skipped (local-receiver 4)
- `struct_hash_ignores_private_fields_but_not_public_ones` (function, line 85) calls 1 linked, 4 skipped (local-receiver 4)
- `tuple_struct_public_fields_affect_the_contract` (function, line 102) calls 1 linked, 1 skipped (local-receiver 1)
- `tuple_struct_private_fields_do_not_affect_the_contract` (function, line 112)
- `trait_methods_are_part_of_the_contract` (function, line 119) calls 1 linked, 2 skipped (local-receiver 2)
- `removing_visibility_removes_the_public_contract` (function, line 126) calls 1 linked, 2 skipped (local-receiver 2)
