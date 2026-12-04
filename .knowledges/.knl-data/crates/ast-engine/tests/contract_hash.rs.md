# crates/ast-engine/tests/contract_hash.rs

- imports: 0 exact, 0 lazy (1 specifier unresolved)
- `hash` (function, line 26) calls 1 linked, 1 skipped (local-receiver 1)
- `private_and_missing_symbols_have_no_public_contract` (function, line 31)
- `internal_refactor_keeps_hash` (function, line 37) calls 1 linked, 2 skipped (local-receiver 2)
- `signature_change_changes_hash` (function, line 49) calls 1 linked, 4 skipped (local-receiver 4)
- `struct_hash_ignores_private_fields_but_not_public_ones` (function, line 69) calls 1 linked, 4 skipped (local-receiver 4)
- `trait_methods_are_part_of_the_contract` (function, line 86) calls 1 linked, 2 skipped (local-receiver 2)
- `removing_visibility_removes_the_public_contract` (function, line 93) calls 1 linked, 2 skipped (local-receiver 2)
