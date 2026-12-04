# crates/ast-engine/tests/symbols.rs

- imports: 0 exact, 0 lazy (3 specifiers unresolved)
- `lists_top_level_and_method_symbols` (function, line 45) calls 1 linked, 5 skipped (local-receiver 5)
- `classifies_kind_and_visibility` (function, line 69) calls 1 linked, 5 skipped (local-receiver 5)
- `finds_definition_by_name` (function, line 93) calls 1 linked, 2 skipped (local-receiver 2)
- `references_exclude_the_definition` (function, line 105) calls 1 linked, 2 skipped (local-receiver 2)
- `finds_enclosing_symbol` (function, line 120) calls 1 linked, 8 skipped (local-receiver 8)
- `ast_boundaries_cover_top_level_items` (function, line 132) calls 1 linked, 2 skipped (local-receiver 2)
