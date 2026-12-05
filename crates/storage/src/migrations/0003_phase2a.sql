-- 0003_phase2a: AST slicing + per-symbol contracts (F2a, D24 #3).
--
-- `public_hash`: SHA-256 hash of the symbol's public surface from the AST (tree-sitter,
-- Rust grammar). Used as a semantic gate — an internal refactor with the same hash
-- does not bump the contract `version` and does not trigger propagation; a public
-- signature change bumps it. An empty column means the contract has not/was not
-- AST-validated (e.g. created from a plan without a source).

ALTER TABLE ticket_contracts ADD COLUMN public_hash TEXT NOT NULL DEFAULT '';
