-- 0003_phase2a: slicing AST + kontrak per-simbol (F2a, D24 #3).
--
-- `public_hash`: hash SHA-256 permukaan publik simbol dari AST (tree-sitter,
-- grammar Rust). Dipakai sebagai semantic gate — refactor internal dengan hash
-- sama tidak menaikkan `version` kontrak dan tidak memicu propagasi; perubahan
-- tanda tangan publik menaikkannya. Kolom kosong berarti kontrak belum/tidak
-- tervalidasi AST (mis. dibuat dari plan tanpa sumber).

ALTER TABLE ticket_contracts ADD COLUMN public_hash TEXT NOT NULL DEFAULT '';
