//! Virtual editor (Fase 2). F2b menyediakan buffer per tiket + journal delta
//! SSD (D18). F2c menyediakan stitcher (gabung/tolak blok), gerbang quiesce
//! per berkas (D17), dan commit pipeline (publish atomik). F2d menambah
//! preflight sintaks, branch copy-on-write, dan editing berbasis simbol.

pub mod buffer;
pub mod commit;
pub mod gate;
pub mod preflight;
pub mod stitcher;
pub mod symbol;
