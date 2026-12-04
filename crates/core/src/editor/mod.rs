//! Virtual editor (Fase 2). F2b menyediakan buffer per tiket + journal delta
//! SSD (D18). F2c menyediakan stitcher (gabung/tolak blok), gerbang quiesce
//! per berkas (D17), dan commit pipeline (publish atomik). Symbol editing ada
//! di F2d.

pub mod buffer;
pub mod commit;
pub mod gate;
pub mod stitcher;
