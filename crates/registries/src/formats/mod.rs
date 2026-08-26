//! Built-in registry format adapters, grouped in four family modules so
//! independent authors never share files. The static plugin manifest lives
//! in `manifest.rs`.

pub mod containers;
pub mod langs_core;
pub mod langs_extra;
pub mod systems;
