// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

pub use tav_ffi;

// Our TDX verifier, named in Cargo.toml. Re-exporting it is what forces its
// `#[no_mangle] extern "C"` entry points to be retained in the staticlib; without
// a reference the linker would drop the whole crate as unused.
pub use tdx_tav;
