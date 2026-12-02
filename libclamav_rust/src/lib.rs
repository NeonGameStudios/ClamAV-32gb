/*
 *  libclamav features written in Rust
 *
 *  Copyright (C) 2021-2025 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *
 *  Authors: Micah Snyder, Mickey Sola
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */

/// cbindgen:ignore
pub mod sys;

pub mod alz;
pub mod cdiff;
pub mod codesign;
pub mod css_image_extract;
pub mod ctx;
pub mod cvd;
pub mod evidence;
pub mod ffi_util;
pub mod fmap;
pub mod fuzzy_hash;
pub mod logging;
pub mod onenote;
pub mod scanners;
pub mod util;

#[cfg(all(test, target_pointer_width = "64"))]
mod ffi_layout_tests {
    use super::sys;
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn widened_matcher_ffi_layout_matches_c() {
        assert_eq!(size_of::<sys::cli_ac_patt>(), 160);
        assert_eq!(align_of::<sys::cli_ac_patt>(), 8);
        assert_eq!(offset_of!(sys::cli_ac_patt, offdata), 104);

        assert_eq!(size_of::<sys::cli_bm_patt>(), 96);
        assert_eq!(align_of::<sys::cli_bm_patt>(), 8);
        assert_eq!(offset_of!(sys::cli_bm_patt, offdata), 24);

        assert_eq!(size_of::<sys::cli_pcre_meta>(), 136);
        assert_eq!(align_of::<sys::cli_pcre_meta>(), 8);
        assert_eq!(offset_of!(sys::cli_pcre_meta, offdata), 64);

        assert_eq!(size_of::<sys::cli_lsig_tdb>(), 144);
        assert_eq!(align_of::<sys::cli_lsig_tdb>(), 8);
        assert_eq!(offset_of!(sys::cli_lsig_tdb, filesize_range), 16);
        assert_eq!(offset_of!(sys::cli_lsig_tdb, filesize), 80);

        #[cfg(target_os = "linux")]
        {
            assert_eq!(size_of::<sys::cl_fmap>(), 392);
            assert_eq!(align_of::<sys::cl_fmap>(), 8);
            assert_eq!(offset_of!(sys::cl_fmap, aging_owner), 88);
            assert_eq!(offset_of!(sys::cl_fmap, offset), 176);
            assert_eq!(offset_of!(sys::cl_fmap, len), 200);
            assert_eq!(offset_of!(sys::cl_fmap, need), 216);
            assert_eq!(offset_of!(sys::cl_fmap, unneed_off), 240);
            assert_eq!(offset_of!(sys::cl_fmap, bitmap), 368);
            assert_eq!(offset_of!(sys::cl_fmap, name), 376);
        }
        #[cfg(not(target_os = "linux"))]
        {
            assert_eq!(size_of::<sys::cl_fmap>(), 328);
            assert_eq!(align_of::<sys::cl_fmap>(), 8);
            assert_eq!(offset_of!(sys::cl_fmap, aging_owner), 88);
            assert_eq!(offset_of!(sys::cl_fmap, offset), 112);
            assert_eq!(offset_of!(sys::cl_fmap, len), 136);
            assert_eq!(offset_of!(sys::cl_fmap, need), 152);
            assert_eq!(offset_of!(sys::cl_fmap, unneed_off), 176);
            assert_eq!(offset_of!(sys::cl_fmap, bitmap), 304);
            assert_eq!(offset_of!(sys::cl_fmap, name), 312);
        }
    }

    #[test]
    fn scan_context_ffi_layout_matches_c() {
        assert_eq!(offset_of!(sys::cl_engine, maxscantime), 68);
        assert_eq!(offset_of!(sys::cl_engine, maxscansize), 72);
        assert_eq!(offset_of!(sys::cl_engine, maxfilesize), 80);
        assert_eq!(offset_of!(sys::cl_engine, max_recursion_level), 88);
        assert_eq!(offset_of!(sys::cl_engine, maxfiles), 92);

        assert_eq!(size_of::<sys::cli_scan_layer>(), 104);
        assert_eq!(align_of::<sys::cli_scan_layer>(), 8);
        assert_eq!(offset_of!(sys::cli_scan_layer, object_id), 56);
        assert_eq!(offset_of!(sys::cli_scan_layer, verdict), 80);
        assert_eq!(offset_of!(sys::cli_scan_layer, parent), 96);

        assert_eq!(size_of::<sys::cli_ctx>(), 264);
        assert_eq!(align_of::<sys::cli_ctx>(), 8);
        assert_eq!(offset_of!(sys::cli_ctx, engine), 32);
        assert_eq!(offset_of!(sys::cli_ctx, scansize), 40);
        assert_eq!(offset_of!(sys::cli_ctx, scannedfiles), 56);
        assert_eq!(offset_of!(sys::cli_ctx, recursion_stack), 64);
        assert_eq!(offset_of!(sys::cli_ctx, object_count), 136);
        assert_eq!(offset_of!(sys::cli_ctx, time_limit), 192);
        assert_eq!(offset_of!(sys::cli_ctx, limit_exceeded), 208);
        assert_eq!(offset_of!(sys::cli_ctx, abort_scan), 209);
        assert_eq!(offset_of!(sys::cli_ctx, scan_timed_out), 210);
        assert_eq!(offset_of!(sys::cli_ctx, scan_incomplete), 211);
        assert_eq!(offset_of!(sys::cli_ctx, skipped_operations), 216);
        assert_eq!(offset_of!(sys::cli_ctx, scan_incomplete_reason), 224);
        assert_eq!(offset_of!(sys::cli_ctx, limit_exceeded_result), 232);
        assert_eq!(offset_of!(sys::cli_ctx, report), 240);
        assert_eq!(offset_of!(sys::cli_ctx, monotonic_time_limit_ns), 248);
        assert_eq!(offset_of!(sys::cli_ctx, monotonic_time_limit_set), 256);
    }
}
