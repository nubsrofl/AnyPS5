# libSceFaceTracker

## change [`sceFaceTrackerRegisterUser`]

- [`sceFaceTrackerRegisterUser`](../../../core/libs/prx/libSceFaceTracker/Export.cpp) `VsVD7+SYlNc` - user database at `context+0x1598`: entry table pointer `+0x28` (0xc-stride records: used byte `+0`, `+4`, userId `+8`), feature blocks pointer `+0x30` (0x4100-stride per user), count `+0x48`. Rejects `userId <= 0`, null feature, and `featureSize` outside `1..0x4100` with `0x812a0001`; a `count <= 0` or fully-used table returns `0x812a0005`; a duplicate userId returns `0x812a0001`. Copies `featureSize` bytes into the first free slot's feature block, marks the entry used, and stores the userId. After a readable `context+0x180c`, an unreadable user-database header, entry table or feature source, or an unwritable feature block or entry, including a header or entry that crosses onto an unmapped or read-only page, calls `GuestFault_nid_no_patch`. Console fault behaviour on those inputs is unmeasured.

## change [`sceFaceTrackerUnregisterUser`]

- [`sceFaceTrackerUnregisterUser`](../../../core/libs/prx/libSceFaceTracker/Export.cpp) `CAIoDnCFX70` - removes the user entry (clears `+0`/`+4`/`+8`, then re-initializes the 0x4100 feature block: sixteen 0x410 elements zeroed with `0x1ffffffff` written at `+0x400` and `0` at `+0x408`) and clears `userId` fields (`+0x24`) on all track records, exactly like the binary. After a readable `context+0x180c`, an unreadable user-database or track-table field, or an unwritable entry, feature block or track `userId`, including a field that crosses onto an unmapped or read-only page, calls `GuestFault_nid_no_patch`. Console fault behaviour on those inputs is unmeasured.

## change [`sceFaceTrackerGetUserFeature`]

- [`sceFaceTrackerGetUserFeature`](../../../core/libs/prx/libSceFaceTracker/Export.cpp) `Ls+C7--QDuo` - on a userId match returns the feature block pointer and `0x4100` through the two out parameters; `0x812a0006` when no user matches. Guest out pointers are safely probed via `GuestCopyIn_nid_no_patch` and `GuestCopyOut_nid_no_patch` preserving host errno, returning `0x812a0001` on null or unmapped memory as a host-safety fallback. After a readable `context+0x180c`, an unreadable user-database header or entry table, including a field that crosses onto an unmapped page, calls `GuestFault_nid_no_patch`. Console fault behaviour on those inputs is unmeasured.

## change [`sceFaceTrackerGetUserIdByTrackId` / `sceFaceTrackerGetTrackIdByUserId`]

- [`sceFaceTrackerGetUserIdByTrackId` / `sceFaceTrackerGetTrackIdByUserId`](../../../core/libs/prx/libSceFaceTracker/Export.cpp) `wG6+Pqh1prQ` / `GJQTuIKPCLM` - track records live at `context+0x1780`, count `context+0x1778`, stride `0x1340`; trackId at record `+0x18`, userId at `+0x24`. Negative trackId or non-positive userId returns `0x812a0001`; empty/miss returns `0x812a0006`; on a match the firmware returns the counterpart id as the function result (not through an out pointer). After a readable `context+0x180c`, an unreadable track count, record-table pointer or record field, including a field that crosses onto an unmapped page, calls `GuestFault_nid_no_patch`. Console fault behaviour on those inputs is unmeasured.
