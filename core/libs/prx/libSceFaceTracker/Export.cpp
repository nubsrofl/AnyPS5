#include "prx/libSceFaceTracker/include/Api.hpp"
#include "prx/libSceFace/include/Api.hpp"
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <vector>
#include "SceTypes.hpp"
#include "prx/libc/include/General.hpp"

extern "C" {

APS5_DUMMY_FUN

}

namespace {

constexpr int kErrInvalid = 0x812a0001;
constexpr int kErrNullContext = 0x812a0002;
constexpr int kErrNotInitialized = 0x812a0003;
constexpr int kErrFull = 0x812a0005;
constexpr int kErrNotFound = 0x812a0006;

constexpr std::size_t kUserDb = 0x1598;
constexpr std::size_t kTrackCount = 0x1778;
constexpr std::size_t kTrackBase = 0x1780;
constexpr std::size_t kInitFlag = 0x180c;
constexpr std::size_t kRecordStride = 0x1340;
constexpr std::size_t kRecordTrackId = 0x18;
constexpr std::size_t kRecordUserId = 0x24;
constexpr std::size_t kUserDbEntries = 0x28;
constexpr std::size_t kUserDbFeatures = 0x30;
constexpr std::size_t kUserDbCount = 0x48;
constexpr std::size_t kUserEntryStride = 0xc;
constexpr std::size_t kFeatureStride = 0x4100;
constexpr int kMaxFeatureSize = 0x4100;
constexpr std::size_t kFeatureElementStride = 0x410;
constexpr int kFeatureElementCount = 0x10;

uint8_t *ctxByte(void *context, std::size_t off) {
    return static_cast<uint8_t *>(context) + off;
}

bool CopyIn(void *destination, const void *source, std::size_t bytes) {
    const int savedErrno = errno;
    const bool ok = GuestCopyIn_nid_no_patch(destination, source, bytes);
    errno = savedErrno;
    return ok;
}

bool CopyOut(void *destination, const void *source, std::size_t bytes) {
    const int savedErrno = errno;
    const bool ok = GuestCopyOut_nid_no_patch(destination, source, bytes);
    errno = savedErrno;
    return ok;
}

void CopyInOrFault(void *destination, const void *source, std::size_t bytes, const char *caller) {
    if (!CopyIn(destination, source, bytes)) {
        GuestFault_nid_no_patch(caller);
    }
}

void CopyOutOrFault(void *destination, const void *source, std::size_t bytes, const char *caller) {
    if (!CopyOut(destination, source, bytes)) {
        GuestFault_nid_no_patch(caller);
    }
}

int32_t ctxI32(void *context, std::size_t off, const char *caller) {
    int32_t v;
    CopyInOrFault(&v, ctxByte(context, off), sizeof(v), caller);
    return v;
}

uint8_t *userDb(void *context) {
    return ctxByte(context, kUserDb);
}

int32_t userDbCount(void *context, const char *caller) {
    int32_t v;
    CopyInOrFault(&v, userDb(context) + kUserDbCount, sizeof(v), caller);
    return v;
}

uint8_t *userDbEntries(void *context, const char *caller) {
    uint8_t *p;
    CopyInOrFault(&p, userDb(context) + kUserDbEntries, sizeof(p), caller);
    return p;
}

uint8_t *userDbFeatures(void *context, const char *caller) {
    uint8_t *p;
    CopyInOrFault(&p, userDb(context) + kUserDbFeatures, sizeof(p), caller);
    return p;
}

void loadEntry(uint8_t *entry, uint8_t *local, const char *caller) {
    CopyInOrFault(local, entry, kUserEntryStride, caller);
}

bool entryUsed(const uint8_t *entry) {
    return entry[0] != 0;
}

int32_t entryUserId(const uint8_t *entry) {
    int32_t v;
    std::memcpy(&v, entry + 8, sizeof(v));
    return v;
}

int32_t trackCount(void *context, const char *caller) {
    return ctxI32(context, kTrackCount, caller);
}

uint8_t *trackRecord(void *context, int32_t index, const char *caller) {
    uint8_t *base;
    CopyInOrFault(&base, ctxByte(context, kTrackBase), sizeof(base), caller);
    return base + static_cast<std::size_t>(index) * kRecordStride;
}

int32_t recordI32(uint8_t *record, std::size_t off, const char *caller) {
    int32_t v;
    CopyInOrFault(&v, record + off, sizeof(v), caller);
    return v;
}

bool CheckContext(const void *context, int &error) {
    if (context == nullptr) {
        error = kErrNullContext;
        return false;
    }
    std::uint8_t initFlag = 0;
    if (!CopyIn(&initFlag, static_cast<const std::uint8_t *>(context) + kInitFlag, sizeof(initFlag))) {
        error = kErrInvalid;
        return false;
    }
    if (initFlag == 0) {
        error = kErrNotInitialized;
        return false;
    }
    return true;
}

int registerCallback(void *callback, void *userArg, void *context,
                     std::size_t cbOff, std::size_t argOff) {
    if (int error = 0; !CheckContext(context, error)) {
        return error;
    }
    if (!CopyOut(ctxByte(context, cbOff), &callback, sizeof(callback)) ||
        !CopyOut(ctxByte(context, argOff), &userArg, sizeof(userArg))) {
        return kErrInvalid;
    }
    return 0;
}

int userDbRegister(void *context, int userId, const void *feature, int featureSize, const char *caller) {
    if (userId <= 0 || feature == nullptr || featureSize > kMaxFeatureSize ||
        featureSize <= 0) {
        return kErrInvalid;
    }
    std::vector<std::uint8_t> localFeature(static_cast<std::size_t>(featureSize));
    if (!CopyIn(localFeature.data(), feature, localFeature.size())) {
        return kErrInvalid;
    }
    const int32_t count = userDbCount(context, caller);
    if (count <= 0) {
        return kErrFull;
    }
    uint8_t *entries = userDbEntries(context, caller);
    int32_t freeIndex = -1;
    bool haveFree = false;
    for (int32_t i = 0; i < count; ++i) {
        uint8_t *entry = entries + static_cast<std::size_t>(i) * kUserEntryStride;
        uint8_t local[kUserEntryStride];
        loadEntry(entry, local, caller);
        if (!haveFree && !entryUsed(local)) {
            freeIndex = i;
            haveFree = true;
        }
        if (entryUserId(local) == userId) {
            return kErrInvalid;
        }
    }
    if (freeIndex < 0) {
        return kErrFull;
    }
    CopyOutOrFault(userDbFeatures(context, caller) + static_cast<std::size_t>(freeIndex) * kFeatureStride,
                   localFeature.data(), localFeature.size(), caller);
    uint8_t *entry = entries + static_cast<std::size_t>(freeIndex) * kUserEntryStride;
    const uint8_t used = 1;
    CopyOutOrFault(entry, &used, sizeof(used), caller);
    CopyOutOrFault(entry + 8, &userId, sizeof(userId), caller);
    return 0;
}

void wipeFeature(uint8_t *block, const char *caller) {
    std::array<uint8_t, kFeatureStride> local{};
    const uint64_t sentinel = 0x1ffffffff;
    const uint64_t zero = 0;
    for (int i = 0; i < kFeatureElementCount; ++i) {
        uint8_t *element = local.data() + static_cast<std::size_t>(i) * kFeatureElementStride;
        std::memcpy(element + 0x400, &sentinel, sizeof(sentinel));
        std::memcpy(element + 0x408, &zero, sizeof(zero));
    }
    CopyOutOrFault(block, local.data(), local.size(), caller);
}

int userDbUnregister(void *context, int userId, const char *caller) {
    if (userId <= 0) {
        return kErrInvalid;
    }
    const int32_t count = userDbCount(context, caller);
    if (count <= 0) {
        return kErrNotFound;
    }
    uint8_t *entries = userDbEntries(context, caller);
    for (int32_t i = 0; i < count; ++i) {
        uint8_t *entry = entries + static_cast<std::size_t>(i) * kUserEntryStride;
        uint8_t local[kUserEntryStride];
        loadEntry(entry, local, caller);
        if (!entryUsed(local) || entryUserId(local) != userId) {
            continue;
        }
        const int32_t neg = -1;
        CopyOutOrFault(entry + 4, &neg, sizeof(neg), caller);
        CopyOutOrFault(entry + 8, &neg, sizeof(neg), caller);
        const uint8_t unused = 0;
        CopyOutOrFault(entry, &unused, sizeof(unused), caller);
        wipeFeature(userDbFeatures(context, caller) + static_cast<std::size_t>(i) * kFeatureStride, caller);
        return 0;
    }
    return kErrNotFound;
}

}
extern "C" {

int APS5_VABI sceFaceTrackerRegisterStartTrackingCallback(void *callback, void *userArg, void *context) {
    return registerCallback(callback, userArg, context, 0x1810, 0x1838);
}

int APS5_VABI sceFaceTrackerRegisterFixUserIdCallback(void *callback, void *userArg, void *context) {
    return registerCallback(callback, userArg, context, 0x1818, 0x1840);
}

int APS5_VABI sceFaceTrackerRegisterStopTrackingCallback(void *callback, void *userArg, void *context) {
    return registerCallback(callback, userArg, context, 0x1820, 0x1848);
}

int APS5_VABI sceFaceTrackerRegisterLostTargetCallback(void *callback, void *userArg, void *context) {
    return registerCallback(callback, userArg, context, 0x1828, 0x1850);
}

int APS5_VABI sceFaceTrackerRegisterRecoveryFromLostTargetCallback(void *callback, void *userArg, void *context) {
    return registerCallback(callback, userArg, context, 0x1830, 0x1858);
}

int APS5_VABI sceFaceTrackerStartTracking() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerStopTracking() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerReset() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerRegisterUser(int userId, const void *feature, int featureSize, void *context) {
    if (int error = 0; !CheckContext(context, error)) {
        return error;
    }
    return userDbRegister(context, userId, feature, featureSize, __func__);
}

int APS5_VABI sceFaceTrackerUnregisterUser(int userId, void *context) {
    if (int error = 0; !CheckContext(context, error)) {
        return error;
    }
    const int ret = userDbUnregister(context, userId, __func__);
    if (ret != 0) {
        return ret;
    }
    const int32_t count = trackCount(context, __func__);
    for (int32_t i = 0; i < count; ++i) {
        uint8_t *record = trackRecord(context, i, __func__);
        if (recordI32(record, kRecordUserId, __func__) == userId) {
            const int32_t neg = -1;
            CopyOutOrFault(record + kRecordUserId, &neg, sizeof(neg), __func__);
        }
    }
    return 0;
}

int APS5_VABI sceFaceTrackerAddUserFeature() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerGetUserFeature(int userId, void **feature, int *featureSize, void *context) {
    if (int error = 0; !CheckContext(context, error)) {
        return error;
    }
    if (userId <= 0 || !feature || !featureSize) {
        return kErrInvalid;
    }
    const int savedErrno = errno;
    void *probeFeature = nullptr;
    int probeSize = 0;
    const bool probedFeature = GuestCopyIn_nid_no_patch(&probeFeature, feature, sizeof(probeFeature));
    const bool probedSize = GuestCopyIn_nid_no_patch(&probeSize, featureSize, sizeof(probeSize));
    errno = savedErrno;
    if (!probedFeature || !probedSize) {
        return kErrInvalid;
    }
    const int32_t count = userDbCount(context, __func__);
    if (count <= 0) {
        return kErrNotFound;
    }
    uint8_t *entries = userDbEntries(context, __func__);
    for (int32_t i = 0; i < count; ++i) {
        uint8_t *entry = entries + static_cast<std::size_t>(i) * kUserEntryStride;
        uint8_t local[kUserEntryStride];
        loadEntry(entry, local, __func__);
        if (!entryUsed(local) || entryUserId(local) != userId) {
            continue;
        }
        uint8_t *block = userDbFeatures(context, __func__) + static_cast<std::size_t>(i) * kFeatureStride;
        const int32_t size = kMaxFeatureSize;
        const int savedErrno = errno;
        const bool copiedFeature = GuestCopyOut_nid_no_patch(feature, &block, sizeof(block));
        const bool copiedSize = GuestCopyOut_nid_no_patch(featureSize, &size, sizeof(size));
        errno = savedErrno;
        if (!copiedFeature || !copiedSize) {
            return kErrInvalid;
        }
        return 0;
    }
    return kErrNotFound;
}

int APS5_VABI sceFaceTrackerGetUserIdByTrackId(int trackId, void *context) {
    if (int error = 0; !CheckContext(context, error)) {
        return error;
    }
    if (trackId < 0) {
        return kErrInvalid;
    }
    const int32_t count = trackCount(context, __func__);
    if (count <= 0) {
        return kErrNotFound;
    }
    for (int32_t i = 0; i < count; ++i) {
        uint8_t *record = trackRecord(context, i, __func__);
        if (recordI32(record, kRecordTrackId, __func__) == trackId) {
            return recordI32(record, kRecordUserId, __func__);
        }
    }
    return kErrNotFound;
}

int APS5_VABI sceFaceTrackerGetTrackIdByUserId(int userId, void *context) {
    if (int error = 0; !CheckContext(context, error)) {
        return error;
    }
    if (userId <= 0) {
        return kErrInvalid;
    }
    const int32_t count = trackCount(context, __func__);
    if (count <= 0) {
        return kErrNotFound;
    }
    for (int32_t i = 0; i < count; ++i) {
        uint8_t *record = trackRecord(context, i, __func__);
        if (recordI32(record, kRecordUserId, __func__) == userId) {
            return recordI32(record, kRecordTrackId, __func__);
        }
    }
    return kErrNotFound;
}

int APS5_VABI sceFaceTrackerGetDefaultConfig(void *config) {
    if (config == nullptr) {
        return kErrInvalid;
    }
    std::uint32_t param[0x38 / 4] = {};
    std::array<std::uint8_t, 0x7e> localConfig{};
    auto *out = reinterpret_cast<std::uint32_t *>(localConfig.data());
    if (sceFaceDetectionGetDefaultParam(param) == 0) {
        out[0x00 / 4] = param[0x08 / 4];
        out[0x04 / 4] = param[0x10 / 4];
        out[0x08 / 4] = param[0x0c / 4];
        out[0x0c / 4] = 0;
        out[0x10 / 4] = 0;
        out[0x14 / 4] = param[0x1c / 4];
        out[0x18 / 4] = param[0x20 / 4];
        out[0x1c / 4] = 0;
        out[0x20 / 4] = 0;
        out[0x24 / 4] = param[0x2c / 4];
        out[0x28 / 4] = param[0x30 / 4];
        out[0x2c / 4] = 0;
        out[0x30 / 4] = 0x20;
        out[0x34 / 4] = 4;
    }
    out[0x38 / 4] = 0x3f574bc7;
    out[0x3c / 4] = 0x40000000;
    out[0x40 / 4] = 0x40000000;
    out[0x44 / 4] = 2;
    out[0x48 / 4] = 2;
    out[0x4c / 4] = 0x3e99999a;
    out[0x50 / 4] = 4;
    out[0x54 / 4] = 0x42b40000;
    out[0x58 / 4] = 5;
    out[0x5c / 4] = 0x42480000;
    out[0x60 / 4] = 0xa;
    localConfig[0x64] = 1;
    out[0x68 / 4] = 0xf;
    out[0x6c / 4] = 0x42500000;
    out[0x70 / 4] = 0x1e;
    out[0x74 / 4] = 0xf;
    out[0x78 / 4] = 5;
    const std::uint16_t tail = 0x101;
    std::memcpy(localConfig.data() + 0x7c, &tail, sizeof(tail));
    return CopyOut(config, localConfig.data(), localConfig.size()) ? 0 : kErrInvalid;
}

int APS5_VABI sceFaceTrackerGetWorkingMemorySize() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerInitialize() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerFinalize() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerUpdate() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerSearchTarget() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

int APS5_VABI sceFaceTrackerGetResult() {
    NotImplemented_nid_no_patch(__func__);
    return 0;
}

}
