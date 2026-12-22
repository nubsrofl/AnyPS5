#include "prx/libSceFaceTracker/include/Api.hpp"
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <vector>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

namespace {

void Require(bool condition) {
    if (!condition) {
        std::abort();
    }
}

template <typename TCall>
void RequireGuestFault(TCall call, const char* name) {
    try {
        call();
    } catch (const std::runtime_error& error) {
        const char* message = error.what();
        Require(std::strncmp(message, name, std::strlen(name)) == 0 &&
                std::strstr(message, "faults on") != nullptr);
        return;
    }
    Require(false);
}

constexpr int kErrInvalid = static_cast<int>(0x812a0001);
constexpr int kErrNullContext = static_cast<int>(0x812a0002);
constexpr int kErrNotInitialized = static_cast<int>(0x812a0003);
constexpr int kErrFull = static_cast<int>(0x812a0005);
constexpr int kErrNotFound = static_cast<int>(0x812a0006);

constexpr std::size_t kContextSize = 0x2000;
constexpr std::size_t kUserDb = 0x1598;
constexpr std::size_t kInitFlag = 0x180c;
constexpr std::size_t kUserDbEntries = 0x28;
constexpr std::size_t kUserDbFeatures = 0x30;
constexpr std::size_t kUserDbCount = 0x48;
constexpr std::size_t kUserEntryStride = 0xc;
constexpr std::size_t kFeatureStride = 0x4100;
constexpr std::size_t kFeatureElementStride = 0x410;
constexpr int kFeatureElementCount = 0x10;

std::int32_t ReadI32(const std::uint8_t* p) {
    std::int32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

void WriteI32(std::uint8_t* p, std::int32_t v) {
    std::memcpy(p, &v, sizeof(v));
}

void WritePtr(std::uint8_t* p, void* v) {
    std::memcpy(p, &v, sizeof(v));
}

std::uint64_t ReadU64(const std::uint8_t* p) {
    std::uint64_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::size_t PageBytes() {
#ifdef _WIN32
    SYSTEM_INFO info{};
    GetSystemInfo(&info);
    return info.dwPageSize;
#else
    const long size = sysconf(_SC_PAGESIZE);
    Require(size > 0);
    return static_cast<std::size_t>(size);
#endif
}

std::uint8_t* MapPages(std::size_t bytes) {
#ifdef _WIN32
    auto* const pages = static_cast<std::uint8_t*>(
        VirtualAlloc(nullptr, bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    Require(pages != nullptr);
    return pages;
#else
    auto* const pages = static_cast<std::uint8_t*>(
        mmap(nullptr, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0));
    Require(pages != MAP_FAILED);
    return pages;
#endif
}

void UnmapPages(std::uint8_t* pages, std::size_t bytes) {
#ifdef _WIN32
    static_cast<void>(bytes);
    Require(VirtualFree(pages, 0, MEM_RELEASE) != 0);
#else
    Require(munmap(pages, bytes) == 0);
#endif
}

void ProtectPages(std::uint8_t* pages, std::size_t bytes, bool readable, bool writable) {
#ifdef _WIN32
    DWORD protection = PAGE_NOACCESS;
    if (writable) {
        protection = PAGE_READWRITE;
    } else if (readable) {
        protection = PAGE_READONLY;
    }
    DWORD previous = 0;
    Require(VirtualProtect(pages, bytes, protection, &previous) != 0);
#else
    int protection = PROT_NONE;
    if (readable) {
        protection |= PROT_READ;
    }
    if (writable) {
        protection |= PROT_WRITE;
    }
    Require(mprotect(pages, bytes, protection) == 0);
#endif
}

std::uint8_t* ContextWithReadableInitFlag(std::uint8_t* allocation, std::size_t pageBytes,
                                          std::size_t fieldOffset) {
    Require(fieldOffset + sizeof(std::int32_t) < kInitFlag);
    Require(kInitFlag - fieldOffset < pageBytes);
    auto* const context = allocation + 2 * pageBytes - fieldOffset - 2;
    std::memset(allocation, 0, 4 * pageBytes);
    context[kInitFlag] = 1;
    return context;
}

}

int main() {
    std::vector<std::uint8_t> feature(16, 0x5A);
    Require(sceFaceTrackerRegisterUser(1, feature.data(), 16, nullptr) == kErrNullContext);
    Require(sceFaceTrackerUnregisterUser(1, nullptr) == kErrNullContext);

    std::vector<std::uint8_t> context(kContextSize, 0);
    Require(sceFaceTrackerRegisterUser(1, feature.data(), 16, context.data()) == kErrNotInitialized);
    Require(sceFaceTrackerUnregisterUser(1, context.data()) == kErrNotInitialized);

    context[kInitFlag] = 1;
    Require(sceFaceTrackerRegisterUser(0, feature.data(), 16, context.data()) == kErrInvalid);
    Require(sceFaceTrackerRegisterUser(-3, feature.data(), 16, context.data()) == kErrInvalid);
    Require(sceFaceTrackerRegisterUser(1, nullptr, 16, context.data()) == kErrInvalid);
    Require(sceFaceTrackerRegisterUser(1, feature.data(), 0, context.data()) == kErrInvalid);
    Require(sceFaceTrackerRegisterUser(1, feature.data(), -1, context.data()) == kErrInvalid);
    Require(sceFaceTrackerRegisterUser(1, feature.data(), 0x4101, context.data()) == kErrInvalid);
    Require(sceFaceTrackerUnregisterUser(0, context.data()) == kErrInvalid);
    Require(sceFaceTrackerRegisterUser(1, feature.data(), 16, context.data()) == kErrFull);
    Require(sceFaceTrackerUnregisterUser(1, context.data()) == kErrNotFound);

    std::vector<std::uint8_t> entries(2 * kUserEntryStride, 0);
    std::vector<std::uint8_t> features(2 * kFeatureStride, 0x3C);
    WritePtr(context.data() + kUserDb + kUserDbEntries, entries.data());
    WritePtr(context.data() + kUserDb + kUserDbFeatures, features.data());
    WriteI32(context.data() + kUserDb + kUserDbCount, 2);

    Require(sceFaceTrackerRegisterUser(7, feature.data(), 16, context.data()) == 0);
    Require(entries[0] == 1 && ReadI32(entries.data() + 8) == 7);
    Require(std::memcmp(features.data(), feature.data(), 16) == 0);

    Require(sceFaceTrackerRegisterUser(7, feature.data(), 16, context.data()) == kErrInvalid);

    std::vector<std::uint8_t> second(4, 0x11);
    Require(sceFaceTrackerRegisterUser(9, second.data(), 4, context.data()) == 0);
    Require(entries[kUserEntryStride] == 1 && ReadI32(entries.data() + kUserEntryStride + 8) == 9);
    Require(std::memcmp(features.data() + kFeatureStride, second.data(), 4) == 0);

    Require(sceFaceTrackerRegisterUser(11, feature.data(), 16, context.data()) == kErrFull);

    Require(sceFaceTrackerUnregisterUser(7, context.data()) == 0);
    Require(entries[0] == 0 && ReadI32(entries.data() + 4) == -1 && ReadI32(entries.data() + 8) == -1);

    bool wiped = true;
    for (int i = 0; i < kFeatureElementCount; ++i) {
        const std::uint8_t* element = features.data() + static_cast<std::size_t>(i) * kFeatureElementStride;
        for (std::size_t b = 0; b < 0x400 && wiped; ++b) {
            wiped = element[b] == 0;
        }
        wiped = wiped && ReadU64(element + 0x400) == 0x1ffffffffULL && ReadU64(element + 0x408) == 0;
    }
    Require(wiped);

    Require(sceFaceTrackerUnregisterUser(7, context.data()) == kErrNotFound);
    Require(sceFaceTrackerRegisterUser(7, feature.data(), 16, context.data()) == 0);

    void* featureOut = nullptr;
    int featureSize = -1;
    Require(sceFaceTrackerGetUserFeature(99, &featureOut, &featureSize, context.data()) == kErrNotFound);
    Require(featureOut == nullptr && featureSize == -1);
    Require(sceFaceTrackerGetUserFeature(7, &featureOut, &featureSize, context.data()) == 0);
    Require(featureOut == static_cast<void*>(features.data()));
    Require(featureSize == 0x4100);
    Require(std::memcmp(features.data(), feature.data(), 16) == 0);

    const std::size_t pageBytes = PageBytes();
    const std::size_t splitBytes = 4 * pageBytes;
    auto* const splitAllocation = MapPages(splitBytes);
    auto* const splitContext =
        ContextWithReadableInitFlag(splitAllocation, pageBytes, kUserDb + kUserDbCount);
    ProtectPages(splitAllocation + pageBytes, pageBytes, false, false);
    RequireGuestFault(
        [&] { sceFaceTrackerRegisterUser(1, feature.data(), 16, splitContext); },
        "sceFaceTrackerRegisterUser");
    RequireGuestFault([&] { sceFaceTrackerUnregisterUser(1, splitContext); },
                      "sceFaceTrackerUnregisterUser");
    void* splitFeature = nullptr;
    int splitSize = 0;
    RequireGuestFault(
        [&] { sceFaceTrackerGetUserFeature(1, &splitFeature, &splitSize, splitContext); },
        "sceFaceTrackerGetUserFeature");
    Require(sceFaceTrackerRegisterUser(0, feature.data(), 16, splitContext) == kErrInvalid);
    UnmapPages(splitAllocation, splitBytes);

    auto* const headerAllocation = MapPages(splitBytes);
    auto* const headerContext = headerAllocation + 2 * pageBytes - kInitFlag;
    std::memset(headerAllocation, 0, splitBytes);
    headerContext[kInitFlag] = 1;
    ProtectPages(headerAllocation + pageBytes, pageBytes, false, false);
    RequireGuestFault(
        [&] { sceFaceTrackerRegisterUser(1, feature.data(), 16, headerContext); },
        "sceFaceTrackerRegisterUser");
    RequireGuestFault([&] { sceFaceTrackerUnregisterUser(1, headerContext); },
                      "sceFaceTrackerUnregisterUser");
    RequireGuestFault(
        [&] { sceFaceTrackerGetUserFeature(1, &splitFeature, &splitSize, headerContext); },
        "sceFaceTrackerGetUserFeature");
    UnmapPages(headerAllocation, splitBytes);

    const std::size_t tableBytes = ((2 * kFeatureStride + pageBytes - 1) / pageBytes) * pageBytes;
    auto* const tableAllocation = MapPages(pageBytes + tableBytes);
    auto* const mappedEntries = tableAllocation;
    auto* const mappedFeatures = tableAllocation + pageBytes;
    std::memset(tableAllocation, 0, pageBytes + tableBytes);
    std::vector<std::uint8_t> readOnlyContext(kContextSize, 0);
    readOnlyContext[kInitFlag] = 1;
    WritePtr(readOnlyContext.data() + kUserDb + kUserDbEntries, mappedEntries);
    WritePtr(readOnlyContext.data() + kUserDb + kUserDbFeatures, mappedFeatures);
    WriteI32(readOnlyContext.data() + kUserDb + kUserDbCount, 2);
    mappedEntries[0] = 1;
    WriteI32(mappedEntries + 8, 3);
    ProtectPages(tableAllocation, pageBytes + tableBytes, true, false);
    RequireGuestFault(
        [&] { sceFaceTrackerRegisterUser(4, feature.data(), 16, readOnlyContext.data()); },
        "sceFaceTrackerRegisterUser");
    RequireGuestFault([&] { sceFaceTrackerUnregisterUser(3, readOnlyContext.data()); },
                      "sceFaceTrackerUnregisterUser");
    void* readOnlyFeature = nullptr;
    int readOnlySize = 0;
    Require(sceFaceTrackerGetUserFeature(3, &readOnlyFeature, &readOnlySize, readOnlyContext.data()) == 0);
    Require(readOnlyFeature == static_cast<void*>(mappedFeatures) && readOnlySize == 0x4100);
    ProtectPages(tableAllocation, pageBytes + tableBytes, true, true);
    UnmapPages(tableAllocation, pageBytes + tableBytes);

    auto* const straddleWriteAllocation = MapPages(3 * pageBytes);
    auto* const straddleEntries = straddleWriteAllocation + pageBytes - 8;
    std::memset(straddleWriteAllocation, 0, 3 * pageBytes);
    std::vector<std::uint8_t> straddleFeatures(kFeatureStride, 0);
    std::vector<std::uint8_t> straddleContext(kContextSize, 0);
    straddleContext[kInitFlag] = 1;
    WritePtr(straddleContext.data() + kUserDb + kUserDbEntries, straddleEntries);
    WritePtr(straddleContext.data() + kUserDb + kUserDbFeatures, straddleFeatures.data());
    WriteI32(straddleContext.data() + kUserDb + kUserDbCount, 1);
    ProtectPages(straddleWriteAllocation + pageBytes, pageBytes, true, false);
    RequireGuestFault(
        [&] { sceFaceTrackerRegisterUser(4, feature.data(), 16, straddleContext.data()); },
        "sceFaceTrackerRegisterUser");
    UnmapPages(straddleWriteAllocation, 3 * pageBytes);

    return 0;
}
