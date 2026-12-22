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
constexpr int kErrNotFound = static_cast<int>(0x812a0006);

constexpr std::size_t kContextSize = 0x2000;
constexpr std::size_t kTrackCount = 0x1778;
constexpr std::size_t kTrackBase = 0x1780;
constexpr std::size_t kInitFlag = 0x180c;
constexpr std::size_t kRecordStride = 0x1340;
constexpr std::size_t kRecordTrackId = 0x18;
constexpr std::size_t kRecordUserId = 0x24;

void WriteI32(std::uint8_t* p, std::int32_t v) {
    std::memcpy(p, &v, sizeof(v));
}

void WritePtr(std::uint8_t* p, void* v) {
    std::memcpy(p, &v, sizeof(v));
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

}

int main() {
    Require(sceFaceTrackerGetUserIdByTrackId(1, nullptr) == kErrNullContext);
    Require(sceFaceTrackerGetTrackIdByUserId(1, nullptr) == kErrNullContext);

    std::vector<std::uint8_t> context(kContextSize, 0);
    Require(sceFaceTrackerGetUserIdByTrackId(1, context.data()) == kErrNotInitialized);
    Require(sceFaceTrackerGetTrackIdByUserId(1, context.data()) == kErrNotInitialized);

    context[kInitFlag] = 1;
    Require(sceFaceTrackerGetUserIdByTrackId(-1, context.data()) == kErrInvalid);
    Require(sceFaceTrackerGetTrackIdByUserId(0, context.data()) == kErrInvalid);
    Require(sceFaceTrackerGetTrackIdByUserId(-2, context.data()) == kErrInvalid);
    Require(sceFaceTrackerGetUserIdByTrackId(1, context.data()) == kErrNotFound);
    Require(sceFaceTrackerGetTrackIdByUserId(1, context.data()) == kErrNotFound);

    std::vector<std::uint8_t> records(2 * kRecordStride, 0);
    WritePtr(context.data() + kTrackBase, records.data());
    WriteI32(context.data() + kTrackCount, 2);
    WriteI32(records.data() + kRecordTrackId, 3);
    WriteI32(records.data() + kRecordUserId, 42);
    WriteI32(records.data() + kRecordStride + kRecordTrackId, 9);
    WriteI32(records.data() + kRecordStride + kRecordUserId, -1);

    Require(sceFaceTrackerGetUserIdByTrackId(3, context.data()) == 42);
    Require(sceFaceTrackerGetTrackIdByUserId(42, context.data()) == 3);
    Require(sceFaceTrackerGetUserIdByTrackId(9, context.data()) == -1);
    Require(sceFaceTrackerGetUserIdByTrackId(0, context.data()) == kErrNotFound);
    Require(sceFaceTrackerGetUserIdByTrackId(4, context.data()) == kErrNotFound);
    Require(sceFaceTrackerGetTrackIdByUserId(5, context.data()) == kErrNotFound);

    WriteI32(context.data() + kTrackCount, 0);
    Require(sceFaceTrackerGetUserIdByTrackId(3, context.data()) == kErrNotFound);
    Require(sceFaceTrackerGetTrackIdByUserId(42, context.data()) == kErrNotFound);

    const std::size_t pageBytes = PageBytes();
    const std::size_t splitBytes = 4 * pageBytes;
    auto* const splitAllocation = MapPages(splitBytes);
    Require(kInitFlag - kTrackCount < pageBytes);
    auto* const splitContext = splitAllocation + 2 * pageBytes - kTrackCount - 2;
    std::memset(splitAllocation, 0, splitBytes);
    splitContext[kInitFlag] = 1;
    ProtectPages(splitAllocation + pageBytes, pageBytes, false, false);
    RequireGuestFault([&] { sceFaceTrackerGetUserIdByTrackId(1, splitContext); },
                      "sceFaceTrackerGetUserIdByTrackId");
    RequireGuestFault([&] { sceFaceTrackerGetTrackIdByUserId(1, splitContext); },
                      "sceFaceTrackerGetTrackIdByUserId");
    Require(sceFaceTrackerGetUserIdByTrackId(-1, splitContext) == kErrInvalid);
    UnmapPages(splitAllocation, splitBytes);

    auto* const headerAllocation = MapPages(splitBytes);
    auto* const headerContext = headerAllocation + 2 * pageBytes - kInitFlag;
    std::memset(headerAllocation, 0, splitBytes);
    headerContext[kInitFlag] = 1;
    ProtectPages(headerAllocation + pageBytes, pageBytes, false, false);
    RequireGuestFault([&] { sceFaceTrackerGetUserIdByTrackId(1, headerContext); },
                      "sceFaceTrackerGetUserIdByTrackId");
    RequireGuestFault([&] { sceFaceTrackerGetTrackIdByUserId(1, headerContext); },
                      "sceFaceTrackerGetTrackIdByUserId");
    UnmapPages(headerAllocation, splitBytes);

    return 0;
}
