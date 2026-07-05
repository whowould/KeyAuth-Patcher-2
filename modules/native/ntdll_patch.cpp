#include "ntdll_patch.hpp"

#include <Windows.h>

#include <cstring>

void native::restore_ntprotect_entry()
{
    const HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    if (ntdll == nullptr)
        return;

    const auto* query_section = reinterpret_cast<const unsigned char*>(
        GetProcAddress(ntdll, "NtQuerySection"));
    auto* protect_memory = reinterpret_cast<unsigned char*>(
        GetProcAddress(ntdll, "NtProtectVirtualMemory"));
    if (query_section == nullptr || protect_memory == nullptr)
        return;

    const unsigned char service_number = query_section[4] - 1;
    const unsigned char entry[] = { 0x4C, 0x8B, 0xD1, 0xB8, service_number };

    DWORD previous_protection = 0;
    if (!VirtualProtect(
            protect_memory,
            sizeof(entry),
            PAGE_EXECUTE_READWRITE,
            &previous_protection))
    {
        return;
    }

    std::memcpy(protect_memory, entry, sizeof(entry));
    FlushInstructionCache(GetCurrentProcess(), protect_memory, sizeof(entry));

    DWORD ignored = 0;
    VirtualProtect(
        protect_memory,
        sizeof(entry),
        previous_protection,
        &ignored);
}

