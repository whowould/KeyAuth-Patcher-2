#include <Windows.h>

#include "modules/native/ntdll_patch.hpp"
#include "modules/runtime/bootstrap.hpp"

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    if (reason != DLL_PROCESS_ATTACH)
        return TRUE;

    DisableThreadLibraryCalls(module);
    native::restore_ntprotect_entry();

    const HANDLE worker = CreateThread(nullptr, 0, runtime::start, nullptr, 0, nullptr);
    if (worker != nullptr)
        CloseHandle(worker);

    return TRUE;
}

