#include "logger.hpp"

#include <Windows.h>

#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace
{
    HANDLE console = INVALID_HANDLE_VALUE;
}

void logger::open()
{
    if (GetConsoleWindow() == nullptr)
        AllocConsole();

    SetConsoleTitleW(L"KeyAuth test module");
    console = CreateFileW(
        L"CONOUT$",
        GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        0,
        nullptr);

    write("logger ready");
}

void logger::write(const char* format, ...)
{
    char message[2048]{};

    va_list arguments;
    va_start(arguments, format);
    std::vsnprintf(message, sizeof(message), format, arguments);
    va_end(arguments);

    SYSTEMTIME now{};
    GetLocalTime(&now);

    char line[2304]{};
    std::snprintf(
        line,
        sizeof(line),
        "[%02u:%02u:%02u.%03u] [T%lu] %s\r\n",
        now.wHour,
        now.wMinute,
        now.wSecond,
        now.wMilliseconds,
        GetCurrentThreadId(),
        message);

    if (console != INVALID_HANDLE_VALUE)
    {
        DWORD written = 0;
        WriteFile(console, line, static_cast<DWORD>(std::strlen(line)), &written, nullptr);
    }

    OutputDebugStringA(line);
}
