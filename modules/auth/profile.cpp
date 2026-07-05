#include "profile.hpp"

#include "../core/logger.hpp"

#include <Windows.h>

#include <cstddef>
#include <cstdint>
#include <cstring>

namespace
{
    bool accessible(const void* address, std::size_t size, bool write)
    {
        if (address == nullptr || size == 0)
            return false;

        MEMORY_BASIC_INFORMATION information{};
        if (VirtualQuery(address, &information, sizeof(information)) == 0 ||
            information.State != MEM_COMMIT ||
            (information.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0)
        {
            return false;
        }

        const auto begin = reinterpret_cast<std::uintptr_t>(address);
        const auto end =
            reinterpret_cast<std::uintptr_t>(information.BaseAddress) + information.RegionSize;
        if (begin > end || size > end - begin)
            return false;

        if (!write)
            return true;

        const DWORD protection = information.Protect & 0xFF;
        return protection == PAGE_READWRITE ||
            protection == PAGE_WRITECOPY ||
            protection == PAGE_EXECUTE_READWRITE ||
            protection == PAGE_EXECUTE_WRITECOPY;
    }

    HMODULE find_crt()
    {
        if (const HMODULE release = GetModuleHandleW(L"ucrtbase.dll"))
            return release;
        return GetModuleHandleW(L"ucrtbased.dll");
    }
}

auth::Profile::Profile(resolver::ObjectLayout layout)
    : layout_(layout)
{
    if (const HMODULE runtime = find_crt())
    {
        const FARPROC procedure = GetProcAddress(runtime, "malloc");
        static_assert(sizeof(procedure) == sizeof(allocate_));
        std::memcpy(&allocate_, &procedure, sizeof(allocate_));
    }

    logger::write("profile allocator: %p", reinterpret_cast<void*>(allocate_));
}

bool auth::Profile::ready() const
{
    return allocate_ != nullptr;
}

void auth::Profile::apply_response(void* instance) const
{
    if (instance == nullptr)
        return;

    auto* object = static_cast<std::byte*>(instance);
    object[layout_.response_success] = std::byte{ 1 };
    object[layout_.response_paid] = std::byte{ 1 };
    write_string(
        object + layout_.response_message,
        "Authenticated",
        "response.message");

    logger::write("response accepted for %p", instance);
}

void auth::Profile::apply_identity(void* instance) const
{
    if (instance == nullptr)
        return;

    auto* object = static_cast<std::byte*>(instance);
    write_string(object + layout_.username, "diwnxss", "username");
    write_string(object + layout_.ip, "95.5.105.199", "ip");
    write_string(
        object + layout_.hwid,
        "S-1-5-21-2905609133-2690752310-3489066890-1001",
        "hwid");
    write_string(object + layout_.created_at, "1741792316", "createdate");
    write_string(object + layout_.last_login, "1741923234", "lastlogin");
    apply_subscription(instance);
}

void auth::Profile::keep_owner_atom(void* instance) const
{
    if (instance == nullptr)
        return;

    const auto* value =
        static_cast<const std::byte*>(instance) + layout_.owner_id;
    if (!accessible(value, 0x20, false))
        return;

    const auto length = *reinterpret_cast<const std::size_t*>(value + 0x10);
    const auto capacity = *reinterpret_cast<const std::size_t*>(value + 0x18);
    if (length == 0 || length > 255 || capacity < length)
        return;

    const char* owner = capacity <= 15
        ? reinterpret_cast<const char*>(value)
        : *reinterpret_cast<const char* const*>(value);

    if (!accessible(owner, length + 1, false) || owner[length] != '\0')
        return;

    const ATOM atom = GlobalAddAtomA(owner);
    logger::write(
        "owner atom: %.*s -> %#x",
        static_cast<int>(length),
        owner,
        static_cast<unsigned int>(atom));
}

bool auth::Profile::write_string(
    void* object,
    const char* replacement,
    const char* field) const
{
    if (!accessible(object, 0x20, true))
    {
        logger::write("%s: invalid string object %p", field, object);
        return false;
    }

    auto* storage = static_cast<std::byte*>(object);
    auto* length = reinterpret_cast<std::size_t*>(storage + 0x10);
    auto* capacity = reinterpret_cast<std::size_t*>(storage + 0x18);
    const std::size_t wanted = std::strlen(replacement);

    char* destination = nullptr;
    if (*capacity <= 15 && wanted <= 15)
    {
        destination = reinterpret_cast<char*>(storage);
        *capacity = 15;
    }
    else if (*capacity > 15 && wanted <= *capacity)
    {
        destination = *reinterpret_cast<char**>(storage);
    }
    else
    {
        destination = allocate_ == nullptr
            ? nullptr
            : static_cast<char*>(allocate_(wanted + 1));
        if (!accessible(destination, wanted + 1, true))
        {
            logger::write("%s: allocation failed", field);
            return false;
        }

        *reinterpret_cast<char**>(storage) = destination;
        *capacity = wanted;
    }

    if (!accessible(destination, wanted + 1, true))
        return false;

    std::memcpy(destination, replacement, wanted + 1);
    *length = wanted;
    logger::write("%s = %s", field, replacement);
    return true;
}

bool auth::Profile::initialize_small_string(void* object, const char* value) const
{
    const std::size_t length = std::strlen(value);
    if (length > 15 || !accessible(object, 0x20, true))
        return false;

    std::memset(object, 0, 0x20);
    std::memcpy(object, value, length + 1);

    auto* storage = static_cast<std::byte*>(object);
    *reinterpret_cast<std::size_t*>(storage + 0x10) = length;
    *reinterpret_cast<std::size_t*>(storage + 0x18) = 15;
    return true;
}

void auth::Profile::apply_subscription(void* instance) const
{
    struct Vector
    {
        std::byte* begin;
        std::byte* end;
        std::byte* capacity;
    };

    auto* list = reinterpret_cast<Vector*>(
        static_cast<std::byte*>(instance) + layout_.subscriptions);
    if (!accessible(list, sizeof(*list), true))
        return;

    constexpr std::size_t subscription_size = 0x40;
    std::byte* item = nullptr;

    if (list->begin == nullptr && list->end == nullptr && list->capacity == nullptr)
    {
        item = allocate_ == nullptr
            ? nullptr
            : static_cast<std::byte*>(allocate_(subscription_size));
        if (!accessible(item, subscription_size, true))
            return;

        list->begin = item;
        list->end = item + subscription_size;
        list->capacity = list->end;
    }
    else if (list->begin != nullptr &&
        list->capacity >= list->begin + subscription_size &&
        accessible(list->begin, subscription_size, true))
    {
        item = list->begin;
        list->end = list->begin + subscription_size;
    }
    else
    {
        logger::write("subscription vector layout rejected");
        return;
    }

    if (initialize_small_string(item, "default") &&
        initialize_small_string(item + 0x20, "1773349242"))
    {
        logger::write("subscription = default / 1773349242");
    }
}
