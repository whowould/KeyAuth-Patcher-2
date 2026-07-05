#include "auth_hooks.hpp"

#include "../core/logger.hpp"

#include <MinHook.h>

namespace
{
    using LoadResponse = void(__fastcall*)(void*, void*);
    using Check = void(__fastcall*)(void*, bool);
    using LocalAuthValid = bool(__fastcall*)(void*, bool);
    using IntegrityCheck = bool(__fastcall*)(const char*, bool);
    using AuthenticationCommit = void(__fastcall*)(void*);

    LoadResponse original_load_response{};
    Check original_check{};
    AuthenticationCommit original_commit{};
    auth::Profile* active_profile{};

    void __fastcall load_response_hook(void* instance, void* json)
    {
        original_load_response(instance, json);
        active_profile->apply_response(instance);
        active_profile->apply_identity(instance);
    }

    void __fastcall check_hook(void* instance, bool paid)
    {
        original_check(instance, paid);
        active_profile->apply_response(instance);
        active_profile->keep_owner_atom(instance);
    }

    bool __fastcall local_auth_hook(void*, bool)
    {
        return true;
    }

    bool __fastcall integrity_hook(const char*, bool)
    {
        return false;
    }

    void __fastcall commit_hook(void* instance)
    {
        original_commit(instance);
        active_profile->apply_response(instance);
        active_profile->apply_identity(instance);
        active_profile->keep_owner_atom(instance);
    }

    template <typename Original, typename Detour>
    bool create(void* target, Detour detour, Original& original, const char* name)
    {
        const MH_STATUS status = MH_CreateHook(
            target,
            reinterpret_cast<void*>(detour),
            reinterpret_cast<void**>(&original));
        logger::write("%s hook: %s", name, MH_StatusToString(status));
        return status == MH_OK;
    }
}

bool hooks::install(const resolver::AuthTargets& targets, auth::Profile& profile)
{
    active_profile = &profile;

    const MH_STATUS initialized = MH_Initialize();
    if (initialized != MH_OK && initialized != MH_ERROR_ALREADY_INITIALIZED)
    {
        logger::write("MinHook initialization failed: %s", MH_StatusToString(initialized));
        return false;
    }

    LocalAuthValid ignored_local_auth{};
    IntegrityCheck ignored_integrity{};

    if (!create(
            targets.load_response,
            &load_response_hook,
            original_load_response,
            "load_response_data") ||
        !create(targets.check, &check_hook, original_check, "api::check") ||
        !create(
            targets.local_auth_valid,
            &local_auth_hook,
            ignored_local_auth,
            "local_auth_valid") ||
        !create(
            targets.integrity_check,
            &integrity_hook,
            ignored_integrity,
            "check_section_integrity") ||
        !create(
            targets.authentication_commit,
            &commit_hook,
            original_commit,
            "authentication commit"))
    {
        return false;
    }

    const MH_STATUS enabled = MH_EnableHook(MH_ALL_HOOKS);
    logger::write("enable hooks: %s", MH_StatusToString(enabled));
    return enabled == MH_OK;
}

