#include "bootstrap.hpp"

#include "../auth/profile.hpp"
#include "../core/logger.hpp"
#include "../hooks/auth_hooks.hpp"
#include "../memory/function_catalog.hpp"
#include "../memory/process_image.hpp"
#include "../resolver/auth_resolver.hpp"

#include <memory>

namespace
{
    std::unique_ptr<auth::Profile> profile;
}

DWORD WINAPI runtime::start(void*)
{
    logger::open();

    const memory::ProcessImage image;
    if (!image.valid())
    {
        logger::write("main image is not a valid x64 PE");
        return 1;
    }

    const memory::FunctionCatalog functions(image);
    logger::write(
        "image=%p size=%#zx runtime functions=%zu",
        image.base(),
        image.size(),
        functions.functions().size());

    const resolver::AuthResolver resolver(image, functions);
    const auto targets = resolver.resolve();
    if (!targets)
    {
        logger::write("semantic resolution failed");
        return 2;
    }

    profile = std::make_unique<auth::Profile>(targets->layout);
    if (!profile->ready())
    {
        logger::write("target CRT allocator was not found");
        return 3;
    }

    if (!hooks::install(*targets, *profile))
    {
        logger::write("hook installation failed");
        return 4;
    }

    logger::write("ready");
    return 0;
}

