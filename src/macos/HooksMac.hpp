#pragma once

namespace HooksMac {
    void Install(bool enableNetworkHooks);
    void Uninstall();
    bool IsProxyReachable();
}
