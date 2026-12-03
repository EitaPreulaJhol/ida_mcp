"""IDA Pro MCP plugin controller.

This module owns the plugin class, the UI hook that defers autostart and the
netnode-backed (per-IDB) host/port/autostart settings. The top-level
``ida_mcp_loader.py`` is only a thin entry-point shim: it puts the install
folder on ``sys.path`` and re-exports ``IdaMcp``/``PLUGIN_ENTRY`` from here.

Keeping the controller in the package means it can be tested without loading
the entry point, and a namespaced entry-point import (``__plugins__...``) does
not create a second copy of the plugin class.
"""
import os
import sys
import traceback

# ---------------------------------------------------------------------------
# Try to import the plugin base class.  If the import fails (very old IDA,
# broken install, etc.) we fall back to a minimal stub so the plugin can
# still load and report the error to the user.
# ---------------------------------------------------------------------------
try:
    import idaapi
except ImportError:
    idaapi = None

_PLUGIN_KEEP = 1
if idaapi is not None:
    _PLUGIN_KEEP = getattr(idaapi, "PLUGIN_KEEP", 1)

# Plugin base class: inherit from idaapi.plugin_t if available, else use a
# bare class (this only matters when running in IDA; for tests we don't
# care about isinstance).
if idaapi is not None and hasattr(idaapi, "plugin_t"):
    _PluginBase = idaapi.plugin_t
else:
    class _PluginBase:  # type: ignore[no-redef]
        pass


# ---------------------------------------------------------------------------
# UI hook helper — defers server autostart until the UI is fully ready.
# ---------------------------------------------------------------------------

try:
    import ida_kernwin
except ImportError:
    ida_kernwin = None


try:
    import ida_netnode
except ImportError:
    ida_netnode = None


# ---------------------------------------------------------------------------
# Persisted configuration (per-IDB, via netnodes — canonical ida-pro-mcp
# pattern). All helpers are no-ops when ida_netnode is unavailable (e.g.
# outside IDA), in which case defaults are used.
# ---------------------------------------------------------------------------

NETNODE_AUTOSTART = "$ ida_mcp.autostart"
NETNODE_CONFIG = "$ ida_mcp.config"
_ALT_PORT = 0  # altval index for the persisted port (0 = not set)
_ALT_PERSIST = 1  # altval index for the "save host/port" preference
_SUP_HOST = 0  # supval index for the persisted host

# The install folder (the parent of this package), used by the stale-layout
# warning. Works for both the modern ``ida-mcp-bridge/ida_mcp/`` layout and
# the legacy ``plugins/ida_mcp/`` layout.
_PLUGIN_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _get_autostart() -> bool:
    """Read the autostart preference from the IDB. Defaults to False.

    The server only starts with IDA when this IDB explicitly opted in
    (``_set_autostart(True)``); otherwise it is started from the menu or with
    the plugin hotkey.
    """
    if ida_netnode is None:
        return False
    try:
        val = ida_netnode.netnode(NETNODE_AUTOSTART).altval(0)  # 0 = unset, 1 = off, 2 = on
    except Exception:
        return False
    return val == 2


def _set_autostart(enabled: bool) -> None:
    """Persist the autostart preference into the IDB."""
    if ida_netnode is None:
        return
    try:
        ida_netnode.netnode(NETNODE_AUTOSTART, 0, True).altset(0, 2 if enabled else 1)
    except Exception:
        pass


def _get_port(default: int) -> int:
    """Read the persisted server port from the IDB. Defaults to ``default``."""
    if ida_netnode is None:
        return default
    try:
        val = ida_netnode.netnode(NETNODE_CONFIG).altval(_ALT_PORT)  # 0 = unset
    except Exception:
        return default
    return val if val != 0 else default


def _set_port(port: int) -> None:
    """Persist the server port into the IDB."""
    if ida_netnode is None:
        return
    try:
        ida_netnode.netnode(NETNODE_CONFIG, 0, True).altset(_ALT_PORT, port)
    except Exception:
        pass


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1")


def _is_loopback(host: str) -> bool:
    return host.strip().lower() in _LOOPBACK_HOSTS


def _get_host(default: str) -> str:
    """Resolve the bind host. Defaults to ``default``.

    ``IDA_MCP_HOST`` (operator environment) wins and may be any address. The
    IDB-persisted value is honored only when it is loopback: an IDB can come
    from a third party, and a ``0.0.0.0`` stored in it would otherwise expose
    the token-less read-only surface to the network on autostart.
    """
    env_host = os.getenv("IDA_MCP_HOST", "").strip()
    if env_host:
        return env_host
    if ida_netnode is None:
        return default
    try:
        val = ida_netnode.netnode(NETNODE_CONFIG).supstr(_SUP_HOST)
    except Exception:
        return default
    if not val:
        return default
    if not _is_loopback(val):
        try:
            ida_kernwin.msg(
                f"[ida-mcp] WARNING: ignoring non-loopback host {val!r} stored in "
                f"the IDB; binding {default}. Set IDA_MCP_HOST to bind elsewhere.\n"
            )
        except Exception:
            pass
        return default
    return val


def _set_host(host: str) -> None:
    """Persist the server host into the IDB."""
    if ida_netnode is None:
        return
    try:
        ida_netnode.netnode(NETNODE_CONFIG, 0, True).supset(_SUP_HOST, host)
    except Exception:
        pass


def _stop_stale_server(package_name: str) -> None:
    """Stop the server owned by the loaded ``package_name`` modules, if any."""
    rpc = sys.modules.get(f"{package_name}.rpc")
    srv = getattr(rpc, "MCP_SERVER", None)
    if srv is None or not getattr(srv, "_running", False):
        return
    server_mod = sys.modules.get(f"{package_name}.server")
    stop = getattr(server_mod, "stop_server", None)
    port = getattr(server_mod, "_OWN_PORT", None)
    try:
        if callable(stop):
            # stop_server also unregisters the instance and removes hooks.
            stop(port if isinstance(port, int) else 13337)
        else:
            srv.stop()
        msg = f"[ida-mcp] stopped the running server (port {port}) before unloading\n"
    except Exception as e:  # noqa: BLE001 - unloading must still proceed
        msg = f"[ida-mcp] could not stop the running server before unloading: {e}\n"
    try:
        if ida_kernwin is not None:
            ida_kernwin.msg(msg)
        else:
            print(msg, end="")
    except Exception:
        pass


def unload_package(package_name: str) -> None:
    """Remove every module belonging to ``package_name`` from ``sys.modules``.

    Manual hot-reload helper: call ``unload_package("ida_mcp")`` from the IDA
    console and then ``run(0)`` on the plugin to pick up edited sources
    without restarting IDA. Never called automatically.

    A server started from the modules being dropped is stopped first.
    Otherwise the next ``run(0)`` imports a fresh, not-running MCP_SERVER and
    starts a SECOND server (on a fallback port, since the old one still holds
    the port) while the old one keeps serving the stale code.
    """
    _stop_stale_server(package_name)
    to_remove = [
        mod_name
        for mod_name in sys.modules
        if mod_name == package_name or mod_name.startswith(package_name + ".")
    ]
    for mod_name in to_remove:
        del sys.modules[mod_name]


if ida_kernwin is not None:
    class MCPUIHooks(ida_kernwin.UI_Hooks):
        """Defers server autostart until the UI is fully ready."""

        def __init__(self, plugin):
            super().__init__()
            self.plugin = plugin

        def ready_to_run(self):
            if self.plugin.autostart and ida_kernwin.is_idaq():
                try:
                    self.plugin.run(0)
                except Exception as e:
                    try:
                        ida_kernwin.msg(
                            f"[ida-mcp] Server auto-start failed: {e}\n"
                        )
                    except Exception:
                        pass
            self.unhook()
else:
    class MCPUIHooks:  # type: ignore[no-redef]
        def __init__(self, plugin):
            self.plugin = plugin

        def ready_to_run(self):
            pass

        def unhook(self):
            pass


def _warn_legacy_layout() -> None:
    """Warn once when the old root-level install is still next to us.

    The modern layout lives in ``$IDAUSR/plugins/ida-mcp-bridge/``.  Keeping
    ``plugins/ida_mcp_loader.py`` or ``plugins/ida_mcp/`` around lets IDA load
    the stale copy as well, which can start a second server.
    """
    if os.path.basename(_PLUGIN_DIR) != "ida-mcp-bridge":
        return
    parent = os.path.dirname(_PLUGIN_DIR)
    stale = [p for p in (os.path.join(parent, "ida_mcp_loader.py"),
                         os.path.join(parent, "ida_mcp"))
             if os.path.exists(p)]
    if not stale or ida_kernwin is None:
        return
    try:
        ida_kernwin.msg(
            "[ida-mcp] WARNING: legacy plugin files still present next to "
            "the new folder: " + ", ".join(stale) + "\n"
            "[ida-mcp] remove them, or IDA may load the stale copy too.\n")
    except Exception:
        pass


# ---------------------------------------------------------------------------
# MCP server controller — imported lazily so this module loads even when
# the package has internal issues.
# ---------------------------------------------------------------------------

def _start_server(host, port):
    """Start the MCP server; returns the port actually bound.  Imported lazily."""
    from ida_mcp.server import start_server
    bound = start_server(host, port)
    return bound if isinstance(bound, int) else port


def _stop_server(port):
    """Stop the MCP server.  Imported lazily."""
    from ida_mcp.server import stop_server
    stop_server(port)


def _get_mcp_server():
    """Return the shared MCP_SERVER instance.  Imported lazily."""
    from ida_mcp.rpc import MCP_SERVER
    return MCP_SERVER


# ---------------------------------------------------------------------------
# Main plugin class — defined at module level with all required attributes.
# ---------------------------------------------------------------------------

class IdaMcp(_PluginBase):  # type: ignore[misc,valid-type]
    """IDA Pro MCP plugin."""

    flags = _PLUGIN_KEEP
    comment = "IDA MCP Plugin"
    help = "Bridges IDA Pro with AI coding agents via MCP"
    wanted_name = "IDA MCP"
    wanted_hotkey = "Ctrl-Shift-O"

    DEFAULT_HOST = "127.0.0.1"
    DEFAULT_PORT = 13337

    def init(self):
        if ida_kernwin is None:
            return self.flags
        _warn_legacy_layout()
        self.host = _get_host(self.DEFAULT_HOST)
        # requested_port is what the IDB stores; port is what is bound (it
        # differs when the requested one was taken and start fell back).
        self.requested_port = _get_port(self.DEFAULT_PORT)
        self.port = self.requested_port
        self.autostart = _get_autostart()
        self.ui_hook = None
        if self.autostart:
            self.ui_hook = MCPUIHooks(self)
            try:
                # UI_Hooks.hook() -- ida_kernwin has no module-level
                # install_ui_hook()/remove_ui_hook() (never did on 9.x).
                self.ui_hook.hook()
            except Exception:
                pass
        try:
            if ida_kernwin.is_idaq():
                print("[ida-mcp] Plugin loaded (idaq mode)")
                if not self.autostart:
                    print(f"[ida-mcp] server not started; use Edit > Plugins > "
                          f"{self.wanted_name} or {self.wanted_hotkey} to start it")
            else:
                print("[ida-mcp] Plugin loaded (idalib mode)")
        except Exception:
            pass
        return self.flags

    def run(self, arg):
        if ida_kernwin is None:
            return
        try:
            mcp = _get_mcp_server()
        except Exception as e:
            try:
                ida_kernwin.msg(
                    f"[ida-mcp] Cannot load MCP server: {e}\n"
                )
            except Exception:
                pass
            return
        try:
            if getattr(mcp, "_running", False):
                _stop_server(self.port)
            else:
                self.port = _start_server(self.host, self.requested_port)
                if _is_loopback(self.host):
                    _set_host(self.host)
                # Persist the requested port, not a fallback one: a one-off
                # collision must not move this IDB's port for good.
                _set_port(self.requested_port)
                try:
                    ida_kernwin.msg(
                        f"[ida-mcp] listening on http://{self.host}:{self.port}/mcp"
                        f" (append ?unsafe=true for write tools)\n"
                    )
                    if not _is_loopback(self.host):
                        if getattr(mcp, "auth_token", None):
                            ida_kernwin.msg(
                                f"[ida-mcp] bound to non-loopback {self.host}: every "
                                f"request requires the auth token (traffic is plain "
                                f"HTTP - use a trusted network or a tunnel)\n"
                            )
                        else:
                            ida_kernwin.msg(
                                f"[ida-mcp] WARNING: bound to non-loopback {self.host} "
                                f"with auth DISABLED (IDA_MCP_NO_AUTH): every tool, "
                                f"including script execution, is reachable from the "
                                f"network\n"
                            )
                except Exception:
                    pass
        except Exception as e:
            try:
                ida_kernwin.msg(
                    f"[ida-mcp] Server start/stop failed: {e}\n"
                    f"{traceback.format_exc()}\n"
                )
            except Exception:
                pass

    def term(self):
        if ida_kernwin is None:
            return
        try:
            _stop_server(self.port)
        except Exception:
            pass
        try:
            ui_hook = getattr(self, "ui_hook", None)
            if ui_hook is not None:
                ui_hook.unhook()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# PLUGIN_ENTRY at module level — returns a real instance.
# ---------------------------------------------------------------------------

def PLUGIN_ENTRY():
    return IdaMcp()


__all__ = ["IdaMcp", "MCPUIHooks", "PLUGIN_ENTRY", "unload_package"]
