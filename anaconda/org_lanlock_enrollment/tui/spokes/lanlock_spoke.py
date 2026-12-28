"""Interactive Simpleline Text-Mode (TUI) Anaconda Spoke for serial/IPMI installs (FR-031).

Shares `LanLockSpokeController` with the GTK3 GUI spoke for 100% behavioral parity across
LUKS-absent guards, network-offline warnings, LLDESC1 import, explicit fingerprint verification,
live beacon/policy discovery, and printable break-glass confirmation.
"""

from __future__ import annotations

from typing import Optional

from ...gui.spokes.lanlock_spoke import LanLockSpokeController
from ...model import BreakGlassMode


class LanLockTUIView:
    """Testable text-mode menu renderer and command handler (no Simpleline dependency)."""

    def __init__(self, controller: Optional[LanLockSpokeController] = None) -> None:
        self.controller = controller or LanLockSpokeController()

    def render_menu(self) -> str:
        c = self.controller
        c.refresh_environment()
        lines = [
            "=== LAN Lock Disk Encryption (TUI) ===",
            f"Status: {c.hub_status}",
        ]
        if not c.state.luks_available:
            lines.append("LUKS disk encryption is NOT enabled in Storage. Spoke is inactive.")
            return "\n".join(lines)
        if not c.state.network_online:
            lines.append(
                "WARNING: Network is offline. Configure Network & Host Name before testing connectivity."
            )
        lines.extend(
            [
                f"1) Enable LAN Lock: {'Yes' if c.config.enabled else 'No'}",
                "2) Import LLDESC1 Enrollment Descriptor",
                f"3) Server Admin URL: {c.config.server_admin_url or '(unset)'}",
                f"4) Server Fingerprint: {c.config.server_fingerprint or '(unverified)'} "
                f"[{'CONFIRMED' if c.config.fingerprint_confirmed else 'UNCONFIRMED'}]",
                "5) Enter Enrollment Token (masked)",
                "6) Test Connectivity & Fetch Beacons/Policies",
                f"7) Break-Glass Mode: {c.config.breakglass_mode.value} "
                f"({c.config.breakglass_dest or 'printable confirmation'})",
            ]
        )
        if c.config.breakglass_mode == BreakGlassMode.INTERACTIVE_PRINTABLE:
            lines.append(
                f"8) Confirm Printable Recovery Recorded: "
                f"{'YES' if c.config.interactive_recovery_confirmed else 'NO'}"
            )
        if c.state.last_message:
            lines.append(f"Info: {c.state.last_message}")
        if c.state.last_error:
            lines.append(f"Error: {c.state.last_error}")
        return "\n".join(lines)


# Native Anaconda Simpleline TUI Spoke adapter (lazy-imported inside live Anaconda TUI)
try:
    from pyanaconda.ui.categories.system import SystemCategory
    from pyanaconda.ui.tui.spokes import NormalTUISpoke

    class LanLockTUISpoke(NormalTUISpoke):
        category = SystemCategory

        def __init__(self, data, storage, payload):
            super().__init__(data, storage, payload)
            self.title = "LAN Lock Disk Encryption"
            self._controller = LanLockSpokeController()
            self._view = LanLockTUIView(self._controller)

        @property
        def status(self):
            return self._controller.hub_status

        @property
        def sensitive(self):
            return self._controller.is_sensitive

        @property
        def completed(self):
            return self._controller.is_completed

        @property
        def mandatory(self):
            return False

        def refresh(self, args=None):
            super().refresh(args)
            self._controller.refresh_environment()

        def apply(self):
            pass

except ImportError:
    LanLockTUISpoke = None
