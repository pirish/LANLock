"""Interactive GTK3 Anaconda Spoke + shared testable Spoke Controller (FR-031, FR-032, FR-036).

`LanLockSpokeController` encapsulates every GUI/TUI state transition (LUKS presence guard,
network-offline warning, LLDESC1 descriptor import, anti-TOFU explicit fingerprint confirmation,
non-consuming bootstrap discovery, and printable break-glass confirmation) without importing GTK,
so it is 100% unit-testable on standard Linux hosts.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

from ...discovery import (
    BootstrapSnapshot,
    DiscoveredPolicy,
    DiscoveryError,
    ServerIdentitySnapshot,
    fetch_bootstrap,
    fetch_server_identity,
)
from ...luks_probe import LuksVolumeRef, detect_luks_volumes, is_network_connected
from ...model import (
    BeaconRef,
    BreakGlassMode,
    LanLockAddonConfig,
    fingerprint_matches,
)


@dataclass
class SpokeUiState:
    luks_available: bool = False
    network_online: bool = False
    luks_volumes: list[LuksVolumeRef] = field(default_factory=list)
    inspected_identity: Optional[ServerIdentitySnapshot] = None
    discovered_policies: list[DiscoveredPolicy] = field(default_factory=list)
    discovered_beacons: list[BeaconRef] = field(default_factory=list)
    last_message: str = ""
    last_error: str = ""
    token_remaining_uses: Optional[int] = None


class LanLockSpokeController:
    """Toolkit-agnostic interactive controller shared by GTK3 GUI and Simpleline TUI spokes."""

    def __init__(
        self,
        config: Optional[LanLockAddonConfig] = None,
        *,
        luks_detector: Callable[[], list[LuksVolumeRef]] = detect_luks_volumes,
        network_checker: Callable[[], bool] = is_network_connected,
        identity_fetcher: Callable[..., ServerIdentitySnapshot] = fetch_server_identity,
        bootstrap_fetcher: Callable[..., BootstrapSnapshot] = fetch_bootstrap,
    ) -> None:
        self.config = config or LanLockAddonConfig()
        self._luks_detector = luks_detector
        self._network_checker = network_checker
        self._identity_fetcher = identity_fetcher
        self._bootstrap_fetcher = bootstrap_fetcher
        self.state = SpokeUiState()
        self.refresh_environment()

    def refresh_environment(self) -> SpokeUiState:
        """Refresh LUKS volume presence and installer network state."""
        self.state.luks_volumes = list(self._luks_detector())
        self.state.luks_available = len(self.state.luks_volumes) > 0
        self.state.network_online = bool(self._network_checker())
        if not self.state.luks_available:
            self.config.enabled = False
        return self.state

    @property
    def is_sensitive(self) -> bool:
        """Spoke stays inactive until LUKS disk encryption is enabled in Storage (FR-032)."""
        return self.state.luks_available

    @property
    def hub_status(self) -> str:
        """Status text shown on Anaconda's Installation Summary hub."""
        if not self.state.luks_available:
            return "Disabled — enable LUKS disk encryption in Storage first"
        if not self.config.enabled:
            return "Not enabled (manual LUKS passphrase only)"
        if not self.state.network_online:
            return "Network offline — configure Network & Host Name first"
        errors = self.config.validate(unattended=False)
        if errors:
            return f"Configuration incomplete: {errors[0]}"
        return f"Enabled ({self.config.server_admin_url}, {self.config.breakglass_mode.value})"

    @property
    def is_completed(self) -> bool:
        """True when Anaconda may proceed with installation (either disabled or fully valid)."""
        if not self.state.luks_available or not self.config.enabled:
            return True
        if not self.state.network_online:
            return False
        if self.config.validate(unattended=False):
            return False
        if (
            self.config.breakglass_mode == BreakGlassMode.INTERACTIVE_PRINTABLE
            and not self.config.interactive_recovery_confirmed
        ):
            return False
        return True

    def set_enabled(self, enabled: bool) -> bool:
        self.refresh_environment()
        if enabled and not self.state.luks_available:
            self.config.enabled = False
            self.state.last_error = (
                "LUKS disk encryption must be enabled in Storage before activating LAN Lock."
            )
            return False
        self.config.enabled = enabled
        self.state.last_error = ""
        return True

    def import_descriptor(self, raw_descriptor: str) -> tuple[bool, str]:
        """Import a server-generated LLDESC1:... Enrollment Descriptor (FR-032)."""
        self.refresh_environment()
        if not self.state.luks_available:
            msg = "Enable LUKS encryption in Storage before importing a LAN Lock descriptor."
            self.state.last_error = msg
            return False, msg
        try:
            desc = self.config.apply_descriptor(raw_descriptor)
            msg = (
                f"Imported descriptor for {desc.server_admin_url} "
                f"(pinned {desc.server_fp_sha256[:23]}...)"
            )
            self.state.last_message = msg
            self.state.last_error = ""
            return True, msg
        except ValueError as exc:
            self.state.last_error = str(exc)
            return False, str(exc)

    def fetch_identity_for_confirmation(
        self, server_admin_url: str, *, ca_bundle: Optional[str] = None
    ) -> tuple[bool, Optional[ServerIdentitySnapshot], str]:
        """Step 1 of manual trust setup: fetch server fingerprint WITHOUT trusting it yet."""
        self.refresh_environment()
        if not self.state.network_online:
            msg = (
                "Network is offline. Configure networking in the Network & Host Name "
                "spoke before testing LAN Lock connectivity."
            )
            self.state.last_error = msg
            return False, None, msg
        try:
            ident = self._identity_fetcher(server_admin_url, ca_bundle=ca_bundle)
            self.config.server_admin_url = server_admin_url.strip()
            self.config.fingerprint_confirmed = False
            self.state.inspected_identity = ident
            msg = (
                f"Verify server fingerprint out-of-band before trusting: "
                f"{ident.fingerprint_short} ({ident.fingerprint_sha256})"
            )
            self.state.last_message = msg
            self.state.last_error = ""
            return True, ident, msg
        except DiscoveryError as exc:
            self.state.last_error = str(exc)
            return False, None, str(exc)

    def confirm_inspected_fingerprint(self, operator_confirmed: bool) -> tuple[bool, str]:
        """Step 2 of manual trust setup: explicitly confirm the inspected server fingerprint."""
        ident = self.state.inspected_identity
        if ident is None:
            msg = "No server identity fetched yet; inspect server identity first."
            self.state.last_error = msg
            return False, msg
        if not operator_confirmed:
            self.config.fingerprint_confirmed = False
            msg = "Server fingerprint NOT confirmed; blind Trust-On-First-Use is forbidden."
            self.state.last_error = msg
            return False, msg
        self.config.server_fingerprint = ident.fingerprint_sha256
        self.config.server_pk_hex = ident.server_ed25519_pk_hex
        if not self.config.server_unlock_addr:
            host = (
                self.config.server_admin_url.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
            )
            self.config.server_unlock_addr = f"{host}:{ident.unlock_port}"
        self.config.fingerprint_confirmed = True
        msg = f"Confirmed pinned server fingerprint {ident.fingerprint_short}."
        self.state.last_message = msg
        self.state.last_error = ""
        return True, msg

    def test_and_discover(
        self, *, ca_bundle: Optional[str] = None
    ) -> tuple[bool, Optional[BootstrapSnapshot], str]:
        """Verify pinned fingerprint and run non-consuming /v1/admin/bootstrap discovery."""
        self.refresh_environment()
        if not self.state.luks_available:
            msg = "Enable LUKS disk encryption in Storage first."
            self.state.last_error = msg
            return False, None, msg
        if not self.state.network_online:
            msg = (
                "Network is offline. Configure networking in the Network & Host Name "
                "spoke before testing connectivity."
            )
            self.state.last_error = msg
            return False, None, msg
        if not self.config.fingerprint_confirmed or not self.config.server_fingerprint.strip():
            msg = "Confirm or pin the server cryptographic fingerprint before connecting."
            self.state.last_error = msg
            return False, None, msg
        if not self.config.enroll_token.strip():
            msg = "Enter an enrollment token (or import an LLDESC1 descriptor) first."
            self.state.last_error = msg
            return False, None, msg

        try:
            boot = self._bootstrap_fetcher(
                self.config.server_admin_url,
                self.config.server_fingerprint,
                self.config.enroll_token,
                ca_bundle=ca_bundle,
            )
            if not fingerprint_matches(
                self.config.server_fingerprint, boot.identity.server_ed25519_pk_hex
            ):
                raise DiscoveryError("live server fingerprint mismatch")
            self.config.server_pk_hex = boot.identity.server_ed25519_pk_hex
            if not self.config.server_unlock_addr:
                host = (
                    self.config.server_admin_url.split("://", 1)[-1]
                    .split("/", 1)[0]
                    .split(":", 1)[0]
                )
                self.config.server_unlock_addr = f"{host}:{boot.identity.unlock_port}"
            self.state.inspected_identity = boot.identity
            self.state.discovered_policies = list(boot.policies)
            self.state.discovered_beacons = list(boot.beacons)
            self.state.token_remaining_uses = boot.token_remaining_uses
            if boot.beacons and not self.config.beacons:
                self.config.beacons = list(boot.beacons)
            if not self.config.policy_id and boot.default_policy_id:
                self.config.policy_id = boot.default_policy_id
            msg = (
                f"Connected & verified ({boot.identity.fingerprint_short}): "
                f"{len(boot.beacons)} beacon(s), {len(boot.policies)} policy(ies) discovered."
            )
            self.state.last_message = msg
            self.state.last_error = ""
            return True, boot, msg
        except DiscoveryError as exc:
            self.state.last_error = str(exc)
            return False, None, str(exc)

    def confirm_interactive_printable_recovery(self, operator_acknowledged: bool) -> bool:
        """Require explicit operator confirmation when using printable recovery without USB/escrow."""
        self.config.breakglass_mode = BreakGlassMode.INTERACTIVE_PRINTABLE
        self.config.interactive_recovery_confirmed = bool(operator_acknowledged)
        return self.config.interactive_recovery_confirmed

    @staticmethod
    def render_printable_recovery_sheet(
        *,
        hostname: str,
        client_id: str,
        recovery_fingerprint: str,
        recovery_key: str,
        volume_uuids: list[str],
    ) -> str:
        """Format a printable/scannable emergency recovery sheet for GUI/TUI confirmation (FR-036)."""
        vols = (
            "\n".join(f"  - UUID: {u}" for u in volume_uuids) or "  - (all enrolled LUKS volumes)"
        )
        return (
            "====================================================================\n"
            "LAN LOCK — INTERACTIVE BREAK-GLASS EMERGENCY RECOVERY SHEET\n"
            "====================================================================\n"
            f"Host:        {hostname}\n"
            f"Client ID:   {client_id}\n"
            f"Fingerprint: {recovery_fingerprint}\n"
            f"Recovery Key:\n"
            f"  {recovery_key}\n\n"
            "Target LUKS Volumes:\n"
            f"{vols}\n\n"
            "RECORD THIS RECOVERY KEY OFFLINE NOW (PAPER / PASSWORD VAULT).\n"
            "Offline unlock command from any Linux rescue shell:\n"
            "  cryptsetup open /dev/disk/by-uuid/<UUID> lanlock_recovery\n"
            "====================================================================\n"
        )


# Native Anaconda GTK3 Spoke adapter (only imported when running inside live Anaconda GUI)
try:
    from pyanaconda.ui.categories.system import SystemCategory
    from pyanaconda.ui.gui.spokes import NormalSpoke

    class LanLockSpoke(NormalSpoke):
        builderObjects = ["lanlockSpokeWindow"]
        mainWidgetName = "lanlockSpokeWindow"
        uiFile = "lanlock_spoke.glade"
        category = SystemCategory
        icon = "security-high-symbolic"
        title = "_LAN Lock Disk Encryption"

        def __init__(self, data, storage, payload):
            super().__init__(data, storage, payload)
            self._controller = LanLockSpokeController()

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

        def refresh(self):
            self._controller.refresh_environment()

        def apply(self):
            pass

except ImportError:
    LanLockSpoke = None  # Running outside Anaconda GUI runtime (unit tests / headless)
