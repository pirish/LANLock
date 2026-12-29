Name:           lanlock
Version:        0.1.0
Release:        1%{?dist}
Summary:        LAN Lock split-secret early-boot LUKS unlock client, dracut module, and Anaconda addon

License:        MIT OR Apache-2.0
URL:            https://github.com/lan-lock/lan_lock
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo >= 1.86
BuildRequires:  rust >= 1.86
BuildRequires:  python3-devel

%description
LAN Lock provides unattended, environment-attested split-secret LUKS disk
decryption on trusted local networks with joint-seizure defense via off-site
beacons and mandatory offline break-glass emergency recovery.

%package client
Summary:        LAN Lock enrollment CLI and early-boot askpass agent
Requires:       cryptsetup

%description client
Provides the lanlock enrollment/lifecycle CLI and the minimal lanlock-client
early-boot systemd-ask-password agent for LUKS decryption.

%package dracut
Summary:        LAN Lock early-boot dracut module (90lanlock)
Requires:       %{name}-client = %{version}-%{release}
Requires:       dracut
Requires:       dracut-network
BuildArch:      noarch

%description dracut
Installs the 90lanlock dracut early-boot module for unattended LUKS unlock
with bounded boot-race retries and immediate console passphrase fallback.

%package anaconda-addon
Summary:        RHEL-family Anaconda modular installer addon for day-zero LAN Lock enrollment
Requires:       anaconda-core >= 34
Requires:       python3 >= 3.9
BuildArch:      noarch

%description anaconda-addon
Native Anaconda modular D-Bus addon (org_lanlock_enrollment) supporting GUI
and TUI interactive spokes and unattended Kickstart %addon provisioning with
mandatory break-glass escrow and post-install secret scrubbing.

%prep
%autosetup

%build
cargo build --release --locked -p lanlock-client -p lanlock-enroll

%install
install -D -m 0755 target/release/lanlock %{buildroot}%{_bindir}/lanlock
install -D -m 0755 target/release/lanlock-client %{buildroot}%{_bindir}/lanlock-client

install -d -m 0755 %{buildroot}/usr/lib/dracut/modules.d/90lanlock
install -m 0755 dracut/90lanlock/module-setup.sh %{buildroot}/usr/lib/dracut/modules.d/90lanlock/module-setup.sh
install -m 0644 dracut/90lanlock/lanlock-luks-askpass.path %{buildroot}/usr/lib/dracut/modules.d/90lanlock/lanlock-luks-askpass.path
install -m 0644 dracut/90lanlock/lanlock-luks-askpass.service %{buildroot}/usr/lib/dracut/modules.d/90lanlock/lanlock-luks-askpass.service

install -d -m 0755 %{buildroot}/usr/share/anaconda/addons/org_lanlock_enrollment
cp -a anaconda/org_lanlock_enrollment/. %{buildroot}/usr/share/anaconda/addons/org_lanlock_enrollment/
find %{buildroot}/usr/share/anaconda/addons/org_lanlock_enrollment -name '__pycache__' -type d -exec rm -rf {} +

install -D -m 0644 anaconda/dbus/org.fedoraproject.Anaconda.Addons.LanLock.service \
    %{buildroot}/usr/share/anaconda/dbus/services/org.fedoraproject.Anaconda.Addons.LanLock.service
install -D -m 0644 anaconda/dbus/org.fedoraproject.Anaconda.Addons.LanLock.conf \
    %{buildroot}/usr/share/anaconda/dbus/confs/org.fedoraproject.Anaconda.Addons.LanLock.conf

%files client
%{_bindir}/lanlock
%{_bindir}/lanlock-client

%files dracut
/usr/lib/dracut/modules.d/90lanlock/

%files anaconda-addon
/usr/share/anaconda/addons/org_lanlock_enrollment/
/usr/share/anaconda/dbus/services/org.fedoraproject.Anaconda.Addons.LanLock.service
/usr/share/anaconda/dbus/confs/org.fedoraproject.Anaconda.Addons.LanLock.conf

%changelog
* Mon Dec 28 2026 LAN Lock Maintainers <maintainers@lanlock.local> - 0.1.0-1
- Initial release of lanlock-client, lanlock-dracut, and lanlock-anaconda-addon
