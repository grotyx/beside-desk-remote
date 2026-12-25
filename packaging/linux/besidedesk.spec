# B8-PKG: packages the tree packaging/linux/build.sh staged; run that script, not rpmbuild directly.
%global debug_package %{nil}
%global __strip /bin/true

Name:           besidedesk
Version:        %{bd_version}
Release:        1
Summary:        %{bd_summary}
License:        AGPL-3.0-only
Packager:       Hwanis Inc. <contact@hwanis.com>
URL:            https://besidedesk.hwanis.com
Requires:       %{bd_requires}
Recommends:     vulkan-loader
Recommends:     xdg-utils

%description
BesideDesk shows and controls another computer's screen over a direct,
end-to-end encrypted connection. A session needs the remote user's consent and a
one-time password, or a remembered device with an unattended-access password.

%install
cp -a %{bd_stage}/. %{buildroot}/

%files
/usr/bin/besidedesk
/usr/share/applications/besidedesk.desktop
/usr/share/icons/hicolor/*/apps/besidedesk.png
%doc /usr/share/doc/besidedesk
