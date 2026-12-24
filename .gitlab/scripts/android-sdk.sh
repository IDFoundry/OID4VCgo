#!/bin/sh
# Installs Android SDK packages into ANDROID_HOME, each from one named
# archive in Google's repository, checked against the SHA-256 recorded
# below:
#
#   android-sdk.sh PACKAGE...
#
# PACKAGE is the package's directory in the SDK: platform-tools,
# platforms/android-37.0, ndk/30.0.16248370 and so on.
#
# sdkmanager isn't used. It installs a package only at its latest
# revision, and the one in the command-line tools pinned here hands the
# work to an "Android CLI" that it downloads first, at its latest.
#
# A package is installed when its directory records its archive's
# SHA-256 (.sha256), so it is installed again only when its pin moves.
# To move one, take the archive's name and SHA-1 from Google's listing
# (repository2-3.xml under REPOSITORY, or
# sys-img/google_apis/sys-img2-3.xml for a system image), download the
# archive, check that SHA-1, and record both here with its SHA-256.
set -eu

REPOSITORY=https://dl.google.com/android/repository

# A row is a package's directory, the host its archive is for (any,
# uname's system, or system-machine where Google's listing names an
# architecture), the archive under REPOSITORY, its SHA-256, and the
# SHA-1 the listing gave for it, which nothing here reads.
pins() {
	cat <<'EOF'
cmdline-tools/latest darwin-arm64 commandlinetools-mac_arm64-17093898_latest.zip ad8b5eb52d4c3138caa7cc23533d6ac2fb2768276c4c2ccf903965e89a39bb9a 5b48dd166df0f8c1fd468a2420f1b763df069a9c
platform-tools linux platform-tools_r37.0.3-linux.zip 214548146cadb2ca3508143d8a1d4be4c59de5bb837253e3ede89ed74cf450d1 e1579b288a7ae4e9bc28dedec6a154d78b3c04ed
platform-tools darwin platform-tools_r37.0.3-darwin.zip df21339b9371fef9b19264404338dc686f59a88a1dce634b963da344909001d6 d48920e2650321710b4d15d3acd9e277d59cd55b
platforms/android-37.0 any platform-37.0_r02.zip 840b23e827f96e64aea4c89a1194aac3dc5f6bad37edb231c5c795d890330e8d ed8ebf7f8822a4de5686d427f237d2fa30ff7410
build-tools/36.0.0 linux build-tools_r36_linux.zip 5d9ac77fb6ff43d9da518a337b4fcf8f9097113df531d99ccefe80ef7ce8250b b0b6376977657e8ad9b969bacf4093601da2c6fb
build-tools/36.0.0 darwin build-tools_r36_macosx.zip 04e7f3a72044de4926fa038fa0e251a37bba1e1c3fb8beab6f8401bfd9eb4bf3 199ae0047ee61e842f8ee0c6d3918e44fb9a1f83
ndk/30.0.16248370 linux android-ndk-r30-linux.zip 753611f410d002cfcd3f3dc2ef49aad532089d3180b436c060a90bf0fcb64df2 5107f898313790e449e87eee2183d9a20602dee9
ndk/30.0.16248370 darwin android-ndk-r30-darwin.zip d125634de97b26deb1e1bb1a562f9d839aa5803d1784a1e414485f5ccbe6739f c060be96767eefbb8e0a27796d6f43115fc1a0c4
emulator darwin-arm64 emulator-darwin_aarch64-16970787.zip 9824ef77c4319fe123e6446d9a8b88e49c51eea458ef85986f7fc309499ee3ac 3ec739595d44092e835f006d806dd380bc8d6dd7
system-images/android-26/google_apis/arm64-v8a any sys-img/google_apis/arm64-v8a-26_r03.zip d004708c0792c97ded8f7f9f8d341eac9534437b3dcd1b9b4b7f5589b35203d3 7a9764f1856119c4ceb311f6c76ff975a4c1e65d
system-images/android-36/google_apis/arm64-v8a any sys-img/google_apis/arm64-v8a-36_r07.zip fb47d861d6f87230ee0fe70f610d579935ca77f41a0eefbf391595d3dc4b5ee2 5a99183b6d924da606260e45fd41a3eb8eca6eb7
EOF
}

sdk="${ANDROID_HOME:?ANDROID_HOME names the SDK to install into}"
os=$(uname -s | tr '[:upper:]' '[:lower:]')
host="$os-$(uname -m)"
if command -v sha256sum >/dev/null 2>&1; then
	sha256() { sha256sum "$1" | cut -d' ' -f1; }
else
	sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
fi

fail() {
	echo "android-sdk.sh: $1" >&2
	exit 1
}

# The record sdkmanager leaves in a package's directory, package.xml,
# which the SDK's tools find a package by: Gradle a platform, and
# avdmanager the emulator. So each package gets one here, saying what
# its own source.properties does. A system image gets none: the tools
# read one from its files.
package_xml() {
	properties="$1/source.properties"
	path=$(echo "$2" | tr / ';')
	property() { sed -n "s/^$1 *= *//p" "$properties" | tr -d '\r'; }
	name=$(property Pkg.Desc)
	details='<type-details xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xsi:type="ns3:genericDetailsType"/>'
	case "$2" in
	platforms/*)
		name="Android SDK Platform $(property AndroidVersion.ApiLevel)"
		details="<type-details xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" xsi:type=\"ns4:platformDetailsType\">
<api-level>$(property AndroidVersion.ApiLevel)</api-level>
<codename>$(property AndroidVersion.CodeName)</codename>
<extension-level>$(property AndroidVersion.ExtensionLevel)</extension-level>
<base-extension>$(property AndroidVersion.IsBaseSdk)</base-extension>
<layoutlib api=\"$(property Layoutlib.Api)\"/>
</type-details>"
		;;
	esac
	revision=$(property Pkg.Revision | awk -F. '{
		printf "<major>%s</major>", $1
		if (NF > 1) printf "<minor>%s</minor>", $2
		if (NF > 2) printf "<micro>%s</micro>", $3
	}')
	cat <<XML
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ns2:repository xmlns:ns2="http://schemas.android.com/repository/android/common/02" xmlns:ns3="http://schemas.android.com/repository/android/generic/02" xmlns:ns4="http://schemas.android.com/sdk/android/repo/repository2/03">
<localPackage path="$path" obsolete="false">
$details
<revision>$revision</revision>
<display-name>${name:-$path}</display-name>
</localPackage>
</ns2:repository>
XML
}

install() {
	package="$1"
	pin=$(pins | awk -v package="$package" -v os="$os" -v host="$host" \
		'$1 == package && ($2 == "any" || $2 == os || $2 == host) { print $3, $4; exit }')
	[ -n "$pin" ] || fail "no pin for $package on $host"
	archive="${pin% *}"
	want="${pin#* }"
	dir="$sdk/$package"
	if [ "$(cat "$dir/.sha256" 2>/dev/null)" = "$want" ]; then
		return 0
	fi
	work="$sdk/.install"
	rm -rf "$work"
	mkdir -p "$work/unpacked"
	curl --proto '=https' --proto-redir '=https' -fsSLo "$work/archive.zip" "$REPOSITORY/$archive"
	got=$(sha256 "$work/archive.zip")
	[ "$got" = "$want" ] || fail "$archive has the SHA-256 $got, not $want"
	unzip -q "$work/archive.zip" -d "$work/unpacked"
	# The archive's one directory is the package.
	set -- "$work/unpacked"/*
	unpacked="$1"
	[ $# -eq 1 ] && [ -d "$unpacked" ] || fail "$archive doesn't hold one directory"
	case "$package" in
	system-images/*) ;;
	*) package_xml "$unpacked" "$package" >"$unpacked/package.xml" ;;
	esac
	echo "$want" >"$unpacked/.sha256"
	rm -rf "$dir"
	mkdir -p "$(dirname "$dir")"
	mv "$unpacked" "$dir"
	rm -rf "$work"
	echo "installed $package from $archive"
}

[ $# -gt 0 ] || fail "usage: android-sdk.sh PACKAGE..."
for package in "$@"; do
	install "$package"
done
