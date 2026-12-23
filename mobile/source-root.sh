# Sourced by build-aar.sh and build-xcframework.sh, from this directory.
#
# gomobile builds from a module file of its own, whose replace directives
# name this module and the repository's by their absolute paths, and Go
# records those in the library it links. So two builds of one commit are
# the same bytes only from the same path. OID4VC_SOURCE_ROOT names that
# path: it is made a symbolic link to this checkout, and the build runs
# through it. The release jobs set it, to compare a second build with the
# one they publish (build-listing.sh). One build at a time can use a
# path: leave it unset otherwise, and the library carries the checkout's
# own.
if [ -n "${OID4VC_SOURCE_ROOT:-}" ]; then
	case "$OID4VC_SOURCE_ROOT" in
	/*) ;;
	*) echo "OID4VC_SOURCE_ROOT isn't an absolute path: $OID4VC_SOURCE_ROOT" >&2; exit 2 ;;
	esac
	if [ -e "$OID4VC_SOURCE_ROOT" ] && [ ! -L "$OID4VC_SOURCE_ROOT" ]; then
		echo "$OID4VC_SOURCE_ROOT exists and isn't a symbolic link" >&2
		exit 1
	fi
	ln -sfn "$(cd .. && pwd -P)" "$OID4VC_SOURCE_ROOT"
	cd "$OID4VC_SOURCE_ROOT/mobile" || exit 1
fi
