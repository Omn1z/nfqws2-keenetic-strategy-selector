# BEGIN opkg HTTPS downloader
https_wget_ready() {
  [ -x "$1" ] || return 1
  https_wget_version=$("$1" --version 2>/dev/null) || return 1
  case "$https_wget_version" in 'GNU Wget '*) ;; *) return 1 ;; esac
  printf '%s\n' "$https_wget_version" | grep -Eq '(^|[[:space:]])\+https([[:space:]]|$)'
}

https_wget_path() {
  https_entware_wget=${N2S_ENTWARE_WGET:-/opt/bin/wget}
  if https_wget_ready "$https_entware_wget"; then
    printf '%s\n' "$https_entware_wget"
    return 0
  fi
  https_path_wget=$(command -v wget 2>/dev/null) || return 1
  https_wget_ready "$https_path_wget" || return 1
  printf '%s\n' "$https_path_wget"
}

https_opkg() (
  https_opkg_bin=$1
  shift
  # Entware may put a BusyBox wget without HTTPS ahead of /opt/bin/wget.
  # Override only this package-manager invocation, never system applet links.
  # Native OpenWrt/uclient downloaders remain available if GNU wget is absent.
  if ! https_opkg_wget=$(https_wget_path); then
    "$https_opkg_bin" "$@"
    exit $?
  fi
  https_opkg_dir=$(mktemp -d "${TMPDIR:-/tmp}/n2s-opkg-https.XXXXXX") || exit 1
  trap 'rm -f "$https_opkg_dir/wget"; rmdir "$https_opkg_dir"' 0
  trap 'exit 129' 1
  trap 'exit 130' 2
  trap 'exit 143' 15
  # Resolve a relative PATH entry before making a link in another directory.
  case "$https_opkg_wget" in
    /*) ;;
    *) https_opkg_wget=$(CDPATH= cd -- "$(dirname -- "$https_opkg_wget")" && pwd)/$(basename -- "$https_opkg_wget") || exit 1 ;;
  esac
  ln -s "$https_opkg_wget" "$https_opkg_dir/wget" || exit 1
  PATH="$https_opkg_dir:$PATH" "$https_opkg_bin" "$@"
)
# END opkg HTTPS downloader
