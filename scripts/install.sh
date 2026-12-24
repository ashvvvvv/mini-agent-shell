#!/usr/bin/env bash
# mini-agent-shell one-click installer / upgrader / uninstaller for Linux systemd hosts.
#
# Quick examples:
#   1) Binary only:
#      curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh | sudo bash -s -- --binary-only
#
#   2) Attach to existing official Xray (single node, zero-patch Per-UUID passthrough):
#      curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh | sudo bash -s -- \
#        --core xray --core-api 127.0.0.1:10085 \
#        --panel-url https://board.example.com --panel-token YOUR_TOKEN --panel-node-id 12 \
#        --egress-user-passthrough
#
#   3) Attach to existing multi-node CF Xray via topology.json (no config overwrite):
#      curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh | sudo bash -s -- \
#        --service-name mini-agent-shell-la --core xray --core-api 127.0.0.1:10085 \
#        --topology /etc/mini-agent-shell/topology.json --topology-attach \
#        --panel-url https://board.example.com --panel-token YOUR_TOKEN
#
#   4) Attach to existing official sing-box (VLESS / HY2 / AnyTLS):
#      curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh | sudo bash -s -- \
#        --core singbox --config /etc/sing-box/config.json \
#        --panel-url https://board.example.com --panel-token YOUR_TOKEN --panel-node-id 21
#
#   5) Upgrade binary and restart running mini-agent-shell*.service units:
#      curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh | sudo bash -s -- --upgrade
#
#   6) Uninstall a service:
#      curl -fsSL https://raw.githubusercontent.com/ashvvvvv/mini-agent-shell/main/scripts/install.sh | sudo bash -s -- --uninstall --service-name mini-agent-shell-xray

set -euo pipefail

REPO="${MINI_AGENT_SHELL_REPO:-ashvvvvv/mini-agent-shell}"
BIN_PATH="/usr/local/bin/mini-agent-shell"
CONFIG_DIR="/etc/mini-agent-shell"

MODE="install"
VERSION="latest"
FROM_SOURCE=0
SKIP_DOWNLOAD=0
PURGE_BINARY=0
INSTALL_PATCHED_MITA=0
MITA_VERSION="latest"
SERVICE_NAME=""

CORE="xray"
CORE_BIN=""
CORE_API=""
CONFIG_PATH=""
EXEC_START=""
INBOUND_TAG=""
TOPOLOGY_PATH=""
TOPOLOGY_ATTACH=0
PANEL_V2=0
AGENT_UID=""
BOOTSTRAP_TOKEN=""
STATE_DIR=""
POLL_EVERY="10s"
RING_RETENTION="72h"
PANEL_URL=""
PANEL_TOKEN=""
PANEL_NODE_ID=""
PANEL_NODE_TYPE=""
PANEL_HY2_NODE_ID=""
PANEL_HY2_NODE_TYPE=""
PANEL_EVERY="60s"
USERS_PATH=""
EGRESS_USER_PASSTHROUGH=0
EGRESS_LISTEN=""
NODE_RATE_MBPS=""
UPSTREAM=""
STATE_FILE=""
PROCS="1"
MEM_LIMIT_MB="64"
CGROUP_MEM_MAX=""
GC_PERCENT="50"
EXTRA_ARGS=""

usage() {
  cat <<'EOF'
mini-agent-shell Linux one-click installer

Modes:
  --binary-only                 Install/update /usr/local/bin/mini-agent-shell only (no systemd unit)
  --upgrade                     Upgrade binary and restart active mini-agent-shell*.service units
  --uninstall                   Stop/disable and remove systemd unit + env file
  --purge-binary                With --uninstall: also delete /usr/local/bin/mini-agent-shell
  --install-patched-mita        Download & SHA-256 verify patched mita ($USER passthrough) from Releases
  --mita-version <tag|latest>   Upstream version for --install-patched-mita (e.g. v3.41.0, default: latest)

Download / Build Options:
  --version <tag|latest>        GitHub Release tag (default: latest)
  --from-source                 Build from GitHub source tarball using local Go toolchain
  --repo <owner/repo>           GitHub repository (default: ashvvvvv/mini-agent-shell)

Service & Sidecar Options:
  --service-name <name>         systemd unit name without .service (default: mini-agent-shell-<core>)
  --core <name>                 xray | singbox | hysteria | mita | ssh (default: xray)
  --core-bin <path>             Path to official core binary on host (optional)
  --core-api <addr>             Core control API address (e.g. 127.0.0.1:10085 for xray)
  --config <path>               Base core config path (e.g. /etc/sing-box/config.json)
  --exec-start <cmd>            Override the managed core command (V2 generates it by default)
  --inbound-tag <tag>           Optional inbound tag filter/override
  --topology <path>             Path to multi-node topology.json
  --topology-attach             Use an existing core and base config for topology mapping
  --panel-url <url>             Panel API base URL
  --panel-v2                    Enable V2 control plane
  --agent-uid <id>              V2 agent identity
  --bootstrap-token <token>     V2 enrollment token, stored in the private environment file
  --state-dir <path>            V2 state directory (default /var/lib/<service-name>)
  --poll-every <dur>            Local sampling interval (default 10s)
  --ring-retention <dur>        V2 acknowledged traffic retention (default 72h)
  --panel-token <token>         Panel node token (stored in 0600 env file, never in unit file)
  --panel-node-id <id>          Panel node ID (single-node mode)
  --panel-node-type <type>      Panel node type (e.g. vless, vmess, trojan, hysteria, anytls, mieru, ssh)
  --panel-hy2-node-id <id>      Optional secondary HY2 node ID (dual-node mode)
  --panel-hy2-node-type <type>  Optional secondary HY2 node type
  --panel-every <dur>           Sync interval (default: 60s)
  --users <path>                Local static users JSON file (no-panel mode)
  --egress-user-passthrough     Enable per-UUID SOCKS5 egress hub (stats, rate-limit, instant kick)
  --egress-listen <addr>        Optional fixed local SOCKS5 listen addr
  --node-rate-mbps <mbps>       Optional node-wide bidirectional rate limit (Mbps)
  --upstream <url>              Optional chained upstream (direct, socks5://..., or ss://...)
  --state-file <path>           Optional crash-recoverable pending traffic checkpoint path
  --procs <n>                   GOMAXPROCS (default: 1)
  --mem-limit-mb <mb>           GOMEMLIMIT MiB (default: 64)
  --cgroup-mem-max <size>       Optional systemd MemoryMax override (default: 512M in V2, 128M otherwise)
  --gc-percent <n>              GOGC (default: 50)
  --extra-args "<flags>"        Extra raw flags appended to ExecStart
  -h, --help                    Show this help message
EOF
}

log() { echo "[mini-agent-shell] $*"; }
die() { echo "[mini-agent-shell] ERROR: $*" >&2; exit 1; }

CLEANUP_DIRS=()
cleanup_tmpdirs() {
  local rc=$? d
  if [ "${#CLEANUP_DIRS[@]}" -gt 0 ]; then
    for d in "${CLEANUP_DIRS[@]}"; do
      if [ -n "$d" ]; then rm -rf "$d"; fi
    done
  fi
  return "$rc"
}
trap cleanup_tmpdirs EXIT

require_root() {
  if [ "$(id -u)" -ne 0 ]; then
    die "Please run as root (e.g. via sudo)."
  fi
}

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "$raw" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) die "Unsupported CPU architecture: ${raw} (supported: amd64, arm64)" ;;
  esac
}

normalize_core() {
  case "${1,,}" in
    xray|xray-core|vless) echo "xray" ;;
    singbox|sing-box|sb) echo "singbox" ;;
    hysteria|hysteria2|hy2) echo "hysteria" ;;
    mita|mieru) echo "mita" ;;
    ssh|ssh-tunnel) echo "ssh" ;;
    *) die "Unsupported --core value: $1 (choose: xray, singbox, hysteria, mita, ssh)" ;;
  esac
}

check_cmd() {
  command -v "$1" >/dev/null 2>&1
}

download_binary() {
  local arch="$1"
  local tmpdir
  tmpdir="$(mktemp -d)"
  CLEANUP_DIRS+=("$tmpdir")

  local asset="mini-agent-shell-linux-${arch}"
  local base_url
  if [ "$VERSION" = "latest" ] || [ -z "$VERSION" ]; then
    base_url="https://github.com/${REPO}/releases/latest/download"
  else
    base_url="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  if [ "$FROM_SOURCE" -eq 0 ]; then
    log "Downloading ${asset} (${VERSION}) from github.com/${REPO} ..."
    if curl -fsSL "${base_url}/${asset}" -o "${tmpdir}/${asset}"; then
      if curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt"; then
        if check_cmd sha256sum; then
          local expected actual
          expected="$(awk -v f="${asset}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${tmpdir}/SHA256SUMS.txt")"
          [ -n "$expected" ] || die "SHA256SUMS.txt does not contain checksum for ${asset}"
          actual="$(sha256sum "${tmpdir}/${asset}" | awk '{print $1}')"
          if [ "$expected" != "$actual" ]; then
            die "SHA256 checksum mismatch for ${asset} (expected ${expected}, got ${actual})"
          fi
          log "SHA256 verified: ${actual}"
        else
          log "WARNING: sha256sum not found, skipping checksum verification"
        fi
      else
        log "WARNING: SHA256SUMS.txt not available for ${VERSION}, skipping checksum verification"
      fi
      install -m 0755 "${tmpdir}/${asset}" "${BIN_PATH}.tmp"
      mv -f "${BIN_PATH}.tmp" "${BIN_PATH}"
      log "Installed binary to ${BIN_PATH}"
      return 0
    fi
    log "Release binary not found at ${base_url}/${asset}; falling back to source build..."
  fi

  build_from_source "$tmpdir"
}

build_from_source() {
  local tmpdir="$1"
  if [ -x /usr/local/go/bin/go ] && ! check_cmd go; then
    export PATH="/usr/local/go/bin:${PATH}"
  fi
  check_cmd go || die "Prebuilt release unavailable and 'go' is not installed. Install Go 1.26+ or publish a GitHub Release first."
  check_cmd tar || die "'tar' is required for source builds."

  local ref="main"
  local tar_url="https://github.com/${REPO}/archive/refs/heads/${ref}.tar.gz"
  if [ "$VERSION" != "latest" ] && [ -n "$VERSION" ]; then
    tar_url="https://github.com/${REPO}/archive/refs/tags/${VERSION}.tar.gz"
  fi

  log "Fetching source tarball ${tar_url} ..."
  curl -fsSL "$tar_url" -o "${tmpdir}/src.tar.gz"
  mkdir -p "${tmpdir}/src"
  tar -xzf "${tmpdir}/src.tar.gz" -C "${tmpdir}/src" --strip-components=1

  log "Building binary from source..."
  (
    cd "${tmpdir}/src"
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${tmpdir}/mini-agent-shell" ./cmd/mini-agent-shell
  )
  install -m 0755 "${tmpdir}/mini-agent-shell" "${BIN_PATH}.tmp"
  mv -f "${BIN_PATH}.tmp" "${BIN_PATH}"
  log "Built and installed binary to ${BIN_PATH}"
}

install_patched_mita() {
  local arch="$1"
  check_cmd sha256sum || die "sha256sum is required to verify patched mita."
  local tmpdir
  tmpdir="$(mktemp -d)"
  CLEANUP_DIRS+=("$tmpdir")

  local rel_tag="mita-patched-latest"
  if [ -n "$MITA_VERSION" ] && [ "$MITA_VERSION" != "latest" ]; then
    [[ "$MITA_VERSION" =~ ^[0-9A-Za-z._-]+$ ]] || die "Invalid --mita-version: ${MITA_VERSION}"
    case "$MITA_VERSION" in
      mita-patched-*) rel_tag="$MITA_VERSION" ;;
      v*) rel_tag="mita-patched-${MITA_VERSION}" ;;
      *) rel_tag="mita-patched-v${MITA_VERSION}" ;;
    esac
  fi

  local asset="mita-patched-linux-${arch}"
  local base_url="https://github.com/${REPO}/releases/download/${rel_tag}"
  log "Downloading ${asset} (${rel_tag}) from github.com/${REPO} ..."
  curl -fsSL "${base_url}/${asset}" -o "${tmpdir}/${asset}" || die "Failed to download ${base_url}/${asset} (run the 'Build Patched Mita' workflow first if no release exists yet)."
  curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt" || die "Failed to download SHA256SUMS.txt for ${rel_tag}."

  local expected actual
  expected="$(awk -v f="${asset}" '$2 == f || $2 == ("*" f) { print $1; exit }' "${tmpdir}/SHA256SUMS.txt" | tr -d '\r\n ')"
  [ -n "$expected" ] || die "SHA256SUMS.txt does not contain checksum for ${asset}"
  actual="$(sha256sum "${tmpdir}/${asset}" | awk '{print $1}')"
  if [ "$expected" != "$actual" ]; then
    die "SHA256 checksum mismatch for ${asset} (expected ${expected}, got ${actual})"
  fi
  log "SHA256 verified: ${actual}"

  local target="${CORE_BIN:-}"
  if [ -z "$target" ]; then
    if check_cmd mita; then
      target="$(command -v mita)"
    else
      target="/usr/bin/mita"
    fi
  fi

  if [ -L "$target" ]; then
    target="$(readlink -f "$target")" || die "Failed to resolve symlink for ${target}"
  fi

  local was_active=0
  if check_cmd systemctl && systemctl is-active --quiet mita.service 2>/dev/null; then
    was_active=1
  fi

  install -d -m 0755 "$(dirname "$target")"
  install -m 0755 "${tmpdir}/${asset}" "${target}.tmp"
  mv -f "${target}.tmp" "${target}"
  log "Installed patched mita to ${target}"

  if [ "$was_active" -eq 1 ]; then
    systemctl restart mita.service
    log "Restarted mita.service"
  elif check_cmd systemctl && ! systemctl cat mita.service >/dev/null 2>&1; then
    log "NOTE: mita.service is not installed yet; install the official mita .deb/.rpm once if you need its systemd unit, then re-run --install-patched-mita."
  fi
}

systemd_quote() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '"%s"' "$s"
}

install_service() {
  check_cmd systemctl || die "systemctl not found; use --binary-only on non-systemd systems."

  CORE="$(normalize_core "$CORE")"
  if [ -z "$SERVICE_NAME" ]; then
    SERVICE_NAME="mini-agent-shell-${CORE}"
  fi
  SERVICE_NAME="${SERVICE_NAME%.service}"

  if [ -z "$PANEL_URL" ] && [ -z "$USERS_PATH" ]; then
    die "Missing panel/users config. Pass --panel-url + --panel-token (or --users), or use --binary-only."
  fi
  if [ "$PANEL_V2" -eq 1 ]; then
    [ -n "$PANEL_URL" ] && [ -n "$AGENT_UID" ] || die "--panel-v2 requires --panel-url and --agent-uid"
    [ -n "$PANEL_TOKEN" ] || [ -n "$BOOTSTRAP_TOKEN" ] || die "V2 requires --panel-token or --bootstrap-token"
    STATE_DIR="${STATE_DIR:-/var/lib/${SERVICE_NAME}}"
  elif [ -n "$PANEL_URL" ] && [ -z "$PANEL_TOKEN" ]; then
    die "--panel-url requires --panel-token"
  fi
  if [ "$PANEL_V2" -eq 0 ] && [ -n "$PANEL_URL" ] && [ -z "$TOPOLOGY_PATH" ] && [ -z "$PANEL_NODE_ID" ]; then
    die "--panel-url requires either --panel-node-id or --topology"
  fi

  mkdir -p "$CONFIG_DIR"
  chmod 0700 "$CONFIG_DIR"

  local env_file="${CONFIG_DIR}/${SERVICE_NAME}.env"
  {
    echo "# Generated by mini-agent-shell install.sh"
    if [ -n "$PANEL_TOKEN" ]; then
      printf 'PANEL_TOKEN=%s\n' "$PANEL_TOKEN"
    elif [ "$PANEL_V2" -eq 1 ]; then
      printf 'BOOTSTRAP_TOKEN=%s\n' "$BOOTSTRAP_TOKEN"
    fi
  } > "${env_file}.tmp"
  chmod 0600 "${env_file}.tmp"
  mv -f "${env_file}.tmp" "$env_file"

  local after_unit=""
  case "$CORE" in
    xray)     after_unit="xray.service" ;;
    singbox)  after_unit="sing-box.service" ;;
    hysteria) after_unit="hysteria-server.service" ;;
    mita)     after_unit="mita.service" ;;
  esac

  local rw_paths=()
  if [ "$PANEL_V2" -eq 1 ]; then
    mkdir -p "$STATE_DIR"
    rw_paths+=("$STATE_DIR" "$CONFIG_DIR")
    if [ "$TOPOLOGY_ATTACH" -eq 0 ] && [ -n "$CONFIG_PATH" ]; then
      mkdir -p "$(dirname "$CONFIG_PATH")"
      rw_paths+=("$(dirname "$CONFIG_PATH")")
    fi
    if [ "$CORE" = "ssh" ] && [ -z "$CONFIG_PATH" ]; then
      CONFIG_PATH="${CONFIG_DIR}/ssh.json"
    fi
  fi
  if [ "$CORE" = "singbox" ] && { [ "$PANEL_V2" -eq 0 ] || [ "$TOPOLOGY_ATTACH" -eq 1 ]; }; then
    local sb_cfg="${CONFIG_PATH:-/etc/sing-box/config.json}"
    rw_paths+=("$(dirname "$sb_cfg")")
  elif [ "$CORE" = "ssh" ]; then
    local ssh_cfg="${CONFIG_PATH:-${CONFIG_DIR}/ssh.json}"
    rw_paths+=("$(dirname "$ssh_cfg")")
  elif [ "$CORE" = "hysteria" ] && [ -n "$EXEC_START" ] && [ -n "$CONFIG_PATH" ]; then
    rw_paths+=("$(dirname "$CONFIG_PATH")")
  fi
  if [ -n "$STATE_FILE" ] && [ "${STATE_FILE,,}" != "none" ] && [ "$STATE_FILE" != "-" ]; then
    local st_dir
    st_dir="$(dirname "$STATE_FILE")"
    mkdir -p "$st_dir"
    chmod 0700 "$st_dir"
    rw_paths+=("$st_dir")
  fi

  local exec_cmd="${BIN_PATH} -core ${CORE}"
  [ -n "$CORE_BIN" ] && exec_cmd+=" -core-bin $(systemd_quote "$CORE_BIN")"
  [ -n "$CORE_API" ] && exec_cmd+=" -core-api $(systemd_quote "$CORE_API")"
  [ -n "$CONFIG_PATH" ] && exec_cmd+=" -config $(systemd_quote "$CONFIG_PATH")"
  [ -n "$EXEC_START" ] && exec_cmd+=" -exec-start $(systemd_quote "$EXEC_START")"
  [ -n "$INBOUND_TAG" ] && exec_cmd+=" -inbound-tag $(systemd_quote "$INBOUND_TAG")"
  [ -n "$TOPOLOGY_PATH" ] && exec_cmd+=" -topology $(systemd_quote "$TOPOLOGY_PATH")"
  [ "$TOPOLOGY_ATTACH" -eq 1 ] && exec_cmd+=" -topology-attach"
  [ -n "$PANEL_URL" ] && exec_cmd+=" -panel-url $(systemd_quote "$PANEL_URL")"
  exec_cmd+=" -poll-every $(systemd_quote "$POLL_EVERY")"
  if [ "$PANEL_V2" -eq 1 ]; then
    exec_cmd+=" -panel-v2 -agent-uid $(systemd_quote "$AGENT_UID") -env-file $(systemd_quote "$env_file")"
    exec_cmd+=" -state-dir $(systemd_quote "$STATE_DIR") -ring-retention $(systemd_quote "$RING_RETENTION")"
  else
    [ -n "$PANEL_TOKEN" ] && exec_cmd+=" -panel-token \${PANEL_TOKEN}"
  fi
  [ -n "$PANEL_NODE_ID" ] && exec_cmd+=" -panel-node-id $(systemd_quote "$PANEL_NODE_ID")"
  [ -n "$PANEL_NODE_TYPE" ] && exec_cmd+=" -panel-node-type $(systemd_quote "$PANEL_NODE_TYPE")"
  [ -n "$PANEL_HY2_NODE_ID" ] && exec_cmd+=" -panel-hy2-node-id $(systemd_quote "$PANEL_HY2_NODE_ID")"
  [ -n "$PANEL_HY2_NODE_TYPE" ] && exec_cmd+=" -panel-hy2-node-type $(systemd_quote "$PANEL_HY2_NODE_TYPE")"
  [ -n "$PANEL_EVERY" ] && exec_cmd+=" -panel-every $(systemd_quote "$PANEL_EVERY")"
  [ -n "$USERS_PATH" ] && exec_cmd+=" -users $(systemd_quote "$USERS_PATH")"
  [ "$EGRESS_USER_PASSTHROUGH" -eq 1 ] && exec_cmd+=" -egress-user-passthrough"
  [ -n "$EGRESS_LISTEN" ] && exec_cmd+=" -egress-listen $(systemd_quote "$EGRESS_LISTEN")"
  [ -n "$NODE_RATE_MBPS" ] && exec_cmd+=" -node-rate-mbps $(systemd_quote "$NODE_RATE_MBPS")"
  [ -n "$UPSTREAM" ] && exec_cmd+=" -upstream $(systemd_quote "$UPSTREAM")"
  [ -n "$STATE_FILE" ] && exec_cmd+=" -state-file $(systemd_quote "$STATE_FILE")"
  exec_cmd+=" -api unix:/run/${SERVICE_NAME}/stats.sock"
  exec_cmd+=" -procs ${PROCS} -mem-limit-mb ${MEM_LIMIT_MB} -gc-percent ${GC_PERCENT}"
  [ -n "$EXTRA_ARGS" ] && exec_cmd+=" ${EXTRA_ARGS}"

  local cgroup_mem_max="${CGROUP_MEM_MAX}"
  if [ -z "$cgroup_mem_max" ]; then
    if [ "$PANEL_V2" -eq 1 ] || [ -n "$EXEC_START" ]; then
      cgroup_mem_max="512M"
    else
      cgroup_mem_max="128M"
    fi
  fi
  local unit_file="/etc/systemd/system/${SERVICE_NAME}.service"
  local part_of_line=""
  if [ "$CORE" = "xray" ] && [ -z "$EXEC_START" ] && { [ "$PANEL_V2" -eq 0 ] || [ "$TOPOLOGY_ATTACH" -eq 1 ]; }; then
    part_of_line="PartOf=${after_unit}"
  fi
  {
    cat <<EOF
[Unit]
Description=mini-agent-shell (${CORE} sidecar: ${SERVICE_NAME})
After=network-online.target ${after_unit}
Wants=network-online.target
EOF
    if [ -n "$part_of_line" ]; then
      printf '%s\n' "$part_of_line"
    fi
    cat <<EOF

[Service]
Type=simple
WorkingDirectory=${CONFIG_DIR}
Environment=XDG_CACHE_HOME=/tmp
EnvironmentFile=${env_file}
ExecStart=${exec_cmd}
RuntimeDirectory=${SERVICE_NAME}
RuntimeDirectoryMode=0700
UMask=0077
Restart=on-failure
RestartSec=2
RestartForceExitStatus=75
KillMode=control-group
LimitNOFILE=65535
MemoryMax=${cgroup_mem_max}
NoNewPrivileges=true
ProtectHome=true
ProtectSystem=full
PrivateTmp=true
EOF
    if [ "${#rw_paths[@]}" -gt 0 ]; then
      printf 'ReadWritePaths=%s\n' "${rw_paths[*]}"
    fi
    if [ -n "$part_of_line" ]; then
      cat <<EOF

[Install]
WantedBy=multi-user.target ${after_unit}
EOF
    else
      cat <<'EOF'

[Install]
WantedBy=multi-user.target
EOF
    fi
  } > "${unit_file}.tmp"
  chmod 0644 "${unit_file}.tmp"
  mv -f "${unit_file}.tmp" "$unit_file"

  systemctl daemon-reload
  systemctl enable --now "${SERVICE_NAME}.service"
  sleep 2
  systemctl status "${SERVICE_NAME}.service" --no-pager -l || true

  echo ""
  log "Service installed and started: ${SERVICE_NAME}.service"
  log "  Logs:   journalctl -u ${SERVICE_NAME} -f"
  log "  Health: curl --unix-socket /run/${SERVICE_NAME}/stats.sock http://localhost/health"
  log "  Stats:  curl --unix-socket /run/${SERVICE_NAME}/stats.sock http://localhost/stats"
}

upgrade_unit_memory_defaults() {
  local unit_file="$1"
  [ -f "$unit_file" ] || return 1

  local old_mem="64M" new_mem="128M"
  if grep -Eq '(-panel-v2|-exec-start)' "$unit_file"; then
    old_mem="256M"
    new_mem="512M"
  fi

  local tmp="${unit_file}.tmp"
  awk -v old_mem="$old_mem" -v new_mem="$new_mem" '
    $0 == ("MemoryMax=" old_mem) {
      print "MemoryMax=" new_mem
      next
    }
    /^ExecStart=/ {
      line = $0 " "
      gsub(/ -mem-limit-mb 32 /, " -mem-limit-mb 64 ", line)
      $0 = substr(line, 1, length(line) - 1)
    }
    { print }
  ' "$unit_file" > "$tmp"

  if cmp -s "$unit_file" "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  chmod 0644 "$tmp"
  mv -f "$tmp" "$unit_file"
  return 0
}

upgrade_services() {
  local arch
  arch="$(detect_arch)"
  download_binary "$arch"

  if check_cmd systemctl; then
    local units unit_changed=0 u
    units="$(systemctl list-units --type=service --state=running --no-legend 'mini-agent-shell*.service' | awk '{print $1}' || true)"
    if [ -n "$units" ]; then
      for u in $units; do
        if upgrade_unit_memory_defaults "/etc/systemd/system/${u}"; then
          log "Upgraded legacy memory defaults in /etc/systemd/system/${u}"
          unit_changed=1
        fi
      done
      if [ "$unit_changed" -eq 1 ]; then
        systemctl daemon-reload
      fi
      for u in $units; do
        log "Restarting running service ${u} ..."
        systemctl restart "$u"
      done
    else
      log "No running mini-agent-shell*.service units found to restart."
    fi
  fi
}

uninstall_service() {
  if [ -z "$SERVICE_NAME" ]; then
    CORE="$(normalize_core "$CORE")"
    SERVICE_NAME="mini-agent-shell-${CORE}"
  fi
  SERVICE_NAME="${SERVICE_NAME%.service}"

  if check_cmd systemctl; then
    systemctl disable --now "${SERVICE_NAME}.service" 2>/dev/null || true
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
    systemctl daemon-reload
    systemctl reset-failed 2>/dev/null || true
  fi
  rm -f "${CONFIG_DIR}/${SERVICE_NAME}.env"
  rm -rf "/run/${SERVICE_NAME}"
  log "Removed service ${SERVICE_NAME}.service and its env file."

  if [ "$PURGE_BINARY" -eq 1 ]; then
    rm -f "$BIN_PATH"
    log "Removed binary ${BIN_PATH}."
  fi
}

need_val() {
  [ $# -ge 2 ] || die "Option $1 requires a value"
}

while [ $# -gt 0 ]; do
  case "$1" in
    --binary-only) MODE="binary-only"; shift ;;
    --upgrade) MODE="upgrade"; shift ;;
    --uninstall) MODE="uninstall"; shift ;;
    --purge-binary) PURGE_BINARY=1; shift ;;
    --install-patched-mita) INSTALL_PATCHED_MITA=1; shift ;;
    --mita-version) need_val "$@"; MITA_VERSION="$2"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --skip-download) SKIP_DOWNLOAD=1; shift ;;
    --version) need_val "$@"; VERSION="$2"; shift 2 ;;
    --repo) need_val "$@"; REPO="$2"; shift 2 ;;
    --service-name) need_val "$@"; SERVICE_NAME="$2"; shift 2 ;;
    --core) need_val "$@"; CORE="$2"; shift 2 ;;
    --core-bin) need_val "$@"; CORE_BIN="$2"; shift 2 ;;
    --core-api) need_val "$@"; CORE_API="$2"; shift 2 ;;
    --config) need_val "$@"; CONFIG_PATH="$2"; shift 2 ;;
    --exec-start) need_val "$@"; EXEC_START="$2"; shift 2 ;;
    --inbound-tag) need_val "$@"; INBOUND_TAG="$2"; shift 2 ;;
    --topology) need_val "$@"; TOPOLOGY_PATH="$2"; shift 2 ;;
    --topology-attach) TOPOLOGY_ATTACH=1; shift ;;
    --panel-v2) PANEL_V2=1; shift ;;
    --agent-uid) need_val "$@"; AGENT_UID="$2"; PANEL_V2=1; shift 2 ;;
    --bootstrap-token) need_val "$@"; BOOTSTRAP_TOKEN="$2"; PANEL_V2=1; shift 2 ;;
    --state-dir) need_val "$@"; STATE_DIR="$2"; shift 2 ;;
    --poll-every) need_val "$@"; POLL_EVERY="$2"; shift 2 ;;
    --ring-retention) need_val "$@"; RING_RETENTION="$2"; shift 2 ;;
    --panel-url) need_val "$@"; PANEL_URL="$2"; shift 2 ;;
    --panel-token) need_val "$@"; PANEL_TOKEN="$2"; shift 2 ;;
    --panel-node-id) need_val "$@"; PANEL_NODE_ID="$2"; shift 2 ;;
    --panel-node-type) need_val "$@"; PANEL_NODE_TYPE="$2"; shift 2 ;;
    --panel-hy2-node-id) need_val "$@"; PANEL_HY2_NODE_ID="$2"; shift 2 ;;
    --panel-hy2-node-type) need_val "$@"; PANEL_HY2_NODE_TYPE="$2"; shift 2 ;;
    --panel-every) need_val "$@"; PANEL_EVERY="$2"; shift 2 ;;
    --users) need_val "$@"; USERS_PATH="$2"; shift 2 ;;
    --egress-user-passthrough) EGRESS_USER_PASSTHROUGH=1; shift ;;
    --egress-listen) need_val "$@"; EGRESS_LISTEN="$2"; shift 2 ;;
    --node-rate-mbps) need_val "$@"; NODE_RATE_MBPS="$2"; shift 2 ;;
    --upstream) need_val "$@"; UPSTREAM="$2"; shift 2 ;;
    --state-file) need_val "$@"; STATE_FILE="$2"; shift 2 ;;
    --procs) need_val "$@"; PROCS="$2"; shift 2 ;;
    --mem-limit-mb) need_val "$@"; MEM_LIMIT_MB="$2"; shift 2 ;;
    --cgroup-mem-max) need_val "$@"; CGROUP_MEM_MAX="$2"; shift 2 ;;
    --gc-percent) need_val "$@"; GC_PERCENT="$2"; shift 2 ;;
    --extra-args) need_val "$@"; EXTRA_ARGS="$2"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) die "Unknown option: $1 (use --help)" ;;
  esac
done

require_root
check_cmd curl || die "'curl' is required."

case "$MODE" in
  binary-only)
    arch="$(detect_arch)"
    [ "$INSTALL_PATCHED_MITA" -eq 1 ] && install_patched_mita "$arch"
    download_binary "$arch"
    "${BIN_PATH}" adapters
    ;;
  upgrade)
    [ "$INSTALL_PATCHED_MITA" -eq 1 ] && install_patched_mita "$(detect_arch)"
    upgrade_services
    ;;
  uninstall)
    uninstall_service
    ;;
  install)
    arch="$(detect_arch)"
    if [ "$INSTALL_PATCHED_MITA" -eq 1 ]; then
      install_patched_mita "$arch"
      if [ -z "$PANEL_URL" ] && [ -z "$USERS_PATH" ]; then
        exit 0
      fi
    fi
    if [ "$SKIP_DOWNLOAD" -eq 0 ]; then
      download_binary "$arch"
    else
      [ -x "$BIN_PATH" ] || die "--skip-download set, but ${BIN_PATH} is missing or not executable"
    fi
    install_service
    ;;
esac
