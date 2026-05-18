#!/usr/bin/env bash
set -euo pipefail

REPO_URL="https://github.com/BSalmazo/ot-safe-assessment-agent.git"
CACHE_DIR="$HOME/.cache/ot-safe-assessment-agent"
DEFAULT_DEST="$HOME/Desktop/folder"
DEST_DIR="${1:-${AGENT_DEST_DIR:-$DEFAULT_DEST}}"
LOCAL_BIN="$HOME/.local/bin"
GO_BIN="$HOME/go/bin"

APT_BASE_PACKAGES=(
  git
  python3
  python3-venv
  python3-pip
  rsync
  nmap
  curl
  ftp
  netcat-openbsd
  ca-certificates
  unzip
  jq
  file
  golang-go
  ldap-utils
  sqlmap
  john
  hashid
  hashcat
  python3-impacket
  rustc
  cargo
)

APT_OPTIONAL_PACKAGES=(
  smbclient
  smbmap
  enum4linux
  enum4linux-ng
  snmp
  onesixtyone
  whatweb
  gobuster
  feroxbuster
  ffuf
  exploitdb
  seclists
  pipx
  sshpass
  whois
  dnsutils
)

GO_TOOLS=(
  "ffuf=github.com/ffuf/ffuf/v2@latest"
  "nuclei=github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest"
  "httpx=github.com/projectdiscovery/httpx/cmd/httpx@latest"
  "interactsh-client=github.com/projectdiscovery/interactsh/cmd/interactsh-client@latest"
)

RELEASE_TOOLS=(
  "ffuf=ffuf/ffuf"
  "feroxbuster=epi052/feroxbuster"
  "nuclei=projectdiscovery/nuclei"
  "httpx=projectdiscovery/httpx"
)

PIPX_TOOLS=(
  "jwt_tool=git+https://github.com/ticarpi/jwt_tool"
  "certipy=certipy-ad"
  "netexec=git+https://github.com/Pennyw0rth/NetExec"
  "bloodhound-python=bloodhound"
)

REFERENCE_REPOS=(
  "PayloadsAllTheThings=https://github.com/swisskyrepo/PayloadsAllTheThings.git"
  "InternalAllTheThings=https://github.com/swisskyrepo/InternalAllTheThings.git"
  "HackTricks=https://github.com/HackTricks-wiki/hacktricks.git"
  "ICS-Pentesting-Tools=https://github.com/kh4sh3i/ICS-Pentesting-Tools.git"
  "ICS-Security-Tools=https://github.com/ITI/ICS-Security-Tools.git"
  "awesome-industrial-protocols=https://github.com/Orange-Cyberdefense/awesome-industrial-protocols.git"
)

print_status() {
  printf '[update] %s\n' "$1"
}

ensure_repo() {
  if [ ! -d "$CACHE_DIR/.git" ]; then
    print_status "Clonando repositorio..."
    git clone "$REPO_URL" "$CACHE_DIR"
  else
    print_status "Atualizando repositorio..."
    git -C "$CACHE_DIR" pull origin main
  fi
}

apt_install_required() {
  if ! command -v apt-get >/dev/null 2>&1; then
    print_status "apt-get nao encontrado. Pulando pacotes de sistema."
    return
  fi

  print_status "Atualizando indice APT..."
  sudo apt-get update

  print_status "Instalando dependencias base..."
  sudo apt-get install -y "${APT_BASE_PACKAGES[@]}"
}

apt_install_optional() {
  if ! command -v apt-get >/dev/null 2>&1; then
    return
  fi

  print_status "Instalando ferramentas opcionais disponiveis via APT..."
  for package in "${APT_OPTIONAL_PACKAGES[@]}"; do
    if dpkg -s "$package" >/dev/null 2>&1; then
      printf '  ok      %s\n' "$package"
      continue
    fi

    if apt-cache show "$package" >/dev/null 2>&1; then
      if sudo apt-get install -y "$package" >/dev/null 2>&1; then
        printf '  install %s\n' "$package"
      else
        printf '  skip    %s (install failed)\n' "$package"
      fi
    else
      printf '  skip    %s (not in apt repo)\n' "$package"
    fi
  done
}

ensure_local_bin() {
  mkdir -p "$LOCAL_BIN"
  case ":$PATH:" in
    *":$LOCAL_BIN:"*) ;;
    *)
      if [ -f "$HOME/.bashrc" ] && ! grep -q 'export PATH="$HOME/.local/bin:$PATH"' "$HOME/.bashrc"; then
        printf '\nexport PATH="$HOME/.local/bin:$PATH"\n' >> "$HOME/.bashrc"
      fi
      ;;
  esac
}

install_go_tools() {
  if ! command -v go >/dev/null 2>&1; then
    print_status "Go nao encontrado. Pulando ferramentas Go."
    return
  fi

  ensure_local_bin
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"

  print_status "Instalando/atualizando ferramentas Go..."
  for item in "${GO_TOOLS[@]}"; do
    name="${item%%=*}"
    module="${item#*=}"
    if go install "$module" >/dev/null 2>&1; then
      if [ -x "$GO_BIN/$name" ]; then
        ln -sf "$GO_BIN/$name" "$LOCAL_BIN/$name"
      fi
      printf '  ok      %s\n' "$name"
    else
      printf '  skip    %s (go install failed)\n' "$name"
    fi
  done
}

github_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) uname -m ;;
  esac
}

github_arch_regex() {
  case "$(uname -m)" in
    x86_64|amd64) echo "(amd64|x86_64)" ;;
    aarch64|arm64) echo "(arm64|aarch64)" ;;
    armv7l|armv7) echo "(armv7|armv7l)" ;;
    *) uname -m ;;
  esac
}

install_release_tool() {
  local name="$1"
  local repo="$2"
  local arch
  local arch_regex
  local api_url
  local download_url
  local tmp_dir
  local archive
  local candidate

  arch="$(github_arch)"
  arch_regex="$(github_arch_regex)"
  api_url="https://api.github.com/repos/$repo/releases/latest"
  tmp_dir="$(mktemp -d)"
  archive="$tmp_dir/release"

  download_url="$(
    curl -fsSL "$api_url" \
      | jq -r --arg arch "$arch_regex" '
          .assets[]
          | select(.name | test("linux.*" + $arch + "|" + $arch + ".*linux|_" + $arch + "\\.deb"; "i"))
          | select(.name | test("\\.(zip|tar\\.gz|tgz)$"; "i"))
          | .browser_download_url
        ' \
      | head -n 1
  )"

  if [ -z "$download_url" ] || [ "$download_url" = "null" ]; then
    rm -rf "$tmp_dir"
    printf '  skip    %s (release asset not found)\\n' "$name"
    return
  fi

  if ! curl -fsSL "$download_url" -o "$archive"; then
    rm -rf "$tmp_dir"
    printf '  skip    %s (release download failed)\\n' "$name"
    return
  fi

  if file "$archive" | grep -qi zip; then
    unzip -q "$archive" -d "$tmp_dir/extract" || true
  else
    mkdir -p "$tmp_dir/extract"
    tar -xzf "$archive" -C "$tmp_dir/extract" || true
  fi

  if [ "$name" = "feroxbuster" ]; then
    local deb_candidate
    deb_candidate="$(find "$tmp_dir/extract" -type f -name "*.deb" | head -n 1)"
    if [ -n "$deb_candidate" ] && command -v dpkg >/dev/null 2>&1; then
      if sudo dpkg -i "$deb_candidate" >/dev/null 2>&1 || sudo apt-get install -f -y >/dev/null 2>&1; then
        if command -v feroxbuster >/dev/null 2>&1; then
          printf '  ok      %s\\n' "$name"
          rm -rf "$tmp_dir"
          return
        fi
      fi
    fi
  fi

  candidate="$(find "$tmp_dir/extract" -type f -name "$name" -perm -u+x | head -n 1)"
  if [ -z "$candidate" ]; then
    candidate="$(find "$tmp_dir/extract" -type f -name "$name" | head -n 1)"
  fi

  if [ -n "$candidate" ]; then
    install -m 0755 "$candidate" "$LOCAL_BIN/$name"
    printf '  ok      %s\\n' "$name"
  else
    printf '  skip    %s (binary not found in release)\\n' "$name"
  fi

  rm -rf "$tmp_dir"
}

install_pipx_tools() {
  if ! command -v pipx >/dev/null 2>&1; then
    print_status "pipx nao encontrado. Pulando ferramentas Python/AD opcionais."
    return
  fi

  ensure_local_bin
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"
  python3 -m pipx ensurepath >/dev/null 2>&1 || true

  print_status "Instalando/atualizando ferramentas via pipx..."
  for item in "${PIPX_TOOLS[@]}"; do
    name="${item%%=*}"
    spec="${item#*=}"
    if command -v "$name" >/dev/null 2>&1; then
      pipx upgrade "$name" >/dev/null 2>&1 || true
      printf '  ok      %s\n' "$name"
      continue
    fi
    if pipx install "$spec" >/dev/null 2>&1; then
      if [ "$name" = "netexec" ] && command -v nxc >/dev/null 2>&1; then
        ln -sf "$(command -v nxc)" "$LOCAL_BIN/netexec"
      fi
      printf '  ok      %s\n' "$name"
    else
      printf '  skip    %s (pipx install failed)\n' "$name"
    fi
  done
}

install_jwt_tool_fallback() {
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"
  if command -v jwt_tool >/dev/null 2>&1; then
    return
  fi

  ensure_local_bin
  local tools_dir="$HOME/.local/share/ot-agent-tools"
  local jwt_dir="$tools_dir/jwt_tool"
  local jwt_venv="$tools_dir/jwt_tool-venv"
  mkdir -p "$tools_dir"

  print_status "Instalando jwt_tool via fallback venv..."
  if [ -d "$jwt_dir/.git" ]; then
    git -C "$jwt_dir" pull --ff-only >/dev/null 2>&1 || true
  else
    git clone --depth 1 https://github.com/ticarpi/jwt_tool.git "$jwt_dir" >/dev/null 2>&1 || true
  fi

  if [ ! -f "$jwt_dir/jwt_tool.py" ]; then
    printf '  skip    jwt_tool (repo clone failed)\n'
    return
  fi

  python3 -m venv "$jwt_venv" >/dev/null 2>&1 || true
  "$jwt_venv/bin/python" -m pip --disable-pip-version-check install -q --upgrade pip setuptools wheel >/dev/null 2>&1 || true
  if [ -f "$jwt_dir/requirements.txt" ]; then
    "$jwt_venv/bin/python" -m pip --disable-pip-version-check install -q -r "$jwt_dir/requirements.txt" >/dev/null 2>&1 || true
  fi
  "$jwt_venv/bin/python" -m pip --disable-pip-version-check install -q pyjwt cryptography requests >/dev/null 2>&1 || true

  cat > "$LOCAL_BIN/jwt_tool" <<EOF_JWT_TOOL
#!/usr/bin/env bash
exec "$jwt_venv/bin/python" "$jwt_dir/jwt_tool.py" "\$@"
EOF_JWT_TOOL
  chmod +x "$LOCAL_BIN/jwt_tool"
}

install_netexec_fallback() {
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"
  if command -v netexec >/dev/null 2>&1 || command -v nxc >/dev/null 2>&1; then
    normalize_tool_aliases
    return
  fi

  ensure_local_bin
  local tools_dir="$HOME/.local/share/ot-agent-tools"
  local nxc_dir="$tools_dir/NetExec"
  local nxc_venv="$tools_dir/netexec-venv"
  mkdir -p "$tools_dir"

  print_status "Instalando NetExec via fallback venv..."
  if [ -d "$nxc_dir/.git" ]; then
    git -C "$nxc_dir" pull --ff-only >/dev/null 2>&1 || true
  else
    git clone --depth 1 https://github.com/Pennyw0rth/NetExec.git "$nxc_dir" >/dev/null 2>&1 || true
  fi

  if [ ! -d "$nxc_dir" ]; then
    printf '  skip    netexec (repo clone failed)\n'
    return
  fi

  python3 -m venv "$nxc_venv" >/dev/null 2>&1 || true
  "$nxc_venv/bin/python" -m pip --disable-pip-version-check install -q --upgrade pip setuptools wheel >/dev/null 2>&1 || true
  "$nxc_venv/bin/python" -m pip --disable-pip-version-check install -q "$nxc_dir" >/dev/null 2>&1 || true

  if [ -x "$nxc_venv/bin/nxc" ]; then
    ln -sf "$nxc_venv/bin/nxc" "$LOCAL_BIN/nxc"
    ln -sf "$nxc_venv/bin/nxc" "$LOCAL_BIN/netexec"
  else
    if ! "$nxc_venv/bin/python" -c "import nxc" >/dev/null 2>&1; then
      printf '  skip    netexec (venv install failed)\n'
      return
    fi
    cat > "$LOCAL_BIN/nxc" <<EOF_NXC
#!/usr/bin/env bash
exec "$nxc_venv/bin/python" -m nxc "\$@"
EOF_NXC
    chmod +x "$LOCAL_BIN/nxc"
    ln -sf "$LOCAL_BIN/nxc" "$LOCAL_BIN/netexec"
  fi
}

install_python_tool_fallbacks() {
  install_jwt_tool_fallback
  install_netexec_fallback
  normalize_tool_aliases
}

normalize_tool_aliases() {
  ensure_local_bin
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"

  if ! command -v netexec >/dev/null 2>&1 && command -v nxc >/dev/null 2>&1; then
    ln -sf "$(command -v nxc)" "$LOCAL_BIN/netexec"
  fi

  if ! command -v jwt_tool >/dev/null 2>&1; then
    if command -v jwt_tool.py >/dev/null 2>&1; then
      ln -sf "$(command -v jwt_tool.py)" "$LOCAL_BIN/jwt_tool"
    else
      local jwt_candidate
      jwt_candidate="$(find "$HOME/.local" -type f \( -name 'jwt_tool.py' -o -name 'jwt_tool' \) 2>/dev/null | head -n 1)"
      if [ -n "$jwt_candidate" ]; then
        cat > "$LOCAL_BIN/jwt_tool" <<EOF_JWT
#!/usr/bin/env bash
python3 "$jwt_candidate" "\$@"
EOF_JWT
        chmod +x "$LOCAL_BIN/jwt_tool"
      fi
    fi
  fi

  if ! command -v john >/dev/null 2>&1 && [ -x /usr/sbin/john ]; then
    ln -sf /usr/sbin/john "$LOCAL_BIN/john"
  fi
}


ensure_reference_repos() {
  local refs_dir="$HOME/.local/share/ot-agent-references"
  mkdir -p "$refs_dir"
  print_status "Atualizando repositorios de referencia/metodologia..."
  for item in "${REFERENCE_REPOS[@]}"; do
    name="${item%%=*}"
    repo="${item#*=}"
    dest="$refs_dir/$name"
    if [ -d "$dest/.git" ]; then
      git -C "$dest" pull --ff-only >/dev/null 2>&1 || true
      printf '  ok      %s\n' "$name"
    else
      if git clone --depth 1 --filter=blob:none "$repo" "$dest" >/dev/null 2>&1; then
        printf '  ok      %s\n' "$name"
      else
        printf '  skip    %s (clone failed)\n' "$name"
      fi
    fi
  done
}

install_ot_tool_wrappers() {
  ensure_local_bin
  local refs_dir="$HOME/.local/share/ot-agent-references"
  local search_roots=(
    "$refs_dir/ICS-Pentesting-Tools"
    "$refs_dir/ICS-Security-Tools"
  )
  local plcscan=""
  local root

  for root in "${search_roots[@]}"; do
    if [ -d "$root" ]; then
      plcscan="$(find "$root" -type f \( -iname 'plcscan.py' -o -iname '*plcscan*' \) 2>/dev/null | head -n 1)"
      if [ -n "$plcscan" ]; then
        break
      fi
    fi
  done

  if [ -n "$plcscan" ]; then
    cat > "$LOCAL_BIN/plcscan" <<EOF_PLCSCAN
#!/usr/bin/env bash
if command -v python2 >/dev/null 2>&1; then
  exec python2 "$plcscan" "\$@"
fi
exec python3 "$plcscan" "\$@"
EOF_PLCSCAN
    chmod +x "$LOCAL_BIN/plcscan"

    cat > "$LOCAL_BIN/s7scan" <<EOF_S7SCAN
#!/usr/bin/env bash
if command -v python2 >/dev/null 2>&1; then
  exec python2 "$plcscan" --ports 102 "\$@"
fi
exec python3 "$plcscan" --ports 102 "\$@"
EOF_S7SCAN
    chmod +x "$LOCAL_BIN/s7scan"
  fi
}


install_release_tools() {
  if ! command -v jq >/dev/null 2>&1 || ! command -v file >/dev/null 2>&1; then
    print_status "jq/file nao encontrados. Pulando fallback por GitHub releases."
    return
  fi

  ensure_local_bin
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"

  print_status "Garantindo ferramentas via GitHub releases..."
  for item in "${RELEASE_TOOLS[@]}"; do
    name="${item%%=*}"
    repo="${item#*=}"
    if command -v "$name" >/dev/null 2>&1; then
      printf '  ok      %s\\n' "$name"
      continue
    fi
    install_release_tool "$name" "$repo"
  done
}

ensure_seclists_fallback() {
  local seclists_dir="$HOME/.local/share/seclists"
  if [ -d /usr/share/seclists ]; then
    print_status "SecLists disponivel em /usr/share/seclists"
    return
  fi

  if [ -d "$seclists_dir/.git" ]; then
    print_status "Atualizando SecLists fallback..."
    git -C "$seclists_dir" pull --ff-only >/dev/null 2>&1 || true
  else
    print_status "Clonando SecLists fallback..."
    mkdir -p "$(dirname "$seclists_dir")"
    git clone --depth 1 https://github.com/danielmiessler/SecLists.git "$seclists_dir" >/dev/null 2>&1 || true
  fi
}

install_searchsploit_fallback() {
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"
  if command -v searchsploit >/dev/null 2>&1; then
    print_status "SearchSploit disponivel"
    return
  fi

  local exploitdb_dir="$HOME/.local/share/exploitdb"
  local exploitdb_repo="https://gitlab.com/exploit-database/exploitdb.git"
  local searchsploit_path=""
  ensure_local_bin

  if [ -d "$exploitdb_dir/.git" ]; then
    if ! git -C "$exploitdb_dir" remote get-url origin 2>/dev/null | grep -q 'gitlab.com/exploit-database/exploitdb'; then
      print_status "ExploitDB antigo detectado. Recriando fallback pelo GitLab oficial..."
      rm -rf "$exploitdb_dir"
      git clone --depth 1 "$exploitdb_repo" "$exploitdb_dir" >/dev/null 2>&1 || true
    else
      print_status "Atualizando ExploitDB fallback..."
      git -C "$exploitdb_dir" pull --ff-only >/dev/null 2>&1 || true
    fi
  else
    print_status "Clonando ExploitDB fallback..."
    mkdir -p "$(dirname "$exploitdb_dir")"
    git clone --depth 1 "$exploitdb_repo" "$exploitdb_dir" >/dev/null 2>&1 || true
  fi

  if [ -f "$exploitdb_dir/searchsploit" ]; then
    searchsploit_path="$exploitdb_dir/searchsploit"
  else
    searchsploit_path="$(find "$exploitdb_dir" -maxdepth 3 -type f -name searchsploit | head -n 1)"
  fi

  if [ -n "$searchsploit_path" ]; then
    chmod +x "$searchsploit_path"
    ln -sf "$searchsploit_path" "$LOCAL_BIN/searchsploit"
    cat > "$HOME/.searchsploit_rc" <<EOF_SEARCHSPLOIT
files_array+=(
  "$exploitdb_dir/files_exploits.csv"
  "$exploitdb_dir/files_shellcodes.csv"
)
path_array+=(
  "$exploitdb_dir/exploits/"
  "$exploitdb_dir/shellcodes/"
)
name_array+=(
  "Exploit"
  "Shellcode"
)
git_array+=(
  "$exploitdb_dir/.git/"
)
package_array+=(
  "git"
)
EOF_SEARCHSPLOIT
    export PATH="$LOCAL_BIN:$PATH"
    if command -v searchsploit >/dev/null 2>&1; then
      print_status "SearchSploit instalado via fallback"
    fi
  else
    print_status "SearchSploit fallback nao encontrou binario"
  fi
}

install_enum4linux_fallback() {
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"
  if command -v enum4linux >/dev/null 2>&1; then
    print_status "enum4linux disponivel"
    return
  fi

  local enum_dir="$HOME/.local/share/enum4linux-ng"
  ensure_local_bin

  if command -v enum4linux-ng >/dev/null 2>&1; then
    ln -sf "$(command -v enum4linux-ng)" "$LOCAL_BIN/enum4linux"
    print_status "enum4linux-ng disponivel como enum4linux"
    return
  fi

  if [ -d "$enum_dir/.git" ]; then
    print_status "Atualizando enum4linux-ng fallback..."
    git -C "$enum_dir" pull --ff-only >/dev/null 2>&1 || true
  else
    print_status "Clonando enum4linux-ng fallback..."
    mkdir -p "$(dirname "$enum_dir")"
    git clone --depth 1 https://github.com/cddmp/enum4linux-ng.git "$enum_dir" >/dev/null 2>&1 || true
  fi

  if [ -f "$enum_dir/enum4linux-ng.py" ]; then
    cat > "$LOCAL_BIN/enum4linux-ng" <<EOF_ENUM
#!/usr/bin/env bash
python3 "$enum_dir/enum4linux-ng.py" "\$@"
EOF_ENUM
    chmod +x "$LOCAL_BIN/enum4linux-ng"
    ln -sf "$LOCAL_BIN/enum4linux-ng" "$LOCAL_BIN/enum4linux"
  fi
}

update_tool_databases() {
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"

  if command -v nuclei >/dev/null 2>&1; then
    print_status "Atualizando templates do nuclei..."
    nuclei -update-templates >/dev/null 2>&1 || true
  fi

  if command -v searchsploit >/dev/null 2>&1; then
    print_status "Atualizando Exploit-DB/SearchSploit..."
    searchsploit -u >/dev/null 2>&1 || true
  fi
}

sync_project() {
  print_status "Sincronizando agente em $DEST_DIR..."
  mkdir -p "$DEST_DIR"
  rsync -av --delete \
    --exclude ".git" \
    --exclude ".venv" \
    --exclude "data/reports" \
    --exclude "data/knowledge/*.jsonl" \
    --exclude "data/targets" \
    "$CACHE_DIR/" \
    "$DEST_DIR/" >/dev/null
}

setup_python() {
  print_status "Preparando ambiente Python..."
  cd "$DEST_DIR"
  python3 -m venv .venv
  .venv/bin/python -m pip --disable-pip-version-check install -q -r requirements.txt
  chmod +x ./agent.py
  if [ -f ./update ]; then
    chmod +x ./update
  fi
}

print_tool_summary() {
  export PATH="$LOCAL_BIN:$GO_BIN:$PATH"
  tools=(
    nmap ffuf feroxbuster gobuster httpx nuclei interactsh-client whatweb searchsploit
    smbclient smbmap enum4linux snmpwalk onesixtyone ldapsearch sqlmap jwt_tool certipy netexec bloodhound-python
    john hashid hashcat plcscan s7scan
  )

  echo
  echo "Ferramentas:"
  for tool in "${tools[@]}"; do
    if command -v "$tool" >/dev/null 2>&1; then
      printf '  [OK]   %s\n' "$tool"
    elif [ "$tool" = "netexec" ] && command -v nxc >/dev/null 2>&1; then
      printf '  [OK]   %s (nxc)\n' "$tool"
    elif [ "$tool" = "jwt_tool" ] && command -v jwt_tool.py >/dev/null 2>&1; then
      printf '  [OK]   %s (jwt_tool.py)\n' "$tool"
    elif [ "$tool" = "john" ] && [ -x /usr/sbin/john ]; then
      printf '  [OK]   %s (/usr/sbin/john)\n' "$tool"
    else
      printf '  [MISS] %s\n' "$tool"
    fi
  done
}

main() {
  ensure_repo
  apt_install_required
  apt_install_optional
  install_go_tools
  install_release_tools
  install_pipx_tools
  normalize_tool_aliases
  install_python_tool_fallbacks
  ensure_reference_repos
  install_ot_tool_wrappers
  ensure_seclists_fallback
  install_searchsploit_fallback
  install_enum4linux_fallback
  update_tool_databases
  sync_project
  setup_python

  clear
  echo "Agent atualizado."
  echo "Destino: $DEST_DIR"
  echo "Dependencias do sistema, Python e ferramentas verificadas."
  print_tool_summary
  echo
  echo "Rode agora:"
  echo "cd $DEST_DIR"
  echo "./agent.py <IP_DA_MAQUINA_HTB>"
}

main "$@"
