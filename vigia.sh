#!/usr/bin/env bash
# vigia.sh - Auditor de seguridad en solo lectura (read-only) para familia Debian
# Enfocado en entornos de escritorio, hardware modesto y multi-init (systemd/runit/sysvinit).
# Autor: Kenny Waddell (https://github.com/KennyWaddell/)
# Licencia: MIT

set -u

VERSION="0.2.0-beta"
GENERAR_REPORTE=0
REPORTE_FILE="auditoria_seguridad_$(date +%Y-%m-%d).md"

CNT_OK=0
CNT_ALERTA=0
CNT_CRITICO=0
CNT_OMITIDO=0

# Colores ANSI (desactivados si no es terminal interactiva)
if [[ -t 1 ]]; then
    C_RESET='\033[0m'
    C_ROJO='\033[0;31m'
    C_AMARILLO='\033[1;33m'
    C_VERDE='\033[0;32m'
    C_AZUL='\033[0;36m'
    C_GRIS='\033[0;90m'
    C_NEGRITA='\033[1m'
else
    C_RESET='' C_ROJO='' C_AMARILLO='' C_VERDE='' C_AZUL='' C_GRIS='' C_NEGRITA=''
fi

# Almacén de hallazgos: "PESO|NIVEL|TITULO|DETALLE|COMANDO"
declare -a HALLAZGOS=()
declare -a REPORTE_LINEAS=()

uso() {
    cat <<EOF
Uso: $0 [opciones]

Auditor de seguridad en solo lectura para Debian, Ubuntu, antiX y derivados.

Opciones:
  -r, --report    Guarda un reporte en Markdown ($REPORTE_FILE)
  -h, --help      Muestra esta ayuda
  -v, --version   Muestra la versión
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        -r|--report) GENERAR_REPORTE=1; shift ;;
        -h|--help) uso; exit 0 ;;
        -v|--version) echo "vigia.sh v$VERSION"; exit 0 ;;
        *) echo "Opción desconocida: $1"; uso; exit 1 ;;
    esac
done

log_ok()      { CNT_OK=$((CNT_OK + 1)); printf "${C_VERDE}[OK]${C_RESET}      %s\n" "$1"; REPORTE_LINEAS+=("- [x] **OK:** $1"); }
log_info()    { printf "${C_AZUL}[INFO]${C_RESET}    %s\n" "$1"; REPORTE_LINEAS+=("- **INFO:** $1"); }
log_alerta()  { CNT_ALERTA=$((CNT_ALERTA + 1)); printf "${C_AMARILLO}[ALERTA]${C_RESET}  %s\n" "$1"; REPORTE_LINEAS+=("- [ ] **ALERTA:** $1"); }
log_critico() { CNT_CRITICO=$((CNT_CRITICO + 1)); printf "${C_ROJO}[CRITICO]${C_RESET} %s\n" "$1"; REPORTE_LINEAS+=("- [ ] **CRITICO:** $1"); }
log_omitido() { CNT_OMITIDO=$((CNT_OMITIDO + 1)); printf "${C_GRIS}[OMITIDO]${C_RESET} %s\n" "$1"; REPORTE_LINEAS+=("- [ ] **OMITIDO:** $1"); }
log_titulo()  { printf '%b%s%b\n' "$C_NEGRITA" "$1" "$C_RESET"; }

registrar_hallazgo() {
    local peso="$1" nivel="$2" titulo="$3" detalle="$4" comando="$5"
    HALLAZGOS+=("${peso}|${nivel}|${titulo}|${detalle}|${comando}")
}

# --- 1. DETECCIÓN DE ENTORNO ---
detectar_entorno() {
    DISTRO="Desconocida"
    if [[ -r /etc/os-release ]]; then
        # shellcheck disable=SC1091
        DISTRO=$(. /etc/os-release && printf '%s' "${PRETTY_NAME:-$NAME}")
    fi

    KERNEL=$(uname -r)

    # Detección real del init system (PID 1)
    INIT_SYS="Desconocido"
    local pid1_comm=""
    [[ -r /proc/1/comm ]] && pid1_comm=$(cat /proc/1/comm 2>/dev/null)
    if [[ -d /run/systemd/system ]]; then
        INIT_SYS="systemd"
    elif [[ -d /run/runit ]] || [[ "$pid1_comm" == "runit" ]]; then
        INIT_SYS="runit"
    elif [[ "$pid1_comm" == "init" ]]; then
        INIT_SYS="sysvinit"
    elif [[ -n "$pid1_comm" ]]; then
        INIT_SYS="$pid1_comm"
    fi

    # Detección de RAM total
    RAM_MB=0
    if [[ -r /proc/meminfo ]]; then
        local mem_kb
        mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
        RAM_MB=$((mem_kb / 1024))
    fi
    HARDWARE_MODESTO=0
    if [[ "$RAM_MB" -gt 0 && "$RAM_MB" -le 4096 ]]; then
        HARDWARE_MODESTO=1
    fi

    ES_ROOT=0
    [[ "$EUID" -eq 0 ]] && ES_ROOT=1

    log_titulo "===================================================="
    printf '%b  VIGÍA LINUX v%s (Auditoría Read-Only)%b\n' "$C_NEGRITA" "$VERSION" "$C_RESET"
    printf "  Creado por: Kenny Waddell (https://github.com/KennyWaddell/)\n"
    log_titulo "===================================================="
    printf "  Sistema : %s\n" "$DISTRO"
    printf "  Kernel  : %s\n" "$KERNEL"
    printf "  Init    : %s\n" "$INIT_SYS"
    if [[ "$HARDWARE_MODESTO" -eq 1 ]]; then
        printf "  RAM     : %s MB (Perfil hardware modesto activado)\n" "$RAM_MB"
    else
        printf "  RAM     : %s MB\n" "$RAM_MB"
    fi
    if [[ "$ES_ROOT" -eq 1 ]]; then
        printf "  Permisos: root (auditoría completa)\n"
    else
        printf "  Permisos: usuario normal (usa sudo para auditar firewall y procesos)\n"
    fi
    log_titulo "===================================================="
    echo ""
}

# --- 2. ACTUALIZACIONES PENDIENTES (APT) ---
auditar_actualizaciones() {
    log_titulo "[1/8] Actualizaciones del sistema (APT)"
    if ! command -v apt-get >/dev/null 2>&1; then
        log_omitido "No se detectó apt-get (¿sistema no basado en Debian?)"
        echo ""
        return
    fi

    # Comprobar si la caché de apt tiene más de 7 días (usando pkgcache.bin)
    if [[ -f /var/cache/apt/pkgcache.bin ]]; then
        local cache_vieja
        cache_vieja=$(find /var/cache/apt/pkgcache.bin -mtime +7 2>/dev/null)
        if [[ -n "$cache_vieja" ]]; then
            log_alerta "La caché de APT lleva más de 7 días sin actualizarse."
            registrar_hallazgo 6 "ALTO" "Caché de paquetes desactualizada" \
                "Los datos de paquetes tienen >7 días; podrías tener parches de seguridad sin detectar." \
                "sudo apt update && sudo apt upgrade"
        fi
    fi

    local pendientes
    pendientes=$(apt-get -s upgrade 2>/dev/null | grep -c '^Inst ')
    if [[ "$pendientes" -gt 0 ]]; then
        log_alerta "Hay $pendientes paquete(s) con actualizaciones pendientes."
        registrar_hallazgo 8 "ALTO" "$pendientes paquetes pendientes de actualizar" \
            "Mantener el sistema desactualizado expone vulnerabilidades ya corregidas." \
            "sudo apt update && sudo apt upgrade"
    else
        log_ok "No hay actualizaciones pendientes según la caché local."
    fi
    echo ""
}

# --- 3. FIREWALL (MULTI-INIT) ---
auditar_firewall() {
    log_titulo "[2/8] Cortafuegos (Firewall)"
    if [[ "$ES_ROOT" -ne 1 ]]; then
        log_omitido "Comprobación de reglas de firewall (requiere ejecutar con sudo)."
        echo ""
        return
    fi

    local fw_activo=0

    # Comprobar nftables directamente en el kernel
    if command -v nft >/dev/null 2>&1; then
        local reglas_nft
        reglas_nft=$(nft list ruleset 2>/dev/null | grep -c 'chain ')
        if [[ "$reglas_nft" -gt 0 ]]; then
            log_ok "Firewall activo vía nftables ($reglas_nft cadenas configuradas)."
            fw_activo=1
        fi
    fi

    # Comprobar iptables si nftables no reportó reglas
    if [[ "$fw_activo" -eq 0 ]] && command -v iptables >/dev/null 2>&1; then
        local reglas_ipt
        reglas_ipt=$(iptables -L -n 2>/dev/null | grep -cvE '^(Chain |target |$)')
        if [[ "$reglas_ipt" -gt 0 ]]; then
            log_ok "Firewall activo vía iptables ($reglas_ipt reglas detectadas)."
            fw_activo=1
        fi
    fi

    # Comprobar iptables-legacy (común en instalaciones antiguas o scripts clásicos)
    if [[ "$fw_activo" -eq 0 ]] && command -v iptables-legacy >/dev/null 2>&1; then
        local reglas_leg
        reglas_leg=$(iptables-legacy -L -n 2>/dev/null | grep -cvE '^(Chain |target |$)')
        if [[ "$reglas_leg" -gt 0 ]]; then
            log_ok "Firewall activo vía iptables-legacy ($reglas_leg reglas detectadas)."
            fw_activo=1
        fi
    fi

    if [[ "$fw_activo" -eq 0 ]]; then
        if [[ -r /etc/ufw/ufw.conf ]] && grep -q '^ENABLED=yes' /etc/ufw/ufw.conf; then
            log_critico "No hay reglas de firewall activas (aunque ufw.conf tiene ENABLED=yes, el servicio no cargó en $INIT_SYS)."
        else
            log_critico "No se detectaron reglas de firewall activas en el kernel."
        fi
        registrar_hallazgo 10 "CRITICO" "Sistema sin firewall activo" \
            "Cualquier servicio local que escuche en red queda expuesto sin filtrado." \
            "sudo ufw default deny incoming && sudo ufw enable"
    fi
    echo ""
}

# --- 4. PUERTOS EXPUESTOS ---
auditar_puertos() {
    log_titulo "[3/8] Puertos en escucha expuestos"
    if ! command -v ss >/dev/null 2>&1; then
        log_omitido "Comando 'ss' no disponible."
        echo ""
        return
    fi

    local expuestos
    expuestos=$(ss -tuln 2>/dev/null | awk 'NR>1 && ($5 ~ /^0\.0\.0\.0:/ || $5 ~ /^:::/ || $5 ~ /^\*:/) {print $1, $5}')
    if [[ -n "$expuestos" ]]; then
        local count
        count=$(printf '%s\n' "$expuestos" | wc -l)
        log_alerta "Se detectaron $count socket(s) escuchando en todas las interfaces (0.0.0.0 / :::):"
        printf '%s\n' "$expuestos" | sed 's/^/          -> /'
        registrar_hallazgo 7 "ALTO" "$count puerto(s) escuchando hacia toda la red" \
            "Servicios vinculados a 0.0.0.0 o ::: aceptan conexiones desde la red local." \
            "sudo ss -tulnp  # Revisa qué proceso es y ciérralo si no lo usas"
    else
        log_ok "No hay servicios expuestos en 0.0.0.0 o ::: (solo loopback o ninguno)."
    fi
    echo ""
}

# --- 5. ENDURECIMIENTO DEL KERNEL (SYSCTL) ---
auditar_sysctl() {
    log_titulo "[4/8] Parámetros de seguridad del Kernel (/proc/sys)"
    local fallos=0

    comprobar_proc_sys() {
        local ruta="$1" esperado="$2" nombre="$3" peso="$4" desc="$5"
        if [[ ! -r "$ruta" ]]; then
            return
        fi
        local actual
        actual=$(cat "$ruta" 2>/dev/null)
        if [[ "$actual" -lt "$esperado" ]] 2>/dev/null; then
            log_alerta "$nombre = $actual (recomendado >= $esperado)"
            registrar_hallazgo "$peso" "MEDIO" "Kernel: $nombre permisivo ($actual)" \
                "$desc" \
                "echo '$nombre = $esperado' | sudo tee -a /etc/sysctl.d/99-hardening.conf && sudo sysctl --system"
            fallos=$((fallos + 1))
        else
            log_ok "$nombre = $actual"
        fi
    }

    comprobar_proc_sys "/proc/sys/kernel/kptr_restrict" 1 "kernel.kptr_restrict" 5 \
        "Oculta direcciones de memoria del kernel a usuarios sin privilegios."
    comprobar_proc_sys "/proc/sys/kernel/dmesg_restrict" 1 "kernel.dmesg_restrict" 4 \
        "Restringe la lectura de logs del kernel (dmesg) a root."
    comprobar_proc_sys "/proc/sys/fs/protected_symlinks" 1 "fs.protected_symlinks" 6 \
        "Previene ataques con enlaces simbólicos maliciosos en /tmp."
    comprobar_proc_sys "/proc/sys/fs/protected_hardlinks" 1 "fs.protected_hardlinks" 6 \
        "Previene ataques con enlaces duros maliciosos en directorios compartidos."
    comprobar_proc_sys "/proc/sys/net/ipv4/tcp_syncookies" 1 "net.ipv4.tcp_syncookies" 4 \
        "Protege frente a saturación básica de conexiones TCP (SYN flood)."
    comprobar_proc_sys "/proc/sys/net/ipv4/conf/all/rp_filter" 1 "net.ipv4.conf.all.rp_filter" 4 \
        "Activa filtrado de ruta inversa contra suplantación básica de IP."

    [[ "$fallos" -eq 0 ]] && log_info "Todos los parámetros sysctl básicos están endurecidos."
    echo ""
}

# --- 6. MITIGACIONES DE CPU ---
auditar_cpu() {
    log_titulo "[5/8] Mitigaciones de hardware (CPU)"
    local vuln_dir="/sys/devices/system/cpu/vulnerabilities"
    if [[ ! -d "$vuln_dir" ]]; then
        log_omitido "No disponible $vuln_dir en este kernel."
        echo ""
        return
    fi

    local vulns
    vulns=$(grep -l "Vulnerable" "$vuln_dir"/* 2>/dev/null)
    if [[ -n "$vulns" ]]; then
        local count
        count=$(printf '%s\n' "$vulns" | wc -l)
        log_alerta "$count vulnerabilidad(es) de CPU figuran como 'Vulnerable' (ej. falta microcódigo)."
        registrar_hallazgo 5 "MEDIO" "Mitigaciones de CPU incompletas ($count)" \
            "Actualiza el paquete intel-microcode o amd64-microcode si está disponible." \
            "sudo apt install intel-microcode  # (o amd64-microcode según tu CPU)"
    else
        log_ok "Sin vulnerabilidades de CPU sin mitigar en $vuln_dir."
    fi
    echo ""
}

# --- 7. DNS Y RED ---
auditar_dns() {
    log_titulo "[6/8] Configuración DNS (/etc/resolv.conf)"
    if [[ ! -r /etc/resolv.conf ]]; then
        log_omitido "No se pudo leer /etc/resolv.conf."
        echo ""
        return
    fi

    local dns_list
    dns_list=$(awk '/^nameserver/ {print $2}' /etc/resolv.conf | tr '\n' ' ' | xargs)
    if [[ -z "$dns_list" ]]; then
        log_alerta "No hay servidores nameserver declarados en /etc/resolv.conf."
    elif echo "$dns_list" | grep -qE '(9\.9\.9\.9|149\.112\.112\.112|1\.1\.1\.2|1\.0\.0\.2|1\.1\.1\.1|1\.0\.0\.1|94\.140\.14\.14|94\.140\.15\.15|45\.90\.28\.0|45\.90\.30\.0|194\.242\.2\.2)'; then
        log_ok "Usando DNS conocidos con buena privacidad/filtrado: $dns_list"
    elif echo "$dns_list" | grep -qE '127\.0\.0\.53'; then
        log_info "DNS gestionado por stub local (systemd-resolved: 127.0.0.53)."
        if command -v resolvectl >/dev/null 2>&1; then
            local upstream
            upstream=$(resolvectl status 2>/dev/null | awk '/DNS Servers:/ {for(i=3;i<=NF;i++) printf $i" "}')
            [[ -n "$upstream" ]] && log_info "Upstream detectado: $upstream"
        fi
    else
        log_info "DNS actuales: $dns_list (probablemente el router/ISP)."
        registrar_hallazgo 3 "BAJO" "DNS por defecto del router/ISP ($dns_list)" \
            "Los DNS del ISP suelen registrar tráfico. (Si ya usas DoH en el navegador o DNS cifrado en el router, puedes ignorar esto)." \
            "Configura Quad9 (9.9.9.9), Cloudflare (1.1.1.2), AdGuard (94.140.14.14) o NextDNS en tu gestor de red"
    fi
    echo ""
}

# --- 8. NAVEGADORES Y AISLAMIENTO (DESKTOP) ---
auditar_desktop() {
    log_titulo "[7/8] Superficie de escritorio (Navegadores y Aislamiento)"
    local navs_encontrados=()
    for nav in firefox firefox-esr chromium google-chrome brave-browser librewolf; do
        if command -v "$nav" >/dev/null 2>&1; then
            navs_encontrados+=("$nav")
        fi
    done

    if [[ "${#navs_encontrados[@]}" -eq 0 ]]; then
        log_info "No se detectaron navegadores nativos habituales en PATH."
    else
        log_info "Navegadores detectados: ${navs_encontrados[*]}"
    fi

    local aislamiento=0
    if command -v firejail >/dev/null 2>&1; then
        local links_fj
        links_fj=$(find /usr/local/bin -maxdepth 1 -lname '*firejail*' 2>/dev/null | wc -l)
        log_ok "Firejail instalado ($links_fj enlace(s) de firecfg en /usr/local/bin)."
        aislamiento=1
    fi

    if command -v flatpak >/dev/null 2>&1; then
        local fp_navs
        fp_navs=$(flatpak list --app --columns=application 2>/dev/null | grep -ciE 'firefox|chromium|brave|librewolf|chrome')
        if [[ "$fp_navs" -gt 0 ]]; then
            log_ok "Detectado(s) $fp_navs navegador(es) aislado(s) vía Flatpak."
            aislamiento=1
        fi
    fi

    if [[ -r /sys/kernel/security/apparmor/profiles ]]; then
        local aa_enforce
        aa_enforce=$(grep -c '(enforce)' /sys/kernel/security/apparmor/profiles 2>/dev/null)
        log_ok "AppArmor activo ($aa_enforce perfiles en modo enforce)."
        aislamiento=1
    fi

    if [[ "$aislamiento" -eq 0 && "${#navs_encontrados[@]}" -gt 0 ]]; then
        log_alerta "No se detectó Firejail, AppArmor ni Flatpak aislando tus navegadores."
        registrar_hallazgo 5 "MEDIO" "Navegadores sin capa adicional de sandboxing" \
            "El navegador es el principal vector de ataque en escritorio; aislarlo reduce impacto." \
            "sudo apt install firejail && sudo firecfg  # (Opcional: revisa compatibilidad)"
    fi

    # SSH solo si está realmente corriendo
    if ss -tuln 2>/dev/null | grep -qE '(:22\b)'; then
        log_alerta "Puerto 22 (SSH) escuchando en este equipo."
        registrar_hallazgo 6 "ALTO" "Servidor SSH activo en equipo de escritorio" \
            "Si no te conectas remotamente a este PC, desactivar sshd reduce superficie." \
            "Verifica /etc/ssh/sshd_config (PasswordAuthentication no) o desactiva sshd"
    else
        log_ok "Puerto 22 (SSH) cerrado (superficie de red reducida)."
    fi
    echo ""
}

# --- 9. PERMISOS CRÍTICOS Y EXTRAS ---
auditar_permisos_y_extras() {
    log_titulo "[8/8] Permisos críticos y actualizaciones automáticas"

    # /tmp debe tener sticky bit (1777)
    if [[ -d /tmp ]]; then
        local perm_tmp
        perm_tmp=$(stat -c '%a' /tmp 2>/dev/null)
        if [[ "$perm_tmp" == "1777" ]]; then
            log_ok "Permisos de /tmp correctos ($perm_tmp)."
        else
            log_alerta "Permisos inusuales en /tmp ($perm_tmp, esperado 1777)."
            registrar_hallazgo 6 "ALTO" "Permisos inseguros en /tmp ($perm_tmp)" \
                "Sin el sticky bit (1777), usuarios locales podrían borrar o renombrar archivos temporales ajenos." \
                "sudo chmod 1777 /tmp"
        fi
    fi

    # /etc/shadow no debe ser legible por 'others'
    if [[ -e /etc/shadow ]]; then
        local perm_shadow otros_shadow
        perm_shadow=$(stat -c '%a' /etc/shadow 2>/dev/null)
        otros_shadow="${perm_shadow: -1}"
        if [[ "$otros_shadow" == "0" ]]; then
            log_ok "Permisos de /etc/shadow protegidos ($perm_shadow)."
        else
            log_critico "/etc/shadow tiene permisos permisivos ($perm_shadow)."
            registrar_hallazgo 10 "CRITICO" "Archivo /etc/shadow expuesto ($perm_shadow)" \
                "Cualquier usuario local podría leer los hashes de contraseñas del sistema." \
                "sudo chmod 640 /etc/shadow"
        fi
    fi

    # Revisar ~/.ssh del usuario real (contemplando sudo)
    local home_real="$HOME"
    if [[ "$ES_ROOT" -eq 1 && -n "${SUDO_USER:-}" ]]; then
        home_real=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    fi
    if [[ -d "$home_real/.ssh" ]]; then
        local perm_ssh_dir
        perm_ssh_dir=$(stat -c '%a' "$home_real/.ssh" 2>/dev/null)
        if [[ "$perm_ssh_dir" != "700" ]]; then
            log_alerta "Carpeta $home_real/.ssh tiene permisos $perm_ssh_dir (recomendado 700)."
            registrar_hallazgo 5 "MEDIO" "Permisos permisivos en $home_real/.ssh ($perm_ssh_dir)" \
                "Otros usuarios podrían listar o leer tus configuraciones y claves SSH." \
                "chmod 700 $home_real/.ssh"
        else
            log_ok "Carpeta $home_real/.ssh con permisos seguros (700)."
        fi
    fi

    # unattended-upgrades (solo informativo, no penaliza en hardware modesto)
    if command -v dpkg-query >/dev/null 2>&1; then
        if dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q 'install ok installed'; then
            log_info "Actualizaciones automáticas (unattended-upgrades) instaladas."
        else
            log_info "unattended-upgrades no instalado (recuerda ejecutar 'sudo apt update && sudo apt upgrade' periódicamente)."
        fi
    fi
    echo ""
}

# --- RESUMEN TOP 10 ---
mostrar_top10() {
    log_titulo "===================================================="
    printf "  Resumen: ${C_VERDE}%d OK${C_RESET} | ${C_AMARILLO}%d Alertas${C_RESET} | ${C_ROJO}%d Críticos${C_RESET} | ${C_GRIS}%d Omitidos${C_RESET}\n" \
        "$CNT_OK" "$CNT_ALERTA" "$CNT_CRITICO" "$CNT_OMITIDO"
    log_titulo "===================================================="
    log_titulo "  TOP MEJORAS RECOMENDADAS (Por prioridad)"
    log_titulo "===================================================="

    if [[ "${#HALLAZGOS[@]}" -eq 0 ]]; then
        printf '%b¡Excelente! No se detectaron mejoras prioritarias pendientes.%b\n' "$C_VERDE" "$C_RESET"
        return
    fi

    local ordenados
    ordenados=$(printf '%s\n' "${HALLAZGOS[@]}" | sort -t'|' -k1,1nr | head -n 10)

    local i=1
    while IFS='|' read -r peso nivel titulo detalle comando; do
        printf "\n${C_NEGRITA}%d. [%s - Peso %s] %s${C_RESET}\n" "$i" "$nivel" "$peso" "$titulo"
        printf "   Por qué : %s\n" "$detalle"
        printf "   Acción  : ${C_AZUL}%s${C_RESET}\n" "$comando"
        i=$((i + 1))
    done <<< "$ordenados"
    echo ""
}

guardar_reporte() {
    {
        echo "# Auditoría de Seguridad - Vigía Linux v$VERSION"
        echo ""
        echo "- **Fecha:** $(date '+%Y-%m-%d %H:%M')"
        echo "- **Sistema:** $DISTRO"
        echo "- **Kernel:** $KERNEL"
        echo "- **Init:** $INIT_SYS"
        echo "- **RAM:** ${RAM_MB} MB"
        echo "- **Resumen:** $CNT_OK OK | $CNT_ALERTA Alertas | $CNT_CRITICO Críticos | $CNT_OMITIDO Omitidos"
        echo ""
        echo "## Detalle de comprobaciones"
        printf '%s\n' "${REPORTE_LINEAS[@]}"
        echo ""
        echo "## Top mejoras recomendadas"
        if [[ "${#HALLAZGOS[@]}" -eq 0 ]]; then
            echo "Sin mejoras prioritarias pendientes."
        else
            printf '%s\n' "${HALLAZGOS[@]}" | sort -t'|' -k1,1nr | head -n 10 | while IFS='|' read -r peso nivel titulo detalle comando; do
                echo "- [ ] **[$nivel]** $titulo"
                echo "  - Motivo: $detalle"
                echo "  - Comando sugerido: \`$comando\`"
            done
        fi
    } > "$REPORTE_FILE"
    printf "${C_VERDE}Reporte guardado en:${C_RESET} %s\n" "$REPORTE_FILE"
}

main() {
    detectar_entorno
    auditar_actualizaciones
    auditar_firewall
    auditar_puertos
    auditar_sysctl
    auditar_cpu
    auditar_dns
    auditar_desktop
    auditar_permisos_y_extras
    mostrar_top10
    if [[ "$GENERAR_REPORTE" -eq 1 ]]; then
        guardar_reporte
    fi
}

main
