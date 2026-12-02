# Vigía Linux

Auditor de seguridad en **solo lectura (`read-only`)** para sistemas de escritorio basados en la familia **Debian** (antiX, MX Linux, Debian, Ubuntu, Linux Mint).

Pensado especialmente para equipos con **hardware modesto** y distros ligeras con sistemas `init` distintos a `systemd` (como `runit` o `sysvinit`).

> **Nota importante:** Este script **no modifica** ningún archivo de configuración ni instala paquetes automáticamente. Solo lee el estado actual del sistema, te explica qué conviene mejorar y te muestra el comando exacto para que tú decidas si aplicarlo.

![Ejemplo de ejecución de Vigía Linux en antiX](assets/captura.png)
*Captura parcial de la salida en terminal (muestra los primeros 4 de los 8 módulos).*

<details>
<summary>Ver ejemplo de salida completa en texto</summary>

```text
====================================================
  VIGÍA LINUX v0.2.0-beta (Auditoría Read-Only)
  Creado por: Kenny Waddell (https://github.com/KennyWaddell/)
====================================================
  Sistema : Debian GNU/Linux 12 (bookworm)
  Kernel  : 6.1.105-antix.1-amd64-smp
  Init    : runit
  RAM     : 1848 MB (Perfil hardware modesto activado)
  Permisos: root (auditoría completa)
====================================================

[1/8] Actualizaciones del sistema (APT)
[ALERTA]  Hay 4 paquete(s) con actualizaciones pendientes.

[2/8] Cortafuegos (Firewall)
[OK]      Firewall activo vía nftables (69 cadenas configuradas).

[3/8] Puertos en escucha expuestos
[OK]      No hay servicios expuestos en 0.0.0.0 o ::: (solo loopback o ninguno).

[4/8] Parámetros de seguridad del Kernel (/proc/sys)
[OK]      kernel.kptr_restrict = 2
[OK]      kernel.dmesg_restrict = 1
[OK]      fs.protected_symlinks = 1
[OK]      fs.protected_hardlinks = 1
[OK]      net.ipv4.tcp_syncookies = 1
[OK]      net.ipv4.conf.all.rp_filter = 1
[INFO]    Todos los parámetros sysctl básicos están endurecidos.

[5/8] Mitigaciones de hardware (CPU)
[ALERTA]  1 vulnerabilidad(es) de CPU figuran como 'Vulnerable' (ej. falta microcódigo).

[6/8] Configuración DNS (/etc/resolv.conf)
[INFO]    DNS actuales: 192.168.0.1 (probablemente el router/ISP).

[7/8] Superficie de escritorio (Navegadores y Aislamiento)
[INFO]    Navegadores detectados: firefox firefox-esr brave-browser librewolf
[OK]      Firejail instalado (91 enlace(s) de firecfg en /usr/local/bin).
[OK]      Puerto 22 (SSH) cerrado (superficie de red reducida).

[8/8] Permisos críticos y actualizaciones automáticas
[OK]      Permisos de /tmp correctos (1777).
[OK]      Permisos de /etc/shadow protegidos (640).
[OK]      Carpeta /home/usuario/.ssh con permisos seguros (700).
[INFO]    unattended-upgrades no instalado (recuerda ejecutar 'sudo apt update && sudo apt upgrade' periódicamente).

====================================================
  Resumen: 13 OK | 2 Alertas | 0 Críticos | 0 Omitidos
====================================================
  TOP MEJORAS RECOMENDADAS (Por prioridad)
====================================================

1. [ALTO - Peso 8] 4 paquetes pendientes de actualizar
   Por qué : Mantener el sistema desactualizado expone vulnerabilidades ya corregidas.
   Acción  : sudo apt update && sudo apt upgrade

2. [MEDIO - Peso 5] Mitigaciones de CPU incompletas (1)
   Por qué : Actualiza el paquete intel-microcode o amd64-microcode si está disponible.
   Acción  : sudo apt install intel-microcode  # (o amd64-microcode según tu CPU)

3. [BAJO - Peso 3] DNS por defecto del router/ISP (192.168.0.1)
   Por qué : Los DNS del ISP suelen registrar tráfico. (Si ya usas DoH en el navegador o DNS cifrado en el router, puedes ignorar esto).
   Acción  : Configura Quad9 (9.9.9.9), Cloudflare (1.1.1.2), AdGuard (94.140.14.14) o NextDNS en tu gestor de red
```

</details>

---

## Qué revisa

1. **Entorno y hardware:** Distro, versión del kernel, `init` real (`systemd`, `runit`, `sysvinit`), memoria RAM (activa perfil de hardware modesto si es `<= 4 GB`) y privilegios de ejecución.
2. **Actualizaciones (`apt`):** Paquetes pendientes y antigüedad de la caché local de APT (`> 7 días`).
3. **Cortafuegos (Firewall):** Consulta directamente reglas en `nftables`, `iptables` e `iptables-legacy` (requiere `sudo`). Detecta también si `ufw.conf` tiene `ENABLED=yes` pero el servicio no cargó en el kernel.
4. **Puertos en escucha:** Revisa con `ss` si hay servicios escuchando hacia toda la red (`0.0.0.0` / `:::`).
5. **Parámetros del kernel (`/proc/sys`):** Comprueba `kernel.kptr_restrict`, `kernel.dmesg_restrict`, `fs.protected_symlinks`, `fs.protected_hardlinks`, `net.ipv4.tcp_syncookies` y `net.ipv4.conf.all.rp_filter`.
6. **Mitigaciones de CPU:** Lee `/sys/devices/system/cpu/vulnerabilities/` para avisar si faltan mitigaciones o microcódigo.
7. **DNS (`/etc/resolv.conf`):** Identifica si usas DNS con filtrado/privacidad conocidos (Quad9, Cloudflare, AdGuard, NextDNS, Mullvad) o los del router/ISP.
8. **Superficie de escritorio:** Detecta navegadores instalados, capas de aislamiento (`firejail`/`firecfg`, Flatpak, AppArmor) y si el puerto 22 (SSH) está abierto o cerrado.
9. **Permisos críticos y extras:** Revisa permisos de `/tmp` (`1777`), `/etc/shadow`, `~/.ssh` y si `unattended-upgrades` está instalado.

---

## Uso

Dale permisos de ejecución la primera vez:

```bash
chmod +x vigia.sh
```

Ejecución básica (como usuario normal; omitirá la lectura de reglas del firewall):

```bash
./vigia.sh
```

Ejecución completa (recomendada para auditar firewall y procesos):

```bash
sudo ./vigia.sh
```

Guardar reporte en Markdown con casillas de verificación (`auditoria_seguridad_FECHA.md`):

```bash
./vigia.sh --report
```

---

## Limitaciones conocidas

- **DNS-over-HTTPS (DoH) y routers:** El script solo lee `/etc/resolv.conf` sin hacer peticiones externas. Si tienes configurado DoH dentro del navegador (Firefox, LibreWolf, Brave) o DNS personalizados directamente en tu router, `vigia.sh` seguirá mostrando la IP del router (`192.168.x.x`) como aviso informativo de prioridad baja.
- **Permisos sin `sudo`:** Leer las reglas de `nftables`/`iptables` requiere privilegios de administrador (`root`). Sin `sudo`, ese bloque se marca como `[OMITIDO]` para evitar falsos positivos.

---

## Compatibilidad y pruebas

- **Probado en entorno real:** antiX (Debian 12 / `runit`) y antiX Core en máquina virtual (sin entorno gráfico).
- **Compatible por diseño:** Toda la familia Debian (Debian, Ubuntu, Linux Mint, MX Linux, antiX), ya que consulta directamente `/proc/`, `/sys/`, `apt-get`, `ss`, `nft`/`iptables` y `stat`.
- **Pendiente de validación en vivo:** Entornos `systemd` estándar (Debian/Ubuntu) y `SysVinit`; si lo pruebas en uno y detectas algún falso positivo, se agradece cualquier issue o PR.

## Créditos

- Autor: **Kenny Waddell** ([GitHub](https://github.com/KennyWaddell/))

## Licencia

Distribuido bajo la licencia **MIT**. Consulta el archivo [LICENSE](LICENSE) para más detalles.
