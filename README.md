# Vigía Linux

Auditor de seguridad en **solo lectura (`read-only`)** para sistemas de escritorio basados en la familia **Debian** (antiX, MX Linux, Debian, Ubuntu, Linux Mint).

Pensado especialmente para equipos con **hardware modesto** y distros ligeras con sistemas `init` distintos a `systemd` (como `runit` o `sysvinit`).

> **Nota importante:** Este script **no modifica** ningún archivo de configuración ni instala paquetes automáticamente. Solo lee el estado actual del sistema, te explica qué conviene mejorar y te muestra el comando exacto para que tú decidas si aplicarlo.

![Ejemplo de ejecución de Vigía Linux en antiX](assets/captura.png)
*Captura parcial de la salida en terminal (muestra los primeros 4 de los 8 módulos; al final incluye el resumen numérico y el Top de mejoras priorizadas).*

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
