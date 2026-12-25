# CoreDNS para MikroTik (ARM)

CoreDNS 1.15.0 con **Prometheus**, **trazas Zipkin** y **logs DNS en JSON**. El plugin local `dnsaudit`, inspirado en [coredns-blocklist](https://github.com/relekang/coredns-blocklist), combina una lista HaGeZi con reglas manuales que se recargan sin reiniciar. Un bloqueo devuelve `NXDOMAIN` con `decision="blocked"`; un `NXDOMAIN` del upstream queda como `decision="passed"` y no cuenta como bloqueo.

## Elegir la imagen

En el MikroTik ejecuta `/system/resource/print` y mira `architecture-name`:

| RouterOS | Plataforma Docker | Archivo |
| --- | --- | --- |
| `arm64` | `linux/arm64` | `dist/coredns-arm64-routeros.tar` |
| `arm` | `linux/arm/v7` | `dist/coredns-armv7-routeros.tar` |

Usa los archivos `-routeros.tar` para importar en RouterOS. Son archivos Docker clásicos con capas `layer.tar` sin compresión, no el archivo híbrido Docker/OCI que genera Buildx directamente. Si el archivo no está ya generado, construye **solo** el de tu router con Docker Buildx y conviértelo con Python 3:

```sh
mkdir -p dist
# ARM64
docker buildx build --platform linux/arm64 -t coredns-gio:arm64 \
  --output type=docker,dest=dist/coredns-arm64.tar .
python3 tools/routeros_archive.py dist/coredns-arm64.tar dist/coredns-arm64-routeros.tar

# ARM de 32 bits
docker buildx build --platform linux/arm/v7 -t coredns-gio:armv7 \
  --output type=docker,dest=dist/coredns-armv7.tar .
python3 tools/routeros_archive.py dist/coredns-armv7.tar dist/coredns-armv7-routeros.tar
```

Si obtienes `could not load next layer`, verifica que la subida del `-routeros.tar` terminó y que hay espacio tanto para el archivo como para extraerlo. Reintenta con un `root-dir` nuevo y vacío para no reutilizar una extracción parcial. Si vuelve a fallar, comprueba versión y arquitectura (`/system/resource/print`), almacenamiento (`/disk/print`) y el log (`/log/print where topics~"container"`).

### Descargar del registro GitHub (sin subir un `.tar`)

1. Sube el código del proyecto a tu repo. No incluyas listas con dominios privados o valores de configuración que no quieras publicar: el `Dockerfile` empaqueta los archivos de ejemplo. Mantén tus listas reales en el volumen del MikroTik.
2. En GitHub, abre **Actions → Publish CoreDNS to GHCR → Run workflow**. El [workflow](.github/workflows/publish-ghcr.yml) publica `ghcr.io/<usuario>/<repo>:arm64` y `:armv7` como imágenes separadas, y etiquetas por commit (`arm64-<sha>` y `armv7-<sha>`). Usa **Package settings → Change visibility → Public** si quieres que el router descargue sin credenciales.
3. En RouterOS, usa `remote-image` en vez de `file`. Sustituye `tu-usuario/coredns-gio`, la interfaz y las rutas por las tuyas:

   ```routeros
   /container/config/set registry-url=https://ghcr.io tmpdir=disk1/tmp
   /container/add name=coredns-ghcr remote-image=tu-usuario/coredns-gio:arm64 interface=veth-coredns root-dir=disk1/coredns-ghcr logging=yes
   /container/print
   ```

   Usa `:armv7` si `/system/resource/print` indica `arm`. Si ya usas `mountlists=COREDNS_CONFIG` y `envlists=COREDNS`, conserva ambas en `/container/add`. Espera a que termine la descarga; detén tu instancia anterior antes de iniciar la nueva en la misma interfaz. El `registry-url` es global y puede afectar otras descargas. Publicar otro build en la misma etiqueta **no** actualiza un contenedor que ya se está ejecutando; para actualizar, crea la nueva instancia con la etiqueta deseada y un `root-dir` vacío.

## Política de bloqueo

La precedencia es **[`allow.txt`](allow.txt) → [`block.txt`](block.txt) → HaGeZi**. Un nombre en `allow.txt` pasa al resolver normal aunque también esté en una lista de bloqueo. Las tres fuentes incluyen subdominios; permitir un dominio padre permite todo su subárbol. Las listas usan un dominio ASCII por línea, Punycode para nombres internacionales y `#` para comentarios. No uses comodines, reglas Adblock ni formato `hosts` (IP + dominio). La imagen trae `blocked.test` en `block.txt` como ejemplo. Si venías de esta imagen, migra tus reglas de `blocklist.txt` a `block.txt`.

- **Desactivar sin reiniciar:** pon `false` en [`enabled.txt`](enabled.txt); vuelve a `true` para reactivar. Los logs, las métricas, las trazas y el plugin `warnlist` siguen funcionando.
- **Cambios locales:** se revisan cada 5 s por defecto. Monta el directorio y reemplaza los archivos de forma atómica (escribe en un temporal del mismo directorio y renómbralo). Un archivo inválido no reemplaza la última política válida. El interruptor se lee independientemente de las listas.
- **HaGeZi:** se descarga **Multi LIGHT** al arrancar y, por defecto, cada 8 h, en segundo plano. Puedes reemplazar ese intervalo por una hora fija diaria y apuntar a otro archivo `*-onlydomains.txt` por HTTPS, a una copia local (recarga cada 5 s), o poner `HAGEZI_SOURCE=off`. Si una actualización falla, conserva la última versión válida. Sin caché en disco, al arrancar solo aplica las reglas manuales hasta la primera descarga válida. Límite del archivo de entrada: 32 MiB; límite del índice: 32 MiB de nombres y dos millones de posiciones.

Los resolvers DNS de ejemplo son `1.1.1.1` y `1.0.0.1`; no apuntes a uno que reenvíe a este CoreDNS. Para HaGeZi remoto, permite HTTPS hacia el servidor de la lista y DNS hacia `HAGEZI_BOOTSTRAP_DNS`; usa `system` solo si el DNS del contenedor no apunta a sí mismo.

### Índice compacto y caché opcional

HaGeZi se consulta directamente en un índice binario compacto (nombres juntos y posiciones de 32 bits ordenadas para búsqueda exacta por sufijo). No hay falsos positivos ni cambio de precedencia, y no necesitas convertir tu lista de texto. `coredns_dnsaudit_hagezi_index_bytes` mide el tamaño lógico del índice, no el RSS ni el pico de actualización. Durante la actualización conviven el índice viejo y el nuevo.

Para arrancar con la última lista válida aun sin Internet, monta un directorio **persistente y escribible** y define `HAGEZI_CACHE=/var/cache/dnsaudit/hagezi.bin`. Si usas un Corefile personalizado, añade `hagezi_cache /var/cache/dnsaudit/hagezi.bin` dentro de `dnsaudit`. CoreDNS crea el archivo mediante reemplazo atómico tras cargar una lista válida y evita reescribirlo si el índice no cambió. Valida la integridad del archivo y no reutiliza la caché para una URL o ruta diferente. Las descargas siguen funcionando aunque no se pueda guardar en disco. `HAGEZI_CACHE=off` (predeterminado) usa el índice compacto sin persistirlo.

### Programar una descarga diaria

El plugin incluye el programador; no hace falta `cron` ni un Scheduler de RouterOS. Para actualizar a las **03:30, hora de Colombia**, añade dentro del bloque `dnsaudit`:

```corefile
    hagezi https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt
    hagezi_at 03:30
    hagezi_timezone America/Bogota
```

O usa `HAGEZI_AT=03:30` y `HAGEZI_TIMEZONE=America/Bogota` si el `Corefile` usa variables. Solo aplica a una fuente HTTPS. La hora fija reemplaza el intervalo `HAGEZI_RELOAD`, pero mantiene la primera descarga al arrancar. En zonas con horario de verano, si la hora elegida no existe ese día, no se ejecuta esa descarga. Configura NTP en el router.

[`examples/Corefile.lab-hagezi`](examples/Corefile.lab-hagezi) combina la zona de ejemplo `lab.example.test` (reemplázala por la tuya), Cloudflare DoT con certificado explícito, la política HaGeZi y observabilidad. Móntalo como `/etc/coredns/Corefile` junto con `allow.txt`, `block.txt` y `enabled.txt`. Si migras de `blocklist.hosts`, pasa los nombres que quieras bloquear a `block.txt` (sin su columna de IP). Si mantienes el bloqueo via `hosts`, una excepción de `allow.txt` no lo anula. Para validar la descarga revisa `coredns_dnsaudit_rules{source="hagezi"}`, `coredns_dnsaudit_last_reload_success_timestamp_seconds{source="hagezi"}` y `coredns_dnsaudit_hagezi_next_reload_timestamp_seconds` en `/metrics`.

## Desplegar en RouterOS

1. Instala el paquete `container` que corresponde a la versión y arquitectura de RouterOS. Comprueba `/system/device-mode/print`. Si Container está deshabilitado, usa `/system/device-mode/update container=yes` y sigue la confirmación física de RouterOS.
2. Sube el `.tar` a un disco externo (`disk1` en el ejemplo). Usa un bridge dedicado y una subred sin solapamiento, o adapta una red de contenedores existente. Aquí el router es `172.28.53.1` y CoreDNS es `172.28.53.2`:

   ```routeros
   /interface/bridge/add name=br-containers
   /ip/address/add address=172.28.53.1/24 interface=br-containers
   /interface/veth/add name=veth-coredns address=172.28.53.2/24 gateway=172.28.53.1
   /interface/bridge/port/add bridge=br-containers interface=veth-coredns
   ```

3. Antes de arrancar, adapta tu firewall de `forward`: permite DNS (`53/udp` y `53/tcp`) solo desde las LAN/VLAN autorizadas, `9153/tcp` solo desde el servidor Prometheus, y `8080/tcp` solo si necesitas consultar `/health`. Bloquea el resto del tráfico entrante hacia el contenedor. Permite la salida hacia los upstreams DNS y el colector Zipkin; comprueba que tu regla de NAT de salida a WAN cubra la subred del contenedor si los upstreams son públicos. **No apliques NAT entre clientes LAN y CoreDNS** si quieres conservar sus IP, y no publiques el resolver en Internet.
4. Apunta CoreDNS al receptor Zipkin de **tu stack existente**. Usa una IP o nombre alcanzable desde el MikroTik, no `localhost` ni un nombre interno de Kubernetes si el router no puede resolverlo o alcanzarlo. Si tu receptor aún no acepta Zipkin, usa `TRACE_EVERY=0` para no exportar trazas mientras tanto.

   ```routeros
   /container/envs/add list=COREDNS key=ZIPKIN_ENDPOINT value="http://192.0.2.20:9411/api/v2/spans"
   /container/add name=coredns file=disk1/coredns-arm64-routeros.tar interface=veth-coredns root-dir=disk1/coredns envlists=COREDNS logging=yes start-on-boot=yes
   /container/start coredns
   /log/print where topics~"container"
   ```

   Usa `coredns-armv7-routeros.tar` si tu router indica `arm`. **Para editar las listas o el interruptor en caliente**, sube `Corefile`, `allow.txt`, `block.txt`, `enabled.txt` y `warnlist.txt` a `disk1/coredns-config`. Antes de crear el contenedor, añade `/container/mounts/add list=COREDNS_CONFIG src=disk1/coredns-config dst=/etc/coredns` y agrega `mountlists=COREDNS_CONFIG` al comando `/container/add` de arriba. El montaje cubre todo `/etc/coredns`: incluye los cinco archivos salvo que configures rutas alternativas. Los cambios a `Corefile` o al `warnlist` externo siguen siendo independientes de la recarga de `dnsaudit`.

5. Prueba desde un equipo autorizado **antes** de cambiar DHCP:

   ```sh
   dig @172.28.53.2 sub.blocked.test A       # NXDOMAIN, decision=blocked
   dig @172.28.53.2 example.org A +tcp       # respuesta normal del upstream o caché
   curl -fsS http://172.28.53.2:9153/metrics # desde el servidor de monitoreo
   ```

6. Anuncia `172.28.53.2` como DNS en la configuración DHCP de las redes que quieras observar y renueva los leases. Si entregas un segundo DNS, también debe aplicar la misma política o algunos clientes podrán saltarse el bloqueo. Si los clientes consultan al DNS del router y el router reenvía las consultas, CoreDNS verá la IP del router, no las de los clientes. DNS cifrado de los dispositivos, VPN, otros resolvers y cachés locales pueden dejar consultas fuera del registro. Revisa también qué DNS anuncias por IPv6 si lo usas.

## Health check del contenedor DNS

El `Corefile` de fábrica declara `health :8080`. Si montas uno propio, añade esa directiva una sola vez, por ejemplo dentro de `.:53`. La imagen incluye `/coredns healthcheck`, que consulta `http://127.0.0.1:8080/health` desde dentro del contenedor y devuelve código `0` solamente si obtiene HTTP 200 con `OK`. Si elegiste otro puerto, indícalo como argumento: `/coredns healthcheck 8081`.

En RouterOS con soporte de [health checks de contenedor](https://manual.mikrotik.com/docs/containers/#healthcheck), configura la sonda solo en el contenedor DNS, sin cambiar su `cmd` de arranque. RouterOS usa `/bin/sh` para ejecutar `healthcheck-cmd`; la imagen incluye como shell el binario estático de la [imagen oficial BusyBox musl](https://hub.docker.com/_/busybox) ([fuente de BusyBox 1.37.0](https://busybox.net/downloads/busybox-1.37.0.tar.bz2)). Si aparece `execvp: '/bin/sh': No such file or directory`, recrea el contenedor con una imagen que incluya este cambio. Sustituye `coredns` por el nombre de tu contenedor:

```routeros
/container/set coredns healthcheck-cmd="/coredns healthcheck" healthcheck-interval=00:00:30 healthcheck-timeout=00:00:05 healthcheck-retries=3
/container/print proplist=name,healthcheck-status
```

No hace falta exponer `8080` fuera del contenedor para esta prueba. La sonda indica si el proceso está vivo; monitoriza una consulta DNS adicional si también quieres detectar fallos del upstream. El contenedor `admin` no debe usar esta sonda.

## Conectar con un stack existente

No se instala ningún servicio adicional. Define las variables con `/container/envs/add list=COREDNS key=... value=...` y asigna `envlists=COREDNS` al contenedor. En Docker puedes copiar [`.env.example`](.env.example) y pasarlo con `--env-file archivo.env` (`CLAVE=valor` por línea). Reinicia CoreDNS para aplicar cambios.

| Variable | Valor de fábrica | Uso |
| --- | --- | --- |
| `ZIPKIN_ENDPOINT` | `http://127.0.0.1:9411/api/v2/spans` | URL completa del receptor **Zipkin v2** que ya tienes. No es un endpoint OTLP. |
| `TRACE_EVERY` | `100` | Exporta una de cada N consultas; `1` exporta todas y `0` desactiva el muestreo. |
| `TRACE_SERVICE` | `coredns-mikrotik` | Nombre del servicio que verás en las trazas. |
| `PROMETHEUS_LISTEN` | `:9153` | Dirección local que escucha en CoreDNS. No es la URL de tu Prometheus. |
| `DNS_AUDIT_LOG` | `stdout` | `stdout`, `off`, ruta absoluta (`/var/log/coredns/queries.jsonl`), `syslog://host:port` (UDP RFC3164) o URL HTTP/HTTPS (`http://.../insert/jsonline` para VictoriaLogs). |
| `DNS_ALLOW_FILE` | `/etc/coredns/allow.txt` | Excepciones que tienen prioridad. |
| `DNS_BLOCKLIST` | `/etc/coredns/block.txt` | Lista de bloqueos manuales. |
| `DNS_POLICY_ENABLED_FILE` | `/etc/coredns/enabled.txt` | Interruptor `true`/`false` del bloqueo. |
| `DNS_POLICY_RELOAD` | `5s` | Intervalo para el interruptor y las listas locales. |
| `HAGEZI_SOURCE` | URL HTTPS de Multi LIGHT | HTTPS, ruta absoluta a una lista local, u `off`. |
| `HAGEZI_CACHE` | `off` | Ruta absoluta opcional para guardar y recuperar el índice binario. |
| `HAGEZI_BOOTSTRAP_DNS` | `1.1.1.1:53` | Resolver para descargar HaGeZi; acepta `IP:puerto` o `system`. |
| `HAGEZI_RELOAD` | `8h` | Intervalo de actualización por HTTPS cuando no hay horario diario. |
| `HAGEZI_AT` | `off` | Hora fija diaria `HH:MM` para descargar por HTTPS, u `off` para usar el intervalo. |
| `HAGEZI_TIMEZONE` | `UTC` | Zona horaria IANA para la descarga diaria, por ejemplo `America/Bogota`. |
| `WARNLIST_FILE` | `/etc/coredns/warnlist.txt` | Ruta de la lista de alertas (`warnlist`) dentro del contenedor. |

Si prefieres pasar un **archivo de configuración**, monta tu `Corefile` como se indica arriba. Puedes sustituir los `{$NOMBRE}` por valores literales, por ejemplo `prometheus :9153` o `log /var/log/coredns/queries.jsonl` dentro del bloque `dnsaudit`. La configuración por archivo y por variables funciona con la misma imagen.

### Alertas con `warnlist`

La imagen incluye el plugin de [Giant Swarm](https://coredns.io/explugins/warnlist/) v0.3.25, activado en el `Corefile`. Edita [`warnlist.txt`](warnlist.txt) (un dominio por línea; incluye sus subdominios) y reinicia CoreDNS para cargarlo. La lista trae `example.org` para probar con `dig @172.28.53.2 example.org A +tcp`.

El plugin **no bloquea**: si hay una coincidencia, emite una advertencia por stdout y aumenta `coredns_warnlist_warnlist_hits_total{server,requestor,domain}`. Esos avisos salen por stdout incluso si `DNS_AUDIT_LOG` apunta a un archivo, porque esa variable solo controla los logs JSON de `dnsaudit`. Los bloqueos siguen dependiendo de la política de `dnsaudit` (HaGeZi y las listas manuales). `warnlist` corre antes del bloqueo y de la caché, así que puede alertar aunque un dominio esté también en la lista de bloqueo o su respuesta esté en caché. Mantén la lista acotada y vigila la cardinalidad de `requestor` y `domain` en Prometheus.

### Métricas y trazas

Añade un scrape a tu Prometheus existente (CoreDNS expone `/metrics`, no hace push):

```yaml
scrape_configs:
  - job_name: coredns-mikrotik
    static_configs:
      - targets: ['172.28.53.2:9153']
```

Consultas PromQL de ejemplo:

```promql
sum(rate(coredns_dns_requests_total{job="coredns-mikrotik"}[5m]))
sum(increase(coredns_dnsaudit_blocked_queries_total{job="coredns-mikrotik"}[1h]))
```

La segunda consulta estima todos los bloqueos de `dnsaudit` en la última hora. `coredns_dnsaudit_policy_matches_total{source}` separa las excepciones (`allow`) de los bloqueos (`manual`, `hagezi`). `coredns_dnsaudit_policy_enabled` muestra el interruptor; `coredns_dnsaudit_rules{source}`, `coredns_dnsaudit_reloads_total{source,result}` y `coredns_dnsaudit_last_reload_success_timestamp_seconds{source}` permiten verificar la carga. Estas métricas no etiquetan por dominio ni IP; las alertas del plugin separado `warnlist` sí. Los logs de `dnsaudit` incluyen `policy_enabled`, `policy_source` y `rule` cuando hay coincidencia. Las trazas muestreadas también llevan el estado y la fuente.

Busca el servicio `coredns-mikrotik` en tu backend de trazas; si la consulta se muestreó, su log contiene `trace_id`. Para probar el envío usa temporalmente `TRACE_EVERY=1`. Las trazas también pueden contener la IP y el nombre consultado.

### Logs JSON

Cada línea incluye `qname`, `client_ip`, `decision`, `rule`, `rcode`, `qtype` y `duration_us`. Elige la salida que ya ingiere tu colector:

- **Directo desde CoreDNS por Syslog UDP:** usa `log syslog://10.0.0.10:1514` dentro de `dnsaudit` (o `DNS_AUDIT_LOG=syslog://10.0.0.10:1514`). Envía cada evento JSON en formato RFC3164 de forma asíncrona (cola acotada en memoria para no bloquear consultas DNS) sin pasar por el log de RouterOS. Puedes dejar `logging=no` en el contenedor.
- **Directo desde CoreDNS a VictoriaLogs HTTP:** usa `log http://10.0.0.10:9428/insert/jsonline` (o `https://...`). Envía lotes JSON lines asíncronos con las cabeceras `VL-Time-Field: ts`, `VL-Msg-Field: qname` y `VL-Stream-Fields: event,policy_source` (si no las sobrescribes en la query string). Las pérdidas por cola llena y errores de envío se exponen en `coredns_dnsaudit_log_dropped_total` y `coredns_dnsaudit_log_errors_total`.
- **Archivo:** usa `DNS_AUDIT_LOG=/var/log/coredns/queries.jsonl` y monta un directorio escribible en `/var/log/coredns`. CoreDNS añade eventos al archivo. Tu colector tiene que poder leer ese volumen: guardar el archivo en MikroTik no lo hace visible en un pod remoto. Configura rotación y retención externas; si renombras el archivo, reinicia CoreDNS para que abra el nuevo.
- **Stdout:** deja `DNS_AUDIT_LOG=stdout` y `logging=yes`. Si tu colector existente acepta syslog, RouterOS puede reenviar el topic `container`. Ejemplo con la dirección de documentación `192.0.2.20:1514/udp` (sustitúyela por la de tu receptor):

```routeros
/system/logging/action/add name=dns-remote target=remote remote=192.0.2.20 remote-port=1514 remote-protocol=udp remote-log-format=syslog syslog-time-format=bsd-syslog
/system/logging/add topics=container action=dns-remote
```

En el colector configura un receptor syslog RFC3164 y conserva el mensaje JSON; si llega con un prefijo, retíralo. No indexes `qname`, `client_ip` ni `trace_id` como etiquetas de ingestión. Usa una red de monitoreo de confianza y limita el acceso y la retención: IPs y consultas DNS son datos sensibles, y este ejemplo de syslog usa UDP sin cifrar.

### Rankings en Grafana/Loki

Si usas Loki con la etiqueta `job="mikrotik-coredns"`, ejecuta estas consultas LogQL de tipo **Instant** en paneles de tabla (`$__range` es el rango seleccionado en Grafana):

```logql
# Dominios bloqueados. Para ver reglas, cambia qname por rule en ambos sitios.
topk(10, sum by (qname) (count_over_time({job="mikrotik-coredns"} |= `"event":"dns_query"` | json qname="qname", decision="decision" | __error__="" | decision="blocked" [$__range])))

# Dominios permitidos más consultados con respuesta NOERROR.
topk(10, sum by (qname) (count_over_time({job="mikrotik-coredns"} |= `"event":"dns_query"` | json qname="qname", decision="decision", rcode="rcode" | __error__="" | decision="passed" | rcode="NOERROR" [$__range])))

# Clientes que más consultan, incluyendo bloqueos.
topk(10, sum by (client_ip) (count_over_time({job="mikrotik-coredns"} |= `"event":"dns_query"` | json client_ip="client_ip" | __error__="" | client_ip!="" [$__range])))
```

Los rankings cuentan **consultas DNS**, no visitas a páginas: una app puede consultar en segundo plano y un cliente puede reutilizar resultados de su caché.

## Migrar un Corefile de la imagen oficial

Esta compilación incluye `log`, `template` y `hosts` además de los plugins de la configuración por defecto. [`examples/Corefile.lab`](examples/Corefile.lab) conserva la zona local con `template`, el archivo `hosts`, el reenvío por DNS-over-TLS y Prometheus, y agrega `/health` en el puerto 8080. Para usarlo, móntalo como `/etc/coredns/Corefile` junto a tu propio `/etc/coredns/blocklist.hosts` (formato `IP nombre`). Habilita la salida TCP 853 desde el contenedor hacia los resolvers DoT.

Un Corefile personalizado sustituye la configuración de fábrica. No activa `dnsaudit`, HaGeZi, `warnlist` ni `trace` por el solo hecho de que estén compilados. Para usarlos, copia sus directivas desde el [`Corefile`](Corefile) de fábrica al bloque `.:53` y monta los archivos de política que necesites. Si activas `log` y `dnsaudit` en el mismo bloque recibirás ambos logs.

## Panel HTTPS opcional

El editor está escrito en Go: usa el mismo binario de CoreDNS y sirve HTML sin JavaScript, base de datos ni runtime adicional. PHP necesitaría un intérprete y un servidor o PHP-FPM; Ruby necesitaría el intérprete y un servidor web. Ambos son viables, pero no aportan una ventaja para este panel pequeño en ARM.

Arranca **un segundo contenedor** con la misma imagen, comando `admin` y una interfaz/IP de administración distinta. No hay panel escuchando en el proceso DNS normal. Monta el mismo directorio de configuración en ambos contenedores; debe ser escribible para el panel. El editor modifica `allow.txt`, `block.txt` y `enabled.txt`, valida las listas y guarda con reemplazo atómico. CoreDNS aplica los cambios al siguiente ciclo de recarga. No edita `Corefile`, certificados ni el horario HaGeZi. Los archivos del editor están limitados a 512 KiB cada uno; la lista remota se gestiona por separado.

Variables comunes del contenedor del panel:

| Variable | Ejemplo o valor por defecto |
| --- | --- |
| `ADMIN_ORIGIN` | `https://dns-admin.example.test:8443` (URL que usa el navegador, sin barra final ni subruta) |
| `ADMIN_LISTEN` | `:8443` |
| `ADMIN_TRANSPORT` | `tls` por defecto; `proxy-http` para un proxy con token, o `routeros-http` para `/ip/reverse-proxy` de MikroTik. |
| `ADMIN_DIR` | `/etc/coredns` (debe contener los tres archivos) |
| `ADMIN_TLS_CERT` | `/run/admin/tls.crt` (requerido en modo `tls`) |
| `ADMIN_TLS_KEY` | `/run/admin/tls.key` (requerido en modo `tls`) |

**Contraseña:** genera un archivo con `htpasswd -nB -C 12 admin > admin.htpasswd` fuera del repositorio. Monta el archivo como secreto del panel. Usa `ADMIN_AUTH=password` y `ADMIN_PASSWORD_FILE=/run/admin/admin.htpasswd`. El navegador solicita las credenciales mediante HTTP Basic sobre HTTPS. Usa una contraseña larga y única. Restringe `8443/tcp` a tu VLAN de administración.

**OIDC:** usa `ADMIN_AUTH=oidc-proxy`. El proxy realiza OIDC y **debe autorizar al grupo de administradores en todas las rutas**. Con `ADMIN_TRANSPORT=tls` el proxy debe conectar al panel con un certificado cliente emitido por una **CA dedicada solo al proxy** (`ADMIN_PROXY_CLIENT_CA=/run/admin/proxy-ca.crt`). El panel no confía en cabeceras `X-Forwarded-User`. Si no tienes un proxy OIDC, usa el modo contraseña.

### Certificados gestionados por tu reverse proxy

Con `ADMIN_TRANSPORT=proxy-http` **no configures `ADMIN_TLS_CERT` ni `ADMIN_TLS_KEY`**. El navegador sigue usando HTTPS, pero el proxy se conecta al panel por HTTP en una red de administración aislada o un túnel privado. Define:

```dotenv
ADMIN_TRANSPORT=proxy-http
ADMIN_ORIGIN=https://dns-admin.example.test
ADMIN_TRUSTED_PROXY_IP=192.0.2.20
ADMIN_PROXY_TOKEN_FILE=/run/admin/proxy.token
```

`ADMIN_TRUSTED_PROXY_IP` es la IP de origen de la conexión al backend (la que ve el MikroTik después de NAT, si hay NAT). Genera el secreto con `openssl rand -hex 32` y monta el archivo `proxy.token` solo en el panel; configura el mismo valor en el proxy. El proxy debe preservar `Host`, **sobrescribir** `X-Forwarded-Proto` con `https` y sobrescribir `X-CoreDNS-Admin-Proxy-Token` con el secreto. No reenvíes cabeceras de ese nombre aportadas por el cliente. Por ejemplo, dentro del `location /` de un servidor HTTPS en Nginx:

```nginx
proxy_set_header Host $http_host;
proxy_set_header X-Forwarded-Proto https;
proxy_set_header X-CoreDNS-Admin-Proxy-Token "REEMPLAZAR_POR_EL_SECRETO";
proxy_pass http://172.28.53.3:8443;
```

Con `ADMIN_AUTH=password`, el panel sigue solicitando contraseña. Con `ADMIN_AUTH=oidc-proxy`, protege **todo** el `location /` con el control de acceso del proxy antes de reenviar. El secreto no cifra el tramo HTTP. Restringe el puerto del backend a la IP del proxy y usa TLS mutuo si no puedes confiar en el tramo de red.

### Reverse proxy nativo de RouterOS

Para [`/ip/reverse-proxy`](https://manual.mikrotik.com/docs/network-management/proxy/reverse-proxy/), usa `routeros-http`; este proxy conserva `Host`, pero no necesita agregar un token personalizado. Este modo **exige contraseña** y no permite delegar la autenticación a OIDC. No requiere `ADMIN_PROXY_TOKEN_FILE`, `ADMIN_TLS_CERT` ni `ADMIN_TLS_KEY` dentro del contenedor. Ejemplo de variables:

```dotenv
ADMIN_TRANSPORT=routeros-http
ADMIN_AUTH=password
ADMIN_ORIGIN=https://dns-admin.example.test
ADMIN_TRUSTED_PROXY_IP=172.28.53.1
ADMIN_PASSWORD_FILE=/run/admin/admin.htpasswd
```

En el ejemplo, `172.28.53.1` es la IP del router hacia la red del panel, `172.28.53.3` es el panel, y `dns-admin` es el certificado importado en RouterOS. Usa tu dominio, tus IPs y el nombre real de tu certificado:

```routeros
/ip/reverse-proxy/add sni=dns-admin.example.test ip-address=172.28.53.3 port=8443 certificate=dns-admin
```

Abre la URL HTTPS del router, no `http://172.28.53.3:8443`. Restringe el backend HTTP al router en una subred de administración aislada, sin NAT que haga parecer a otros clientes originados en el router. Restringe también la URL HTTPS a tu red de administración o VPN: el tramo router–panel no está cifrado.

En RouterOS, configura los valores en una lista `envlists=COREDNS_ADMIN` y monta también un directorio separado para los secretos (`mountlists=COREDNS_CONFIG,COREDNS_ADMIN_TLS`). Ejemplo, si ya están creadas esa lista y `veth-coredns-admin`:

```routeros
/container/add name=coredns-admin remote-image=giovannybm/coredns-gio:arm64 interface=veth-coredns-admin root-dir=disk1/coredns-admin cmd=admin mountlists=COREDNS_CONFIG,COREDNS_ADMIN_TLS envlists=COREDNS_ADMIN logging=yes
```

La imagen usada debe incluir el subcomando `admin`; el ejemplo de GHCR aplica después de publicar esa compilación. No guardes claves, hashes ni listas privadas dentro de la imagen.

## Desarrollo

```sh
go test ./...
go run . -plugins
```

[`main.go`](main.go) selecciona los plugins incluidos en el binario y fija el orden de ejecución. [`dnsaudit/`](dnsaudit/) contiene el plugin local y las pruebas.
