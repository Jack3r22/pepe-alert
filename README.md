# Pulso IT · Estado de servicios y alertas de seguridad

**Pulso IT** es un panel estático para técnicos de sistemas de pymes en España: **alertas de seguridad críticas** (INCIBE, CISA KEV) y **estado de servicios** (proveedores cloud, sedes de la Administración y accesos de uso diario) en una sola pantalla, en modo oscuro y pensada para leerse de un vistazo.

- **Coste 0 €**: GitHub Actions + Cloudflare Pages (o GitHub Pages), ambos en su plan gratuito.
- **Sin base de datos ni servidor**: un script de Python genera `public/data.json` y la web lo lee.
- **Cero mantenimiento**: si una fuente cambia o se cae, el panel lo marca en rojo y el resto sigue funcionando.

```text
 GitHub Actions (cada 30 min)                      Hosting estático
┌───────────────────────────────┐   commit   ┌──────────────────────────┐
│ scripts/update_data.py        │──────────▶ │ public/index.html        │
│  · RSS INCIBE / CCN-CERT      │  (solo si  │ public/app.js            │──▶ navegador
│  · CISA KEV (JSON)            │   cambia   │ public/data.json         │    (se actualiza tras cada comprobación)
│  · Statuspage, Google, Azure… │   algo)    └──────────────────────────┘
│  · Comprobaciones HTTP        │
└───────────────────────────────┘
```

## Estructura

```text
/
├── .github/workflows/update.yml   # cron cada 30 min + commit + despliegue opcional
├── scripts/
│   ├── update_data.py             # motor de datos (configuración al principio del fichero)
│   └── requirements.txt           # única dependencia: requests
├── public/
│   ├── index.html                 # panel (Tailwind por CDN)
│   ├── app.js                     # lógica del panel, sin dependencias
│   ├── _headers                   # cabeceras de seguridad y caché (Cloudflare Pages)
│   └── data.json                  # datos (inicialmente de EJEMPLO)
└── README.md
```

## Qué vigila

Todas las fuentes se comprobaron desde los runners de GitHub Actions (noviembre de 2026).

### Estado de proveedores

Cada tarjeta muestra indicadores de los componentes que importan (por ejemplo DNS, CDN o WAF en Cloudflare). La tarjeta solo cambia de color por esos componentes: una caída del blog, la tienda o el panel comercial del proveedor no cuenta.

| Grupo | Proveedor | Qué se vigila |
|---|---|---|
| Microsoft 365 y Google | Microsoft 365 (aviso público) | Canal público de status.cloud.microsoft para incidencias generalizadas |
| | Microsoft 365 (tu tenant, opcional) | Exchange Online, Teams, SharePoint, OneDrive, Entra ID y Defender for Endpoint vía Graph |
| | Google Workspace | Gmail, Drive, Admin Console, Classroom, Meet, Calendar y Sign In |
| Nube pública (UE) | AWS | España (eu-south-2), Irlanda (eu-west-1), Frankfurt (eu-central-1) y servicios globales |
| | Microsoft Azure | Spain Central, West Europe, North Europe, Germany West Central y global |
| | Google Cloud | Madrid (europe-southwest1), Frankfurt, Bélgica y multirregión UE |
| VPS, hosting y servidores | IONOS | Hosting web, VPS y Cloud Server, dedicados, correo, DNS/SSL, panel y Microsoft 365 de IONOS |
| | Arsys | Estado global e incidencias |
| | OVHcloud | Hosting web, correo, DNS, dominios, VPS, dedicados y backbone |
| | IONOS Cloud (IaaS) | Logroño, Frankfurt y API/panel |
| | UpCloud | Madrid (servidores, red, almacenamiento, BBDD y Kubernetes) y Frankfurt |
| | Akamai Cloud (Linode) | Madrid (cómputo, almacenamiento, LKE) y Frankfurt |
| | Hostinger | Hosting compartido y Cloud en centros de datos de la UE, VPS, correo y hPanel |
| | Scaleway | Instancias, París, Ámsterdam, Dedibox y Web Hosting |
| | Sered | CPD de Aire Networks en Madrid y Talavera, y área de clientes |
| | Factoría Digital | Monitores de su página Uptime Kuma (nodos de hosting, correo…) |
| | Raiola Networks, Hetzner, Contabo, Nominalia | Incidencias abiertas en su feed RSS/Atom |
| | cPanel | Verificación de licencias, actualizaciones y Manage2 |
| CDN y DNS | Cloudflare | DNS, CDN, WAF, Zero Trust, Tunnels y nodos de Madrid y Barcelona |
| Perímetro y seguridad | FortiCloud, Palo Alto (cloud), WatchGuard Cloud (EMEA), Cisco Meraki (Europa), Ubiquiti (UniFi), ESET, Bitdefender GravityZone, SentinelOne | Servicios cloud de gestión, actualizaciones y consolas, en regiones europeas cuando el proveedor las separa |
| Acceso remoto y RMM | TeamViewer, AnyDesk, NinjaOne | Conexiones, consolas e instancia UE |
| Colaboración | GitHub, Atlassian, Zoom, Dropbox, DigitalOcean, Docker Hub, Slack | Estado global |

### Comprobaciones HTTP

| Grupo | Servicios |
|---|---|
| Administración | AEAT (sede y servidor de SII / VERI\*FACTU), Seguridad Social, SEPE, Cl@ve, FNMT (sede y OCSP de validación de certificados), DEHú, FACe, BOE, DGT |
| Pagos | Redsys (TPV virtual) |
| Accesos cloud | Login de Microsoft, Outlook Web, Teams, portal de Microsoft 365, login de Google |
| Hosting | IONOS (área de cliente), Dinahosting (panel), OVHcloud (Manager), Arsys (web), Acens (web) |

Una comprobación HTTP indica que el servidor responde, no que el trámite funcione de principio a fin. En SII / VERI\*FACTU, por ejemplo, el servidor exige certificado de cliente, así que el panel solo verifica que atiende peticiones.

### Alertas de seguridad

| Fuente | Qué aporta |
|---|---|
| INCIBE-CERT e INCIBE empresas | Avisos técnicos y avisos para empresas (phishing, fraudes) |
| CISA KEV | Vulnerabilidades explotadas activamente (últimos 30 días) |
| PSIRT de Fortinet, Palo Alto, Cisco y Sophos | Avisos del fabricante, solo de severidad alta o crítica |

Cada alerta se clasifica por severidad (leyendo la "Importancia" de INCIBE, la severidad que publica el fabricante, la puntuación CVSS o palabras clave) y se etiqueta si menciona productos habituales en pymes: firewalls y VPN (Fortinet, Sophos, WatchGuard, Palo Alto, SonicWall, pfSense, OPNsense, WireGuard), red y Wi-Fi (MikroTik, Ubiquiti, Meraki, Aruba, TP-Link Omada), antivirus y EDR (CrowdStrike, SentinelOne, Bitdefender, ESET, Defender, Kaspersky), virtualización y sistemas (VMware, Proxmox, Windows Server, Red Hat, Ubuntu, Debian), copias (Veeam, Synology, QNAP), acceso remoto (AnyDesk, TeamViewer, RustDesk, ScreenConnect, NinjaOne), hosting (Plesk, cPanel), etc. El filtro **"Solo relevantes para pyme"** usa esas etiquetas. Las entradas de CISA KEV salen como **críticas** solo si afectan a uno de esos productos o se usan en campañas de ransomware; el resto aparece como **altas**.

### Lo que no se puede vigilar (y por qué)

| Servicio | Motivo | Cómo queda cubierto |
|---|---|---|
| CrowdStrike, Kaspersky, SonicWall, Aruba, TP-Link Omada, ScreenConnect, RustDesk | No publican página de estado con API pública | Sus vulnerabilidades llegan por INCIBE, KEV y las etiquetas |
| Sophos Central | Su página de estado bloquea peticiones automáticas | Avisos de seguridad de Sophos (PSIRT) |
| SonicWall, Synology, QNAP, MikroTik, WatchGuard, Ubiquiti (avisos) | No tienen feed RSS de avisos utilizable | INCIBE y KEV |
| Clouding.io | Su página de estado no responde a las IPs de GitHub Actions | Probar desde un VPS en España |
| Vultr, Kamatera | Su página de estado tiene un desafío anti-bots de Cloudflare | No cubiertos |
| Gigas | El certificado TLS de su página de estado no valida | No cubierto (no se desactiva la verificación TLS) |
| cdmon, Oracle Cloud | Página de estado sin API ni RSS | No cubiertos |
| Dinahosting, Stackscale, Webempresa, Hostinet, DonDominio, Loading, Hostalia, Neodigit, Axarnet, Acens, Plesk | No publican página de estado | Comprobación HTTP del panel o la web de algunos; Plesk solo por CVE |
| Sistema RED / SILTRA | No responde a IPs de fuera de España | Solo con un runner propio en España (`EXTRA_CHECKS`) |
| Red SARA | Red interna entre administraciones, sin endpoint público | DEHú y Cl@ve dependen de ella |
| Bizum, Movistar/Telefónica Empresas, Vodafone, MasOrange | Sin estado público ni endpoint que indique si el servicio funciona | No cubiertos |
| CCN-CERT | Bloquea con 403 las IPs de GitHub Actions | Desactivado; se puede activar con un runner en España |

## Uso del panel

### Mi Stack

Cada técnico elige con **Mi Stack** (botón de la cabecera o tecla `S`) los proveedores, las comprobaciones HTTP y los fabricantes que usa. Con el stack activo, todo se calcula solo sobre lo que ha elegido: estado global, KPI, alertas, historial y avisos de escritorio. Si una parte se deja vacía (por ejemplo, ningún fabricante), esa parte no se filtra.

El stack se guarda en el navegador (`localStorage`) y en la URL, así que basta con copiar el enlace para compartirlo con el equipo:

```text
https://TU_USUARIO.github.io/pepe-alert/?servicios=cloudflare,m365-public,aeat,outlook&cve=Fortinet,Veeam,Microsoft
```

`servicios` lleva los identificadores de proveedores y comprobaciones (los `id` de `update_data.py`) y `cve` lleva las etiquetas de fabricante. Quien abra el enlace verá ese stack, y se le guardará en su navegador.

### Avisos para el equipo

- **Servicio caído**: botón **Copiar aviso** en la tarjeta o en la comprobación HTTP. Genera un texto con el estado, desde cuándo, los componentes afectados y el enlace al estado oficial.
- **CVE**: botones **Copiar** y **Compartir** en cada alerta. El texto incluye el enlace `#alerta=…`, que abre el panel con esa alerta resaltada aunque los filtros de quien lo reciba la oculten. En el móvil, **Compartir** abre el menú del sistema (WhatsApp, Teams…).
- Las alertas publicadas en las últimas 24 h llevan la insignia **Nuevo · 24 h**, y se pueden filtrar con **Solo últimas 24 h**.

### Historial de caídas (7 días)

El script guarda en `data.json` cuándo cada servicio deja de estar operativo y cuándo se recupera, sin base de datos. En el panel hay:

- Una tira por servicio con sus incidencias hora a hora durante la última semana.
- El campo **"¿Qué estaba caído el…?"**: pones la fecha y hora en que un usuario dice que no pudo entrar, y el panel te dice qué servicios tenían incidencias en ese momento.
- Un botón **Copiar** en cada evento, para pegarlo como justificación en el ticket.

La comprobación es cada 30 minutos, así que las horas de inicio y fin son aproximadas (±30 min).

### Avisos de escritorio

Se activan con el icono de la campana. Avisan de caídas, servicios degradados, recuperaciones y CVE críticos nuevos de tu stack mientras el panel esté abierto en alguna pestaña, aunque sea en segundo plano. Como los datos se generan cada 30 min, un aviso puede llegar con ese retraso. No funcionan con el navegador cerrado.

---

## Despliegue paso a paso

### Paso 0 · Frecuencia y minutos de GitHub Actions

El cron viene configurado **cada 30 minutos** (unas 1.440 ejecuciones al mes). Cada ejecución se factura como mínimo 1 minuto, así que en un repo **privado** del plan gratuito (2.000 min/mes) cabe con margen. En un repo **público** los minutos son ilimitados y puedes subirlo a cada 15 min (`7,22,37,52 * * * *`); en privado eso serían unos 2.880 min/mes y te pasarías.

> Ten en cuenta que `data.json` es público: no metas URLs internas en las comprobaciones si no quieres que se vean.

### Paso 1 · Subir el proyecto a GitHub

1. Crea un repositorio vacío en GitHub (p. ej. `pulso-it`), **público**.
2. Sube el código:

   ```bash
   git remote add origin https://github.com/TU_USUARIO/pulso-it.git
   ```

   ```bash
   git push -u origin main
   ```

3. Da permiso de escritura al workflow: **Settings → Actions → General → Workflow permissions → Read and write permissions → Save**.
4. Lánzalo a mano la primera vez: **Actions → "Actualizar datos del panel" → Run workflow**. Al terminar verás un commit `datos: actualización automática …` y los datos de ejemplo quedarán sustituidos por datos reales.

### Paso 2 · Publicar la web (elige una opción)

#### Opción A · Cloudflare Pages con Direct Upload desde Actions (recomendada)

El propio workflow genera la web (`scripts/build_site.py`) y la sube a Cloudflare **solo cuando `data.json` cambia** (o cuando cambias el código). La primera vez crea el proyecto él solo.

Por qué la recomiendo: Cloudflare Pages conectado a Git hace un *build* en cada push, y el plan gratuito tiene **500 builds al mes**. Con alertas nuevas y cambios de estado puedes pasar de 15–25 commits al día, y llegarías al límite. Los despliegues por Direct Upload no pasan por el sistema de builds de Cloudflare. Aun así, revisa la [página de límites de Pages](https://developers.cloudflare.com/pages/platform/limits/) por si cambian las condiciones.

1. Crea un API token: **My Profile → API Tokens → Create Token → Custom token** con el permiso **Account · Cloudflare Pages · Edit** (solo ese).
2. Copia tu **Account ID** (aparece en la portada del dashboard, columna derecha, o en **Workers & Pages**).
3. En GitHub, **Settings → Secrets and variables → Actions**:
   - *Secrets*: `CLOUDFLARE_API_TOKEN` y `CLOUDFLARE_ACCOUNT_ID`.
   - *Variables*: `CF_PAGES_PROJECT` = `pulso-it` y `SITE_URL` = la URL final con barra al final (p. ej. `https://pulsoit.tudominio.com/`).
4. **Actions → "Actualizar datos del panel" → Run workflow**. La web queda en `https://pulso-it.pages.dev`.

Con `CF_PAGES_PROJECT` definida, el job de GitHub Pages deja de ejecutarse. Si lo tenías activo, desactívalo en **Settings → Pages** para no tener la web publicada en dos sitios.

**Dominio propio** (por ejemplo, un subdominio de un dominio que ya tengas en Cloudflare):

1. **Workers & Pages → pulso-it → Custom domains → Set up a custom domain** y escribe el subdominio. Si el dominio está en Cloudflare, el registro DNS (CNAME a `pulso-it.pages.dev`) se crea solo. Si no, créalo tú en tu proveedor de DNS.
2. Espera a que el certificado aparezca como **Active** (unos minutos).
3. Comprueba que `SITE_URL` coincide exactamente con ese subdominio y relanza el workflow, para que `canonical`, `sitemap.xml` y Open Graph lo usen.

La copia en `*.pages.dev` sigue funcionando, pero `public/_headers` le añade `X-Robots-Tag: noindex` para que Google solo indexe tu dominio.

**Registro DNS en "solo DNS" (nube gris), no con proxy.** Con el proxy activado, el subdominio usa las IPs compartidas de tu zona de Cloudflare, y algunas operadoras españolas las bloquean durante los partidos de LaLiga. En "solo DNS", el CNAME apunta directamente a las IPs de `pages.dev`, y Pages sirve el dominio con su propio certificado. A cambio, ese subdominio no pasa por los ajustes de la zona (Bot Fight Mode, analítica automática, rutas de Workers): la API de suscripciones se llama por la URL `workers.dev` del Worker, con CORS limitado a tu dominio, y la analítica se activa en el propio proyecto (**Workers & Pages → pulso-it → Metrics → Web Analytics**).

**Indexar en Google:**

1. En [Search Console](https://search.google.com/search-console) añade una propiedad de tipo **Dominio** con tu dominio raíz. Cubre todos los subdominios y se verifica con un registro TXT. Si el dominio está en Cloudflare, Search Console ofrece verificarlo automáticamente.
2. En **Sitemaps** envía `https://TU_SUBDOMINIO/sitemap.xml`.
3. En **Inspección de URLs** pega la portada y pulsa **Solicitar indexación**. Haz lo mismo con dos o tres páginas de `estado/` (por ejemplo, Microsoft 365 o IONOS).
4. La primera indexación suele tardar entre unos días y un par de semanas. El informe **Rendimiento** de Search Console te dirá por qué búsquedas apareces.

**Ver las visitas:** en **Workers & Pages → pulso-it → Metrics → Web Analytics** pulsa **Enable**. Cloudflare inyecta el script automáticamente en cada despliegue, sin cookies, y no hace falta la variable `CF_ANALYTICS_TOKEN`.

#### Opción B · Cloudflare Pages conectado a Git (la más sencilla)

1. **Workers & Pages → Create → Pages → Connect to Git** y elige el repositorio.
2. Configuración del build:
   - Framework preset: `None`
   - Build command: `python3 scripts/build_site.py --out dist`
   - Build output directory: `dist`
   - Variable de entorno `SITE_URL` con la URL del proyecto (p. ej. `https://pulso-it.pages.dev/`)
3. **Save and Deploy**. No definas la variable `CF_PAGES_PROJECT` en GitHub.

Vigila el contador de builds en **Pages → tu proyecto → Deployments**. Si te acercas a 500 al mes, pasa a la opción A o C.

#### Opción C · GitHub Pages (incluida en el workflow)

El workflow ya trae el job `deploy-pages`, que publica `public/` cada vez que cambian los datos o el código. Solo hay que activarlo una vez:

1. **Settings → Pages → Build and deployment → Source: GitHub Actions**.
2. **Actions → "Actualizar datos del panel" → Run workflow** para el primer despliegue.
3. La web queda en `https://TU_USUARIO.github.io/NOMBRE_DEL_REPO/`.

Requiere repositorio **público** en el plan gratuito de GitHub. GitHub Pages ignora `public/_headers`; la web añade `?t=…` a cada petición de `data.json`, así que la caché no es un problema. Si usas Cloudflare (opciones A o B), el job de Pages no molesta, aunque puedes borrarlo.

### Paso 3 · Dominio propio (opcional)

En Cloudflare Pages: **Custom domains → Set up a domain** (p. ej. `estado.tuempresa.es`). Si quieres que solo lo vea tu equipo, ponle delante **Cloudflare Access** (Zero Trust), que es gratuito hasta 50 usuarios.

---

## Cron fiable con un Worker de Cloudflare (recomendado)

El cron de GitHub Actions es de "mejor esfuerzo": con carga alta se retrasa o se descarta. En este proyecto se llegó a ejecutar solo cada 6-10 horas en lugar de cada 30 minutos. La solución gratuita es un **Cloudflare Worker con Cron Trigger** (`cron-worker/`) que lanza el workflow por la API de GitHub. El cron de GitHub se mantiene como respaldo.

1. **Token de GitHub:** **Settings (de tu cuenta) → Developer settings → Personal access tokens → Fine-grained tokens → Generate new token**.
   - *Repository access*: **Only select repositories** → este repositorio.
   - *Permissions → Repository permissions → Actions*: **Read and write**. Nada más.
   - Anota la caducidad: es lo único que habrá que renovar.
2. **Worker** (en el panel de Cloudflare): **Workers & Pages → Create → Worker → Hello World**, ponle de nombre `pulso-it-cron`, pulsa **Deploy** y luego **Edit code**. Pega el contenido de `cron-worker/worker.js` y vuelve a pulsar **Deploy**.
3. En el Worker: **Settings → Variables and Secrets**:
   - `GITHUB_REPO` (texto): `usuario/repositorio`.
   - `GITHUB_TOKEN` (**Secret**): el token del paso 1.
4. En el Worker: **Settings → Trigger Events → Add → Cron Triggers**, con la expresión `7,37 * * * *`.

Por consola es equivalente: `cd cron-worker && npx wrangler deploy && npx wrangler secret put GITHUB_TOKEN`.

Las ejecuciones lanzadas por el Worker solo despliegan la web si cambian los datos. La cabecera de la web muestra **"Comprobado: hace X min"** (consulta la última ejecución del workflow en la API pública de GitHub) y avisa si pasa más de hora y media sin comprobar o si la última ejecución falló.

## Avisos por correo

Cualquier visitante puede suscribirse desde la campana del panel: recibe por correo los cambios de **su Mi Stack** (caídas, recuperaciones y CVE críticos nuevos).

**Cómo funciona**
- El Worker (`cron-worker/worker.js`) atiende `pulsoit.galgo-node.win/api/*` y guarda las suscripciones en Cloudflare KV (`pulso-it-suscripciones`). **Los correos nunca se guardan en el repositorio**, que es público.
- Doble confirmación: el alta queda pendiente hasta que la persona pulsa el botón del correo de confirmación. Si no confirma, se borra a las 48 h.
- Los correos los envía GitHub Actions por SMTP con Google Workspace: `mail.yml` manda la confirmación y el workflow de actualización manda los avisos cuando cambian los datos. Ningún log muestra direcciones.
- Los enlaces de confirmar y de darse de baja llevan a `/suscripcion/`, que actúa con un botón. Así los escáneres de enlaces del correo no confirman ni dan de baja por su cuenta. Cada aviso lleva además la cabecera `List-Unsubscribe` para darse de baja con un clic desde Gmail u Outlook.
- Protección antiabuso: máximo 5 altas por IP y hora, 3 correos de confirmación por dirección y día, y un campo trampa para bots.
- Las llamadas de máquina (GitHub Actions y la baja con un clic) usan la URL `workers.dev` del Worker, porque el Bot Fight Mode de la zona bloquea los clientes automáticos.

**Configuración**

| Dónde | Nombre | Valor |
|---|---|---|
| GitHub · Secret | `SMTP_USER` | Cuenta de Google Workspace que envía, p. ej. `alertas@tudominio` |
| GitHub · Secret | `SMTP_PASSWORD` | Contraseña de aplicación de esa cuenta (requiere verificación en dos pasos) |
| GitHub · Secret | `PULSO_API_TOKEN` | Token aleatorio, p. ej. `openssl rand -hex 32` |
| Worker · Secret | `INTERNAL_TOKEN` | El mismo valor que `PULSO_API_TOKEN` |
| GitHub · Variable | `PRIVACY_OWNER` | Nombre del responsable del tratamiento |
| GitHub · Variable | `PRIVACY_CONTACT` | Correo de contacto para ejercer los derechos |
| GitHub · Variable | `SMTP_FROM` (opcional) | Remitente, p. ej. `Pulso IT <alertas@tudominio>` |

**El formulario no aparece hasta que existen `PRIVACY_OWNER` y `PRIVACY_CONTACT`**, porque la página `/privacidad/` los necesita. Revisa el texto de esa página (`privacy_page` en `scripts/build_site.py`) con tu asesor si lo necesitas: como titular de la web, el responsable del tratamiento eres tú.

Google Workspace permite unos 2.000 correos al día por cuenta. Si un día hay muchos más suscriptores, conviene pasar a un servicio de envío como Resend o Amazon SES.

## SEO, analítica y Search Console

### Qué hace el despliegue

El job de despliegue no publica `public/` tal cual, sino lo que genera `scripts/build_site.py` en `dist/`. No crea commits ni toca el repositorio:

- **Metadatos:** título y descripción pensados para búsqueda, `canonical`, Open Graph y Twitter Card (con `og-image.png` para las vistas previas en WhatsApp, Teams o LinkedIn) y datos estructurados JSON-LD (`WebSite`, `WebApplication` y `FAQPage`).
- **Una página por servicio** en `estado/<id>/`, tipo "¿Está caído IONOS?". Cada una lleva la respuesta, los componentes, las incidencias abiertas, el historial de 7 días y enlaces a servicios relacionados. Son las que pueden posicionar en búsquedas como "está caído Outlook" o "AEAT caída hoy".
- **En la portada,** un resumen estático de la última comprobación y el directorio de servicios, para que los buscadores lo lean sin ejecutar JavaScript.
- **CSS compilado:** Tailwind se compila a `styles.css` (~25 KB) en lugar de cargar el script del CDN (~300 KB). Mejora la carga y las Core Web Vitals.
- **`sitemap.xml`, `robots.txt` y `404.html`.**

La URL pública se toma de la variable `SITE_URL`. Si no existe, se usa `https://<usuario>.github.io/<repo>/`. Cuando tengas dominio propio, define `SITE_URL` con él.

Para probarlo en local:

```bash
python3 scripts/build_site.py --out dist --site-url http://localhost:8000/
```

```bash
python3 -m http.server 8000 -d dist
```

### Ver el tráfico

**Insights → Traffic** de GitHub solo muestra las visitas a la página del repositorio en github.com, no las de la web publicada. Para medir la web:

1. En Cloudflare: **Analytics & Logs → Web Analytics → Add a site**, con el dominio de la web (sirve aunque la web no esté alojada en Cloudflare). Copia el **token** del fragmento que te da.
2. En GitHub: **Settings → Secrets and variables → Actions → Variables → New variable**, con nombre `CF_ANALYTICS_TOKEN` y el token como valor.
3. Relanza el workflow. Cloudflare Web Analytics no usa cookies ni rastrea a los usuarios, así que no necesitas banner de consentimiento.

### Google Search Console

1. En [Search Console](https://search.google.com/search-console), añade la propiedad de tipo **Prefijo de URL** con la URL de la web y elige el método **Etiqueta HTML**.
2. Copia solo el valor de `content="…"` en una variable del repositorio llamada `GOOGLE_SITE_VERIFICATION` y relanza el workflow.
3. Pulsa **Verificar** y, en **Sitemaps**, envía `sitemap.xml`.

### Recomendaciones

- **Nombre del repositorio:** `pepe-alert` aparece en la URL de GitHub Pages. Si lo renombras a `pulso-it` (**Settings → General → Repository name**), la URL pasará a `https://<usuario>.github.io/pulso-it/`, que es más fácil de recordar y aporta la marca. GitHub redirige el repositorio antiguo, pero la URL de Pages cambia, así que conviene hacerlo antes de darla de alta en Search Console.
- **Dominio propio:** un dominio como `pulsoit.es` (o el que esté libre) es lo que más ayuda a la marca y al posicionamiento a medio plazo. Se configura en **Settings → Pages → Custom domain** (o en tu VPS) y después se pone en `SITE_URL`.

## Personalización

Todo lo configurable está al principio de `scripts/update_data.py`, en la sección `CONFIGURACIÓN`.

### Añadir comprobaciones propias sin tocar código

En GitHub, **Settings → Secrets and variables → Actions → Variables → New variable**, con nombre `EXTRA_CHECKS` y valor JSON:

```json
[
  {"name": "Web corporativa", "url": "https://www.tuempresa.es", "group": "Mi empresa"},
  {"name": "Portal VPN",      "url": "https://vpn.tuempresa.es", "group": "Mi empresa"}
]
```

Las peticiones salen de los servidores de GitHub (fuera de España y desde IPs de Azure). Si un servicio tiene geobloqueo o WAF, aparecerá como **Degradado · HTTP 403** en vez de "Caído", porque el servidor sí responde.

### Microsoft 365 Service Health de tu tenant (opcional)

Sin configurar nada, el panel muestra el aviso público de Microsoft, que solo se usa en incidencias generalizadas. Para ver **Exchange Online, Teams, SharePoint, OneDrive, Entra ID y Defender for Endpoint** por separado:

1. **Entra ID → App registrations → New registration** (single tenant).
2. **API permissions → Microsoft Graph → Application permissions → `ServiceHealth.Read.All`** y pulsa **Grant admin consent**.
3. **Certificates & secrets → New client secret** (anota su caducidad: es lo único que tendrás que renovar).
4. Crea en GitHub los *secrets* `M365_TENANT_ID`, `M365_CLIENT_ID` y `M365_CLIENT_SECRET`.

Aparecerá la tarjeta "Microsoft 365 (tu tenant)" con un indicador por servicio y los avisos sin resolver. Ten en cuenta que, como `data.json` se publica con la web, esos avisos (títulos e IDs tipo `EX123456`) serán visibles para quien tenga la URL. Si te preocupa, protege la web con Cloudflare Access.

### Otros ajustes

- **Fabricantes de interés**: diccionario `PYME_KEYWORDS`. Añade los que tengas en tu parque (p. ej. `r"\bstormshield\b": "Stormshield"`).
- **Fuentes RSS**: lista `SECURITY_FEEDS` (cualquier RSS 2.0, RSS 1.0 o Atom).
- **Otros formatos de página de estado**: las de Uptime Kuma se añaden a `UPTIME_KUMA_PAGES` (URL y *slug* de la página) y los feeds RSS/Atom de incidencias a `INCIDENT_FEEDS` (URL, horas que una entrada cuenta como activa y expresión que indica "resuelta").
- **Proveedores**: cualquier página de estado hecha con Atlassian Statuspage se añade a `STATUSPAGE_PROVIDERS` (si existe `https://…/api/v2/summary.json`, vale). Con `watch` eliges qué componentes cuentan: cada entrada es `[etiqueta, regex]` y la regex se compara con `Grupo > Componente` tal y como aparece en `summary.json`. Si un indicador sale como **"Sin datos"**, el proveedor ha renombrado ese componente y hay que ajustar la regex.
- **Bitdefender**: el panel vigila las instancias cloud 1 y 2. Si tu consola está en otra (RBX, SysEleven…), cambia la regex.
- **Regiones**: `AWS_REGIONS`, `AZURE_REGIONS` y `GCP_LOCATIONS`.
- **Productos de Google Workspace**: `GWS_PRODUCTS`.
- **Umbral de lentitud**: `SLOW_MS` (3000 ms por defecto).

---

## Cómo funciona (y por qué apenas hace commits)

- El script lee el `data.json` anterior para mantener el estado: por ejemplo, el "Caído desde hace 20 min" de cada comprobación.
- Calcula una huella SHA-256 de los datos **sin** la marca de tiempo ni las latencias. Solo reescribe el fichero si esa huella cambia, o como **latido** cada 6 h. Así el repo no acumula 96 commits diarios, y la web puede avisar si los datos llevan más de 7 h sin actualizarse ("Datos posiblemente obsoletos"), que suele significar que el workflow está fallando o desactivado.
- Si falla una fuente, sus alertas anteriores se conservan y la fuente aparece en rojo en **"Estado de las fuentes"** con el error en el tooltip.
- Si fallan **todas** (p. ej. un problema de red del runner), no se sobrescribe nada y el workflow termina en error. GitHub te manda un correo, que es tu alarma de mantenimiento.
- Las comprobaciones HTTP reintentan una vez antes de marcar un servicio como caído, para evitar falsos positivos.

## Probar en local

```bash
pip install -r scripts/requirements.txt
```

```bash
python scripts/update_data.py --force
```

```bash
python -m http.server 8000 -d public
```

Y abre <http://localhost:8000>. Atajos del panel: `/` buscar, `R` recargar, `T` cambiar tema.

## Limitaciones conocidas

- **El cron de GitHub no es exacto**: en horas punta puede retrasarse varios minutos o, de forma ocasional, saltarse una ejecución.
- **Workflows programados e inactividad**: GitHub desactiva los workflows programados de repos públicos sin actividad en 60 días. Los commits de latido cada 6 h deberían mantener el repo activo, pero si alguna vez ves el aviso en la pestaña Actions, basta con reactivarlo.
- **URLs de las fuentes**: los organismos a veces cambian la ruta de sus RSS. Lo verás en rojo en "Estado de las fuentes". La solución es actualizar la URL en `SECURITY_FEEDS`.
- **Tailwind por CDN**: el CDN muestra en la consola un aviso de que no es para producción. Funciona sin problema. Si algún día quieres eliminar la dependencia externa, compila el CSS con el CLI de Tailwind y enlázalo como fichero local.
- **Azure**: su feed solo publica incidencias de amplio alcance. Las que afectan a tu suscripción concreta se ven en *Azure Service Health* dentro del portal.
