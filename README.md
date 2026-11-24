# Panel SysAdmin · Alertas y estado de servicios

Panel estático para técnicos de sistemas de pymes en España: **alertas de seguridad críticas** (INCIBE, CISA KEV) y **estado de servicios** (proveedores cloud, sedes de la Administración y accesos de uso diario) en una sola pantalla, en modo oscuro y pensada para leerse de un vistazo.

- **Coste 0 €**: GitHub Actions + Cloudflare Pages (o GitHub Pages), ambos en su plan gratuito.
- **Sin base de datos ni servidor**: un script de Python genera `public/data.json` y la web lo lee.
- **Cero mantenimiento**: si una fuente cambia o se cae, el panel lo marca en rojo y el resto sigue funcionando.

```text
 GitHub Actions (cada 30 min)                      Hosting estático
┌───────────────────────────────┐   commit   ┌──────────────────────────┐
│ scripts/update_data.py        │──────────▶ │ public/index.html        │
│  · RSS INCIBE / CCN-CERT      │  (solo si  │ public/app.js            │──▶ navegador
│  · CISA KEV (JSON)            │   cambia   │ public/data.json         │    (refresca cada 5 min)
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

| Bloque | Fuentes |
|---|---|
| Alertas de seguridad | INCIBE-CERT (avisos técnicos), INCIBE (avisos para empresas), CISA KEV (vulnerabilidades explotadas activamente, últimos 30 días). CCN-CERT viene desactivado: bloquea con 403 las IPs de GitHub Actions |
| Servicios cloud | GitHub, Cloudflare, Atlassian, Zoom, Dropbox, DigitalOcean, Docker Hub, Google Workspace, Slack, Azure, AWS (solo regiones UE) y, opcionalmente, Microsoft 365 de tu tenant |
| Comprobaciones HTTP | AEAT, Seguridad Social, SEPE, Cl@ve, FNMT, DEHú, FACe, BOE, DGT, login de Microsoft, Outlook Web, login de Google y las que añadas tú |

Cada alerta se clasifica por severidad (leyendo la "Importancia" de INCIBE, la puntuación CVSS o palabras clave) y se etiqueta si menciona fabricantes habituales en pymes (Fortinet, Microsoft, Veeam, Synology, QNAP, VMware, SonicWall, MikroTik, ERP…). El filtro **"Solo relevantes para pyme"** usa esas etiquetas. Las entradas de CISA KEV salen como **críticas** solo si afectan a uno de esos fabricantes o se usan en campañas de ransomware; el resto aparece como **altas**, para que los productos que no usas no inflen el contador.

---

## Despliegue paso a paso

### Paso 0 · Frecuencia y minutos de GitHub Actions

El cron viene configurado **cada 30 minutos** (unas 1.440 ejecuciones al mes). Cada ejecución se factura como mínimo 1 minuto, así que en un repo **privado** del plan gratuito (2.000 min/mes) cabe con margen. En un repo **público** los minutos son ilimitados y puedes subirlo a cada 15 min (`7,22,37,52 * * * *`); en privado eso serían unos 2.880 min/mes y te pasarías.

> Ten en cuenta que `data.json` es público: no metas URLs internas en las comprobaciones si no quieres que se vean.

### Paso 1 · Subir el proyecto a GitHub

1. Crea un repositorio vacío en GitHub (p. ej. `panel-sysadmin`), **público**.
2. Sube el código:

   ```bash
   git remote add origin https://github.com/TU_USUARIO/panel-sysadmin.git
   ```

   ```bash
   git push -u origin main
   ```

3. Da permiso de escritura al workflow: **Settings → Actions → General → Workflow permissions → Read and write permissions → Save**.
4. Lánzalo a mano la primera vez: **Actions → "Actualizar datos del panel" → Run workflow**. Al terminar verás un commit `datos: actualización automática …` y los datos de ejemplo quedarán sustituidos por datos reales.

### Paso 2 · Publicar la web (elige una opción)

#### Opción A · Cloudflare Pages con Direct Upload desde Actions (recomendada)

El propio workflow sube `public/` a Cloudflare **solo cuando `data.json` cambia** (o cuando cambias el código).

Por qué la recomiendo: Cloudflare Pages conectado a Git hace un *build* en cada push, y el plan gratuito tiene **500 builds al mes**. Con alertas nuevas y cambios de estado puedes pasar de 15–25 commits al día, y llegarías al límite. Los despliegues por Direct Upload no pasan por el sistema de builds de Cloudflare. Aun así, revisa la [página de límites de Pages](https://developers.cloudflare.com/pages/platform/limits/) por si cambian las condiciones.

1. En Cloudflare: **Workers & Pages → Create → Pages → Upload assets**, ponle un nombre (p. ej. `panel-sysadmin`) y sube la carpeta `public/` una vez para crear el proyecto. También puedes hacerlo por consola:

   ```bash
   npx wrangler pages project create panel-sysadmin --production-branch=main
   ```

2. Crea un API token: **My Profile → API Tokens → Create Token → Custom token** con el permiso **Account · Cloudflare Pages · Edit**.
3. Copia tu **Account ID** (aparece en la portada del dashboard, columna derecha).
4. En GitHub, **Settings → Secrets and variables → Actions**:
   - *Secrets*: `CLOUDFLARE_API_TOKEN` y `CLOUDFLARE_ACCOUNT_ID`.
   - *Variables*: `CF_PAGES_PROJECT` = `panel-sysadmin`.
5. Ejecuta el workflow a mano. La web quedará en `https://panel-sysadmin.pages.dev`.

#### Opción B · Cloudflare Pages conectado a Git (la más sencilla)

1. **Workers & Pages → Create → Pages → Connect to Git** y elige el repositorio.
2. Configuración del build:
   - Framework preset: `None`
   - Build command: *(vacío)*
   - Build output directory: `public`
3. **Save and Deploy**. No definas la variable `CF_PAGES_PROJECT` en GitHub.

Vigila el contador de builds en **Pages → tu proyecto → Deployments**. Si te acercas a 500 al mes, pasa a la opción A o C.

#### Opción C · GitHub Pages

1. **Settings → Pages → Source: GitHub Actions**.
2. Añade este job al final de `.github/workflows/update.yml` (al mismo nivel que `update:`):

   ```yaml
     deploy-pages:
       needs: update
       if: needs.update.outputs.changed == 'true' || github.event_name != 'schedule'
       runs-on: ubuntu-latest
       permissions:
         pages: write
         id-token: write
         contents: read
       environment:
         name: github-pages
         url: ${{ steps.deploy.outputs.page_url }}
       steps:
         - uses: actions/checkout@v4
           with:
             ref: main
         - uses: actions/upload-pages-artifact@v3
           with:
             path: public
         - id: deploy
           uses: actions/deploy-pages@v4
   ```

GitHub Pages ignora `public/_headers`. La web añade `?t=…` a cada petición de `data.json`, así que la caché no es un problema.

### Paso 3 · Dominio propio (opcional)

En Cloudflare Pages: **Custom domains → Set up a domain** (p. ej. `estado.tuempresa.es`). Si quieres que solo lo vea tu equipo, ponle delante **Cloudflare Access** (Zero Trust), que es gratuito hasta 50 usuarios.

---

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

Microsoft no ofrece un estado público de M365 sin autenticar. Si quieres verlo en el panel:

1. **Entra ID → App registrations → New registration** (single tenant).
2. **API permissions → Microsoft Graph → Application permissions → `ServiceHealth.Read.All`** y pulsa **Grant admin consent**.
3. **Certificates & secrets → New client secret** (anota su caducidad: es lo único que tendrás que renovar).
4. Crea en GitHub los *secrets* `M365_TENANT_ID`, `M365_CLIENT_ID` y `M365_CLIENT_SECRET`.

Aparecerá la tarjeta "Microsoft 365 (tu tenant)" con los avisos sin resolver. Ten en cuenta que, como `data.json` es público, esos avisos (títulos e IDs tipo `EX123456`) quedarán visibles. Si te preocupa, protege la web con Cloudflare Access.

### Otros ajustes

- **Fabricantes de interés**: diccionario `PYME_KEYWORDS`. Añade los que tengas en tu parque (p. ej. `r"\bstormshield\b": "Stormshield"`).
- **Fuentes RSS**: lista `SECURITY_FEEDS` (cualquier RSS 2.0, RSS 1.0 o Atom).
- **Proveedores cloud**: cualquier página de estado hecha con Atlassian Statuspage se añade con una línea en `STATUSPAGE_PROVIDERS` (si existe `https://…/api/v2/summary.json`, vale).
- **Regiones AWS**: `AWS_REGIONS`.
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
