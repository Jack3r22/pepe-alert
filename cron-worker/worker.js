/**
 * Pulso IT · disparador de cron fiable.
 *
 * El cron de GitHub Actions es de "mejor esfuerzo" y a veces pasa horas sin
 * ejecutarse. Este Worker de Cloudflare (gratis, con Cron Triggers) lanza el
 * workflow "update.yml" por la API de GitHub cada 30 minutos.
 *
 * Configuración (Settings → Variables and Secrets del Worker):
 *   GITHUB_REPO   texto   p. ej. "Jack3r22/pepe-alert"
 *   GITHUB_TOKEN  secreto token "fine-grained" de GitHub con acceso SOLO a ese
 *                         repositorio y el permiso "Actions: Read and write"
 * Cron Trigger: "7,37 * * * *"
 */
export default {
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(dispatch(env));
  },
};

async function dispatch(env) {
  if (!env.GITHUB_REPO || !env.GITHUB_TOKEN) {
    console.error('Faltan GITHUB_REPO o GITHUB_TOKEN en la configuración del Worker');
    return;
  }
  const url = `https://api.github.com/repos/${env.GITHUB_REPO}/actions/workflows/${env.WORKFLOW || 'update.yml'}/dispatches`;
  const res = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${env.GITHUB_TOKEN}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'pulso-it-cron',
    },
    // cron=true: el workflow solo despliega si han cambiado los datos.
    body: JSON.stringify({ ref: env.GITHUB_REF || 'main', inputs: { cron: 'true' } }),
  });
  if (res.status !== 204) {
    console.error(`GitHub respondió ${res.status}: ${await res.text()}`);
  }
}
