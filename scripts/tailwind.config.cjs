// Configuración de Tailwind para compilar styles.css al desplegar (scripts/build_site.py).
// En desarrollo, public/index.html usa el CDN con la misma configuración.
module.exports = {
  darkMode: 'class',
  content: ['./public/*.html', './public/*.js', './scripts/build_site.py'],
  theme: { extend: { fontFamily: {
    sans: ['Inter', 'ui-sans-serif', 'system-ui', 'Segoe UI', 'Roboto', 'sans-serif'],
    mono: ['JetBrains Mono', 'ui-monospace', 'SFMono-Regular', 'Consolas', 'monospace'],
  } } },
};
