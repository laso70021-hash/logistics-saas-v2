// Only publish a browser-safe Mapbox public token, never a secret.
const fs = require('node:fs');
const token = (process.env.MAP_BOX_KEY || '').trim();
if (token && !/^pk\.[A-Za-z0-9._-]+$/.test(token)) {
  throw new Error('MAP_BOX_KEY must be a Mapbox public pk. token.');
}
fs.writeFileSync('public/map-config.js', 'window.SWAHIVO_MAPBOX_PUBLIC_TOKEN = '+JSON.stringify(token)+';\n');
console.log(token ? 'Mapbox public token configured.' : 'No Mapbox public token configured; use browser settings.');
