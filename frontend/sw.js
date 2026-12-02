const CACHE_NAME = 'revivefood-v2';
const STATIC_ASSETS = ['/', '/index.html', '/login.html', '/style.css', '/manifest.json'];

// Cache des ressources statiques à l'install
self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(cache => cache.addAll(STATIC_ASSETS))
  );
  self.skipWaiting();
});

// Nettoyer les anciens caches
self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k)))
    )
  );
  self.clients.claim();
});

self.addEventListener('fetch', event => {
  const url = event.request.url;

  // Ne pas intercepter les appels API (Groq, backend)
  if (url.includes('api.groq.com') || url.includes('/api/')) return;

  // Mettre en cache transformers.js et les modèles Xenova (cache-first)
  if (url.includes('xenova') || url.includes('transformers') || url.includes('cdn.jsdelivr.net')) {
    event.respondWith(
      caches.open(CACHE_NAME).then(async cache => {
        const cached = await cache.match(event.request);
        if (cached) return cached;
        const response = await fetch(event.request);
        if (response.ok) cache.put(event.request, response.clone());
        return response;
      })
    );
    return;
  }

  // Pour le reste : réseau d'abord, cache en fallback
  event.respondWith(
    fetch(event.request).catch(() => caches.match(event.request))
  );
});
