const CACHE_NAME = "naedine-pwa-topic-cards-partner-counts-20261128-v43-room-header-v44-menu-style-v45-header-layout-v46-menu-identical-v47-soft-gradient-v48-topics-15-v49-telegram-access-cache-fix-v56-stage-subtitle-plum-clean-css-v57-align-room-card-progress-v58-agreements-match-answers-v60-distance-collection-separate-149-emoji-restored-v61";
const APP_SHELL = ["/full-k7x2m9.html", "/icon.svg"];
self.addEventListener("install", event => {
  event.waitUntil(caches.open(CACHE_NAME).then(cache => cache.addAll(APP_SHELL)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", event => {
  event.waitUntil(caches.keys().then(keys => Promise.all(keys.filter(key => key !== CACHE_NAME).map(key => caches.delete(key)))).then(() => self.clients.claim()));
});
self.addEventListener("fetch", event => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (request.mode === "navigate") {
    event.respondWith(fetch(new Request(request, { cache: "no-store" })).then(response => {
      if (response && response.ok && /\/full-k7x2m9\.html$/.test(url.pathname)) {
        const copy = response.clone();
        caches.open(CACHE_NAME).then(cache => cache.put("/full-k7x2m9.html", copy));
      }
      return response;
    }).catch(() => caches.match(request, { ignoreSearch: true }).then(cached => cached || caches.match("/full-k7x2m9.html"))));
  }
});
