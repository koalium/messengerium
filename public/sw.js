self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open('messengerium-v1').then((cache) => cache.addAll([
      '/public/messenger.html',
      '/public/manifest.json',
    ]))
  );
});

self.addEventListener('fetch', (event) => {
  event.respondWith(
    caches.match(event.request).then((response) => response || fetch(event.request))
  );
});
