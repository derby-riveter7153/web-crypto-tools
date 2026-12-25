// Service worker: keeps the page available offline once it has been opened online.
// build.mjs fills in VERSION (a hash of every file it lists) and FILES.
// A new deployment changes VERSION, so the browser installs this worker again,
// caches the new files, and deletes the old cache.
const VERSION = '15971443830bc736';
const FILES = ["./","index.html","create.html","crypt.html","recover.html","manifest.webmanifest","icon-180.png","icon-192.png","icon-512.png","opfs-worker.js"];
// One cache per copy of the pages: the main pages and each frozen copy (docs/vN/) have their
// own worker, and each deletes only its own old caches.
const PREFIX = `age-keyderive-${new URL(self.registration.scope).pathname}-`;
const CACHE = `${PREFIX}${VERSION}`;
const LEGACY = /^age-keyderive-[0-9a-f]{16}$/; // before frozen copies existed: one cache for all

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => cache.addAll(FILES.map((f) => new Request(f, { cache: 'reload' }))))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => (k.startsWith(PREFIX) && k !== CACHE) || LEGACY.test(k)).map((k) => caches.delete(k))))
      .then(() => self.clients.claim()),
  );
});

// Cache first: the saved copy is used even when online, so the page that runs is the one
// that was installed. Requests for anything not cached (nothing the page needs) go to the network.
self.addEventListener('fetch', (event) => {
  if (event.request.method !== 'GET') return;
  const url = new URL(event.request.url);
  if (url.origin !== self.location.origin) return;
  event.respondWith(
    caches.open(CACHE).then(async (cache) =>
      (await cache.match(event.request, { ignoreSearch: true })) ?? fetch(event.request)),
  );
});
