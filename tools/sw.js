/* PHOENIX AI 툴 허브 — 서비스 워커 (/tools/ 범위만 캐시)
 *
 * - 설치: /tools/ 페이지와 아이콘·매니페스트를 미리 저장한다.
 * - 페이지 이동: 네트워크 우선, 실패하면 저장본(/tools/)을 연다.
 * - 그 밖의 같은 출처 /tools/ 자원: 캐시 우선(없으면 받아서 저장).
 * - 범위 밖 요청(제휴 링크 등 외부 주소)은 가로채지 않는다.
 */
const CACHE = 'phoenix-tools-v1';
const SCOPE = '/tools/';
const PRECACHE = [
  '/tools/',
  '/tools/manifest.webmanifest',
  '/tools/icons/icon-192.png',
  '/tools/icons/icon-512.png',
  '/tools/icons/icon-512-maskable.png',
  '/tools/icons/apple-touch-icon.png'
];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE)
      .then((cache) => cache.addAll(PRECACHE))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || !url.pathname.startsWith(SCOPE)) return;

  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req)
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put('/tools/', copy));
          return res;
        })
        .catch(() => caches.match('/tools/').then((hit) => hit || caches.match('/tools/index.html')))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((hit) => {
      if (hit) return hit;
      return fetch(req).then((res) => {
        if (res && res.ok) {
          const copy = res.clone();
          caches.open(CACHE).then((cache) => cache.put(req, copy));
        }
        return res;
      });
    })
  );
});
