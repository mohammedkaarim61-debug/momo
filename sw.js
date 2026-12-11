/* Service Worker: كاش أول ثم تحديث في الخلفية. حطه جنب index.html على نفس الاستضافة (HTTPS). */
const V="ibda2-v5";
self.addEventListener("install",e=>{e.waitUntil(caches.open(V).then(c=>c.addAll(["./","index.html"])).catch(()=>{}));self.skipWaiting()});
self.addEventListener("activate",e=>e.waitUntil(caches.keys().then(k=>Promise.all(k.filter(x=>x!==V).map(x=>caches.delete(x)))).then(()=>self.clients.claim())));
self.addEventListener("fetch",e=>{
 const r=e.request;
 const u=new URL(r.url);
 if(r.method!=="GET"||u.origin!==location.origin||/^\/(api|admin)(\/|$)/.test(u.pathname))return; /* لا تخزن بيانات خاصة */
 e.respondWith(caches.match(r).then(hit=>{
  const net=fetch(r).then(res=>{if(res.ok){const cp=res.clone();caches.open(V).then(c=>c.put(r,cp))}return res}).catch(()=>hit||caches.match("index.html"));
  return hit||net;
 }));
});
