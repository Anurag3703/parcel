importScripts("/shared.js");
self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("activate", (e) => e.waitUntil(clients.claim()));

self.addEventListener("push", (e) => e.waitUntil((async () => {
  let id = "", body = "Tap to open";
  try {
    const p = e.data.json();
    if (p.join || p.joined) {
      await self.registration.showNotification(p.join ? "A new device wants to join" : "New device connected", {
        body: p.join ? `"${p.join}"${p.place ? ` near ${p.place}` : ""}. Tap to allow or deny.` : `${p.joined} connected with your passkey. Not you? Tap to remove it.`,
        tag: p.join ? "join" : "joined", icon: "/icon-192.png", data: { open: p.join ? "ask" : "devices" },
      });
      for (const c of await clients.matchAll({ type: "window" })) c.postMessage({ refresh: true });
      return;
    }
    id = p.id;
    body = `From ${p.from}`;
    const me = await loadIdentity();
    body = `${(await openMeta(await aes(me.key), id, p.meta)).name} – from ${p.from}`;
  } catch (err) { console.error(err); }
  await self.registration.showNotification("New file received", { body, tag: id, icon: "/icon-192.png", data: { id } });
  for (const c of await clients.matchAll({ type: "window" })) c.postMessage({ refresh: true });
})()));

self.addEventListener("notificationclick", (e) => {
  e.notification.close();
  const id = e.notification.data?.id || "", open = e.notification.data?.open || "";
  e.waitUntil((async () => {
    const [c] = await clients.matchAll({ type: "window", includeUncontrolled: true });
    if (c) { c.postMessage({ refresh: true, show: id, open }); return c.focus(); }
    return clients.openWindow(open ? `/#open=${open}` : `/#show=${id}`);
  })());
});
