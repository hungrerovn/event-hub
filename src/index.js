async function sha256(text) {
  const buf = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text)
  );
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export class Hub {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair("ping", "pong")
    );
  }

  async fetch(request) {
    const role = request.headers.get("X-Role") === "ro" ? "ro" : "rw";
    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, [role]);
    return new Response(null, { status: 101, webSocket: client });
  }

  webSocketMessage(ws, msg) {
    if (this.ctx.getTags(ws).includes("ro")) return;
    for (const peer of this.ctx.getWebSockets()) {
      if (peer !== ws) {
        try {
          peer.send(msg);
        } catch {}
      }
    }
  }

  webSocketClose(ws) {
    try {
      ws.close(1000);
    } catch {}
  }
}

export default {
  async fetch(request, env) {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("Expected WebSocket", { status: 426 });
    }

    const key = request.headers.get("X-Room-Key");
    if (!key) return new Response("Missing room key", { status: 400 });

    let room, role;
    if (key.startsWith("ro_")) {
      room = key.slice(3);
      role = "ro";
    } else {
      room = await sha256(key);
      role = "rw";
    }
    if (!room) return new Response("Bad key", { status: 400 });
    
    const headers = new Headers(request.headers);
    headers.set("X-Role", role);
    const forwarded = new Request(request, { headers });

    return env.HUB.get(env.HUB.idFromName(room)).fetch(forwarded);
  },
};
