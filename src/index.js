async function sha256(text) {
  const buf = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text)
  );
  return [...new Uint8Array(buf)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function getProtocols(request) {
  return (request.headers.get("Sec-WebSocket-Protocol") || "")
    .split(",")
    .map((s) => s.trim());
}

function extractRoomKey(request) {
  const fromHeader = request.headers.get("X-Room-Key");
  if (fromHeader) return fromHeader.trim();

  const parts = getProtocols(request);
  const i = parts.indexOf("auth");
  return i !== -1 && parts[i + 1] ? parts[i + 1] : null;
}

function getIp(request) {
  return request.headers.get("CF-Connecting-IP") || "unknown";
}

export class Hub {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.ctx.setWebSocketAutoResponse(
      new WebSocketRequestResponsePair("ping", "pong")
    );
  }

  async fetch(request) {
    // Phòng đang trống = phòng mới
    if (this.ctx.getWebSockets().length === 0) {
      const { success } = await this.env.ROOM_LIMITER.limit({
        key: getIp(request),
      });
      if (!success) return new Response("Too many rooms", { status: 429 });
    }

    const role = request.headers.get("X-Role") === "ro" ? "ro" : "rw";
    const acceptedProto = request.headers.get("X-Accepted-Proto");

    const [client, server] = Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server, [role]);

    const headers = new Headers();
    if (acceptedProto) {
      headers.set("Sec-WebSocket-Protocol", acceptedProto);
    }

    return new Response(null, { status: 101, webSocket: client, headers });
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
    if (request.headers.get("Upgrade")?.toLowerCase() !== "websocket") {
      return new Response("Expected WebSocket", { status: 426 });
    }

    const { success } = await env.LIMITER.limit({ key: getIp(request) });
    if (!success) return new Response("Too many requests", { status: 429 });

    const key = extractRoomKey(request);
    if (!key) return new Response("Missing room key", { status: 400 });

    const protos = getProtocols(request);
    const i = protos.indexOf("auth");

    const isRo =
      request.headers.get("X-Role") === "ro" ||
      (i !== -1 && protos[i + 2] === "ro");

    if (isRo && !/^[0-9a-f]{64}$/.test(key)) {
      return new Response("Bad key", { status: 400 });
    }

    const role = isRo ? "ro" : "rw";
    const room = isRo ? key : await sha256(key);

    const headers = new Headers(request.headers);
    headers.set("X-Role", role);
    headers.delete("X-Accepted-Proto");
    if (i !== -1) headers.set("X-Accepted-Proto", "auth");

    const forwarded = new Request(request, { headers });
    return env.HUB.get(env.HUB.idFromName(room)).fetch(forwarded);
  },
};
