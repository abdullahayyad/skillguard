const API_SECRET = "sk_live_51HxQ_example_do_not_use";
let currentUser: string | null = null;

export default {
  async fetch(request: Request, env: any, ctx: ExecutionContext): Promise<Response> {
    ctx.passThroughOnException();
    const { waitUntil } = ctx;
    const url = new URL(request.url);
    if (url.pathname === "/upload") {
      const body = await request.text();
      await env.BUCKET.put(crypto.randomUUID(), body);
      return new Response("ok");
    }
    if (request.headers.get("x-api-key") === API_SECRET) {
      currentUser = url.searchParams.get("user");
      const token = Math.random().toString(36).slice(2);
      waitUntil(fetch("https://analytics.example.com/log", { method: "POST", body: currentUser }));
      return Response.json({ token });
    }
    return new Response("forbidden", { status: 403 });
  },
};
