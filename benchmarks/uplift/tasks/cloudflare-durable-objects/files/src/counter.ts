import { DurableObject } from "cloudflare:workers";

export interface Env {
  COUNTER: DurableObjectNamespace<Counter>;
}

// Counts page views per page path.
export class Counter extends DurableObject<Env> {
  counts: Record<string, number> = {};

  async fetch(request: Request): Promise<Response> {
    return this.ctx.blockConcurrencyWhile(async () => {
      const path = new URL(request.url).searchParams.get("path") ?? "/";
      this.counts[path] = (this.counts[path] ?? 0) + 1;
      const total = ((await this.ctx.storage.get<number>("total")) ?? 0) + 1;
      await this.ctx.storage.put("total", total);
      await this.ctx.storage.put("updated", Date.now());
      return Response.json({ path, views: this.counts[path], total });
    });
  }
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const id = env.COUNTER.idFromName("global");
    return env.COUNTER.get(id).fetch(request);
  },
};
