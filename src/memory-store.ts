import { DurableObject } from "cloudflare:workers";
import { MemoryCore } from "./memory-core";

// One global instance (idFromName("global")) holds every memory. Separate from ApprovalStore, whose entries all expire.
export class MemoryStore extends DurableObject {
  private core = new MemoryCore(this.ctx.storage as any);

  list() { return this.core.list(); }
  get(name: string) { return this.core.get(name); }
  create(name: string, description: string, content: string) { return this.core.create(name, description, content); }
  update(name: string, change: { description?: string; content?: string }) { return this.core.update(name, change); }
}
