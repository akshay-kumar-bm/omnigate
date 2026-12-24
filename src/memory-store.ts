import { DurableObject } from "cloudflare:workers";
import { MemoryCore } from "./memory-core";

// One global instance (idFromName("global")) holds every memory. Separate from ApprovalStore, whose entries all expire.
export class MemoryStore extends DurableObject {
  private core = new MemoryCore(this.ctx.storage as any);

  list(project?: string) { return this.core.list(project); }
  get(project: string, name: string) { return this.core.get(project, name); }
  projectsWith(name: string) { return this.core.projectsWith(name); }
  create(project: string, name: string, description: string, content: string, type?: string) { return this.core.create(project, name, description, content, type); }
  update(project: string, name: string, change: { description?: string; content?: string; type?: string }) { return this.core.update(project, name, change); }
  claimForMove() { return this.core.claimForMove(); }
  markMoved(project: string, name: string) { return this.core.markMoved(project, name); }
  releaseMove() { return this.core.releaseMove(); }
}
