import { DurableObject } from "cloudflare:workers";
import { MemoryCore, type MemoryChange, type MemoryType } from "./memory-core";

// One global instance (idFromName("global")) holds every memory. Separate from ApprovalStore, whose entries all expire.
export class MemoryStore extends DurableObject {
  private core = new MemoryCore(this.ctx.storage as any);

  list(project?: string, type?: MemoryType) { return this.core.list(project, type); }
  get(project: string, name: string) { return this.core.get(project, name); }
  projectsWith(name: string) { return this.core.projectsWith(name); }
  search(query: string, project?: string, type?: MemoryType) { return this.core.search(query, project, type); }
  create(project: string, name: string, item: MemoryChange & { description: string }) { return this.core.create(project, name, item); }
  update(project: string, name: string, change: MemoryChange) { return this.core.update(project, name, change); }
}
