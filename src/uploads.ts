// get_upload_url: lets the assistant move a file of any size out of its sandbox into an R2 bucket without the file
// passing through the model. The Worker presigns two URLs (it never sees the file): a PUT the assistant uses once with
// curl, and a GET that other API calls can use as a "file URL". No approval step by design; the damage is bounded by:
//  - the PUT URL lives a few minutes and is bound to one random key,
//  - it signs `If-None-Match: *`, so R2 accepts only the first write to that key (single use),
//  - the GET URL expires on its own, and a bucket lifecycle rule deletes the objects after a day.
import { AwsClient } from "aws4fetch";

export interface UploadEnv {
  R2_ACCOUNT_ID?: string;
  R2_BUCKET?: string;
  R2_ACCESS_KEY_ID?: string;
  R2_SECRET_ACCESS_KEY?: string;
  UPLOAD_PUT_SECONDS?: string; // default 300
  UPLOAD_GET_SECONDS?: string; // default 3600
}

export const UPLOAD_PREFIX = "tmp/";
export const KEEP_PREFIX = "memory/"; // files attached to memories; no delete rule may cover it
const PUT_DEFAULT = 300;
const GET_DEFAULT = 3600;
const GET_MAX = 86_400;

// Notion and other APIs check the file type, and R2 serves back whatever Content-Type the upload sent. The Content-Type header is
// not signed (the signing library skips it), so this is a convenience for the curl command, not a security control.
const MIME: Record<string, string> = {
  pdf: "application/pdf", png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", svg: "image/svg+xml",
  txt: "text/plain", md: "text/markdown", csv: "text/csv", json: "application/json", html: "text/html", zip: "application/zip",
  doc: "application/msword", docx: "application/vnd.openxmlformats-officedocument.wordprocessingml.document", xlsx: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  pptx: "application/vnd.openxmlformats-officedocument.presentationml.presentation", mp3: "audio/mpeg", mp4: "video/mp4", mov: "video/quicktime",
};
export function contentTypeFor(filename: string, given?: string): string {
  if (given && /^[A-Za-z0-9.+-]+\/[A-Za-z0-9.+-]+$/.test(given)) return given;
  return MIME[filename.split(".").pop()?.toLowerCase() ?? ""] ?? "application/octet-stream";
}
// The reverse, for naming a saved API response: "audio/mpeg; charset=x" -> "mp3".
const EXTRA_EXT: Record<string, string> = { "audio/mp3": "mp3", "audio/wav": "wav", "audio/x-wav": "wav", "audio/wave": "wav", "audio/ogg": "ogg", "audio/opus": "opus", "audio/aac": "aac", "audio/flac": "flac", "audio/webm": "webm", "video/webm": "webm", "audio/l16": "pcm", "application/octet-stream": "bin" };
export function extensionFor(contentType: string | null | undefined): string {
  const t = (contentType ?? "").split(";")[0].trim().toLowerCase();
  return EXTRA_EXT[t] ?? Object.keys(MIME).find((k) => MIME[k] === t) ?? "bin";
}

export const uploadsConfigured = (e: UploadEnv) => !!(e.R2_ACCOUNT_ID && e.R2_BUCKET && e.R2_ACCESS_KEY_ID && e.R2_SECRET_ACCESS_KEY);

export const SETUP = `One-time setup for get_upload_url (Cloudflare R2):
1. Create a PRIVATE bucket:  npx wrangler r2 bucket create <bucket>
2. Delete uploads automatically (R2 expires by whole days, so 1 day is the shortest):
   npx wrangler r2 bucket lifecycle add <bucket> --name expire-tmp --prefix ${UPLOAD_PREFIX} --expire-days 1
3. Create S3 credentials: Cloudflare dashboard > R2 > Manage R2 API Tokens > Create API token, permission "Object Read & Write", limited to that bucket. Copy the Access Key ID and Secret Access Key.
   (An "Admin Read & Write" token also lets this tool confirm that the delete rule exists; Object Read & Write is enough to work.)
4. Give them to the Worker (pipe the bare value in, no NAME= prefix):
   npx wrangler secret put R2_ACCESS_KEY_ID
   npx wrangler secret put R2_SECRET_ACCESS_KEY
   and set R2_ACCOUNT_ID and R2_BUCKET as vars in wrangler.jsonc.
5. The machine that uploads must be allowed to reach <account id>.r2.cloudflarestorage.com (Claude Code cloud: environment network allowlist).`;

const seconds = (v: string | undefined, dflt: number, max: number) => {
  const n = Number(v);
  return Number.isFinite(n) && n >= 1 ? Math.min(Math.floor(n), max) : dflt;
};

// "../../x y.png" -> "x_y.png": a single safe path segment.
export function safeName(name: string | undefined): string {
  const base = (name ?? "file").split(/[\\/]/).pop() ?? "file";
  const clean = base.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "").slice(0, 120);
  return clean || "file";
}

function client(e: UploadEnv) {
  return new AwsClient({ accessKeyId: e.R2_ACCESS_KEY_ID!, secretAccessKey: e.R2_SECRET_ACCESS_KEY!, service: "s3", region: "auto" });
}
const objectUrl = (e: UploadEnv, key: string) => `https://${e.R2_BUCKET}.${e.R2_ACCOUNT_ID}.r2.cloudflarestorage.com/${key.split("/").map(encodeURIComponent).join("/")}`;

async function presign(e: UploadEnv, method: "PUT" | "GET", key: string, expires: number, headers?: Record<string, string>) {
  const u = new URL(objectUrl(e, key));
  u.searchParams.set("X-Amz-Expires", String(expires));
  const signed = await client(e).sign(u.toString(), { method, headers, aws: { signQuery: true } });
  return signed.url;
}

// Is a delete rule for the upload prefix in place? Needs a token that may read bucket settings; "unknown" otherwise.
let lifecycleCache: { at: number; value: string } | null = null;
export async function autoDeleteStatus(e: UploadEnv): Promise<string> {
  if (lifecycleCache && Date.now() - lifecycleCache.at < 10 * 60_000) return lifecycleCache.value;
  let value = "unknown (this token cannot read the bucket's lifecycle rules; check the rule exists)";
  try {
    const r = await client(e).fetch(`https://${e.R2_ACCOUNT_ID}.r2.cloudflarestorage.com/${e.R2_BUCKET}?lifecycle`, { signal: AbortSignal.timeout(4000) });
    if (r.ok) {
      const xml = await r.text();
      const rule = [...xml.matchAll(/<Rule>([\s\S]*?)<\/Rule>/g)].map((m) => m[1]).find((x) => /<Status>Enabled<\/Status>/.test(x) && x.includes(`<Prefix>${UPLOAD_PREFIX}</Prefix>`) && /<Days>\d+<\/Days>/.test(x));
      const days = rule?.match(/<Days>(\d+)<\/Days>/)?.[1];
      value = days ? `yes: objects under ${UPLOAD_PREFIX} are deleted ${days} day${days === "1" ? "" : "s"} after upload` : `NO RULE FOUND for ${UPLOAD_PREFIX}: uploads are kept until deleted. Run the lifecycle command from the setup steps.`;
    }
  } catch { /* keep "unknown" */ }
  lifecycleCache = { at: Date.now(), value };
  return value;
}

export async function createUpload(e: UploadEnv, a: { filename?: string; content_type?: string }) {
  const putSeconds = seconds(e.UPLOAD_PUT_SECONDS, PUT_DEFAULT, 3600);
  const getSeconds = seconds(e.UPLOAD_GET_SECONDS, GET_DEFAULT, GET_MAX);
  const key = `${UPLOAD_PREFIX}${crypto.randomUUID()}/${safeName(a.filename)}`;
  const putHeaders = { "if-none-match": "*" };
  const contentType = contentTypeFor(safeName(a.filename), a.content_type);
  const [putUrl, getUrl, autoDelete] = await Promise.all([presign(e, "PUT", key, putSeconds, putHeaders), presign(e, "GET", key, getSeconds), autoDeleteStatus(e)]);
  return {
    upload: {
      method: "PUT",
      url: putUrl,
      required_headers: ["If-None-Match: *", `Content-Type: ${contentType}`],
      expires_in_seconds: putSeconds,
      single_use: "R2 accepts only the first write to this key.",
      curl: `curl --fail -sS -X PUT -H 'If-None-Match: *' -H 'Content-Type: ${contentType}' -T '<path to the file>' '${putUrl}'`,
    },
    download: { url: getUrl, expires_in_seconds: getSeconds, note: "Pass this as the file URL to other API calls. Anyone with the link can read the file until it expires." },
    content_type: contentType,
    key,
    auto_delete: autoDelete,
  };
}

// Read a file that get_upload_url stored, so api_request can send it to another API without the bytes passing through the chat.
// Only objects this server created are readable: the reference must be a key (or the download URL) under tmp/<uuid>/<name>, or
// memory/<uuid>/<name> for a file kept with a memory, in our
// own bucket. Any other URL is refused, so this cannot be used to make the Worker fetch arbitrary addresses. The Worker signs its own
// request, so the link's expiry does not matter.
export const MAX_STORED_BYTES = 40 * 1024 * 1024; // held in memory, briefly twice (chunks + joined copy, or bytes + form), so this is about the safe top under the Worker's 128 MB
const KEY_RE = /^(?:tmp|memory)\/[0-9a-f-]{36}\/[A-Za-z0-9._-]{1,120}$/;

export function storedKey(e: UploadEnv, ref: string): string {
  let key = ref.trim();
  if (/^https?:\/\//i.test(key)) {
    const u = new URL(key);
    if (u.protocol !== "https:" || u.host !== `${e.R2_BUCKET}.${e.R2_ACCOUNT_ID}.r2.cloudflarestorage.com`) throw new Error("source must be the download URL (or key) returned by get_upload_url");
    key = decodeURIComponent(u.pathname.slice(1));
  }
  if (!KEY_RE.test(key)) throw new Error("source must be the download URL (or key) returned by get_upload_url");
  return key;
}

export async function fetchStored(e: UploadEnv, ref: string): Promise<{ bytes: Uint8Array; contentType: string; name: string }> {
  if (!uploadsConfigured(e)) throw new Error("File storage is not set up on this server, so source cannot be used");
  const key = storedKey(e, ref);
  const r = await client(e).fetch(objectUrl(e, key), { signal: AbortSignal.timeout(60_000) });
  if (r.status === 404) throw new Error("The stored file was not found. It may not have been uploaded yet (run the curl first), or it was deleted after a day");
  if (!r.ok) throw new Error(`Could not read the stored file (status ${r.status})`);
  const declared = Number(r.headers.get("content-length") ?? 0);
  if (declared > MAX_STORED_BYTES) throw new Error(`Stored file is too large to forward (max ${MAX_STORED_BYTES / 1024 / 1024} MB)`);
  const bytes = new Uint8Array(await r.arrayBuffer());
  if (bytes.length > MAX_STORED_BYTES) throw new Error(`Stored file is too large to forward (max ${MAX_STORED_BYTES / 1024 / 1024} MB)`);
  return { bytes, contentType: r.headers.get("content-type") ?? "application/octet-stream", name: key.split("/").pop()! };
}

// The memory tool's files. keepStored copies an uploaded file from tmp/ (deleted after a day) to memory/ (kept), inside R2, so
// the bytes never pass through the Worker. `check` sees the file's details first and may throw to refuse it.
export async function keepStored(e: UploadEnv, ref: string, check: (info: { name: string; content_type: string; bytes: number }) => Promise<void>) {
  if (!uploadsConfigured(e)) throw new Error("File storage is not set up on this server, so files cannot be kept (get_upload_url shows the setup steps)");
  const from = storedKey(e, ref);
  const head = await client(e).fetch(objectUrl(e, from), { method: "HEAD", headers: { "accept-encoding": "identity" }, signal: AbortSignal.timeout(30_000) });
  if (head.status === 404) throw new Error("The uploaded file was not found. Upload it first (run the curl from get_upload_url); uploads are deleted after a day");
  if (!head.ok) throw new Error(`Could not read the uploaded file (status ${head.status})`);
  const info = { name: from.split("/").pop()!, content_type: head.headers.get("content-type") ?? "application/octet-stream", bytes: Number(head.headers.get("content-length") ?? 0) };
  if (info.bytes > MAX_STORED_BYTES) throw new Error(`The file is too large to keep (max ${MAX_STORED_BYTES / 1024 / 1024} MB)`);
  await check(info);
  const key = `${KEEP_PREFIX}${crypto.randomUUID()}/${info.name}`;
  const r = await client(e).fetch(objectUrl(e, key), {
    method: "PUT",
    headers: { "x-amz-copy-source": `/${e.R2_BUCKET}/${from}` },
    signal: AbortSignal.timeout(60_000),
  });
  // S3 can report a failed copy inside a 200 response.
  if (!r.ok || !(await r.text()).includes("<CopyObjectResult")) throw new Error(`Could not keep the file (status ${r.status})`);
  return { key, ...info };
}

export async function downloadLink(e: UploadEnv, key: string) {
  if (!uploadsConfigured(e)) return { note: "File storage is not set up on this server, so no download link can be made" };
  const expires = seconds(e.UPLOAD_GET_SECONDS, GET_DEFAULT, GET_MAX);
  return { download_url: await presign(e, "GET", key, expires), expires_in_seconds: expires, note: "Anyone with the link can read the file until it expires. To attach the file in another API, pass the URL as body_source or a multipart file's source." };
}

// The download side: api_request's save_response writes an API's response (e.g. generated audio) here instead of returning it,
// so binary output never passes through the chat. Same key layout, expiry and 1-day delete rule as get_upload_url, so the
// saved file can also be sent on with body_source / multipart source.
export async function saveStored(e: UploadEnv, bytes: Uint8Array, a: { filename: string; contentType: string }) {
  if (!uploadsConfigured(e)) throw new Error("File storage is not set up on this server, so save_response cannot be used");
  const getSeconds = seconds(e.UPLOAD_GET_SECONDS, GET_DEFAULT, GET_MAX);
  const key = `${UPLOAD_PREFIX}${crypto.randomUUID()}/${safeName(a.filename)}`;
  const r = await client(e).fetch(objectUrl(e, key), {
    method: "PUT",
    headers: { "content-type": a.contentType, "if-none-match": "*" },
    body: bytes,
    signal: AbortSignal.timeout(60_000),
  });
  if (!r.ok) throw new Error(`Could not save the response to storage (status ${r.status})`);
  const [getUrl, autoDelete] = await Promise.all([presign(e, "GET", key, getSeconds), autoDeleteStatus(e)]);
  return {
    download_url: getUrl,
    expires_in_seconds: getSeconds,
    key,
    bytes: bytes.length,
    content_type: a.contentType,
    auto_delete: autoDelete,
    note: "Anyone with the link can read the file until it expires. To send it to another API, pass the URL as body_source or a multipart file's source.",
  };
}
