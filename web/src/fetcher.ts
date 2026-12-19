// The network seam: every request this package makes goes through the caller's fetcher, so a
// page can route Intel's and NVIDIA's services through its own relay. The requests carry public
// collateral addresses (FMSPC, CA type) and the GPU evidence with its challenge, nothing else.

/** The subset of a ``fetch`` Response this package reads (``body`` is read with a bound when
 * present, else ``arrayBuffer()``). */
export interface FetchResponse {
  status: number;
  headers: { get(name: string): string | null };
  body?: ReadableStream<Uint8Array> | null;
  arrayBuffer(): Promise<ArrayBuffer>;
}

export interface FetchInit {
  method: "GET" | "POST";
  headers?: Record<string, string>;
  body?: Uint8Array;
  signal?: AbortSignal;
}

/** A ``fetch``-compatible function: ``(url, init) => fetch(rewrite(url), init)``, for example. */
export type Fetcher = (url: string, init: FetchInit) => Promise<FetchResponse>;

export class FetchFailed extends Error {}

export interface Fetched {
  status: number;
  headers: { get(name: string): string | null };
  body: Uint8Array;
}

/** One request through the fetcher, its body read up to ``limit`` bytes. */
export async function request(fetcher: Fetcher, url: string, init: FetchInit, limit: number): Promise<Fetched> {
  let response: FetchResponse;
  try {
    response = await fetcher(url, init);
  } catch (error) {
    throw new FetchFailed(`${init.method} ${url.split("?")[0]} failed (${(error as Error).name})`);
  }
  const tooLarge = () => new FetchFailed(`${url.split("?")[0]} answered more than ${limit} bytes`);
  let body: Uint8Array;
  try {
    if (response.body) {
      // Read up to the bound and stop: a larger answer is never held in memory whole.
      const reader = response.body.getReader();
      const parts: Uint8Array[] = [];
      let length = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        length += value.length;
        if (length > limit) {
          await reader.cancel().catch(() => undefined);
          throw tooLarge();
        }
        parts.push(value);
      }
      body = new Uint8Array(length);
      let offset = 0;
      for (const part of parts) {
        body.set(part, offset);
        offset += part.length;
      }
    } else {
      body = new Uint8Array(await response.arrayBuffer());
    }
  } catch (error) {
    if (error instanceof FetchFailed) throw error;
    throw new FetchFailed(`${init.method} ${url.split("?")[0]} failed reading its body (${(error as Error).name})`);
  }
  if (body.length > limit) throw tooLarge();
  return { status: response.status, headers: response.headers, body };
}
