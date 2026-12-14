export type ModelOptions = { maxOutputTokens?: number; executionId?: string; signal?: AbortSignal };
export type ModelUsage = {
  id: string; provider: string; model: string;
  inputTokens: number | null; outputTokens: number | null;
};
export type ModelEvent =
  | { type: 'delta'; text: string }
  | ({ type: 'done' } & ModelUsage);

export class ModelsClient {
  readonly #base: URL;
  readonly #adapterToken: string;
  readonly #fetch: typeof globalThis.fetch;

  constructor(base: URL, adapterToken: string, fetch: typeof globalThis.fetch) {
    this.#base = base;
    this.#adapterToken = adapterToken;
    this.#fetch = fetch;
  }

  async invoke(name: string, input: string, options: ModelOptions = {}): Promise<ModelUsage & { text: string }> {
    const response = await this.#request('invoke', name, input, options);
    return await response.json() as ModelUsage & { text: string };
  }

  async *stream(name: string, input: string, options: ModelOptions = {}): AsyncGenerator<ModelEvent> {
    const abort = new AbortController();
    try {
      const response = await this.#request('stream', name, input, {
        ...options,
        signal: options.signal ? AbortSignal.any([options.signal, abort.signal]) : abort.signal,
      });
      if (!response.body) throw new Error('Model stream is unavailable.');
      const reader = response.body.pipeThrough(new TextDecoderStream('utf-8', { fatal: true })).getReader();
      try {
        let pending = '';
        let doneReceived = false;
        while (true) {
          const { value, done } = await reader.read();
          if (done) break;
          pending += value;
          let newline = pending.indexOf('\n');
          while (newline >= 0) {
            const line = pending.slice(0, newline);
            pending = pending.slice(newline + 1);
            if (doneReceived || line.length > 1024 * 1024) throw new Error('Invalid model stream.');
            const event = JSON.parse(line) as ModelEvent | { type: 'error' };
            if (event.type === 'error') throw new Error('The selected model could not complete the request.');
            if (event.type !== 'delta' && event.type !== 'done') throw new Error('Invalid model stream.');
            doneReceived = event.type === 'done';
            yield event;
            newline = pending.indexOf('\n');
          }
          if (pending.length > 1024 * 1024) throw new Error('Invalid model stream.');
        }
        if (pending || !doneReceived) throw new Error('Model stream ended before completion.');
      } finally {
        reader.releaseLock();
      }
    } finally {
      abort.abort();
    }
  }

  async #request(operation: 'invoke' | 'stream', name: string, input: string, options: ModelOptions) {
    const timeout = AbortSignal.timeout(70_000);
    const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout;
    const response = await this.#fetch(new URL(`/models/${operation}`, this.#base), {
      method: 'POST',
      redirect: 'error',
      credentials: 'omit',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${this.#adapterToken}` },
      body: JSON.stringify({ name, input, maxOutputTokens: options.maxOutputTokens, executionId: options.executionId }),
      signal,
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`AuthRail model request failed (HTTP ${response.status}).`);
    }
    return response;
  }
}
