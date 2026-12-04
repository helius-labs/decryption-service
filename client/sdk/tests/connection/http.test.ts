// Covers INV-11 (invalid UTF-8 bodies), INV-28 (streaming response byte ceiling), and
// INV-29 (stalled response stream abort and cancelled caller isolation).

import { expect, it, vi } from "vitest";
import { fetchWithSignal, readBoundedText } from "../../src/connection/http.js";

/** A body served one chunk per read, so the test sees how far the reader went. */
function chunked(chunks: readonly Uint8Array[]) {
  let next = 0;
  const pull = vi.fn((controller: ReadableStreamDefaultController<Uint8Array>) => {
    if (next < chunks.length) controller.enqueue(chunks[next++]!);
    else controller.close();
  });
  const cancel = vi.fn();
  return { pull, cancel, response: new Response(new ReadableStream({ pull, cancel }, { highWaterMark: 0 })) };
}

it("stops reading a chunked body at the first chunk past the byte ceiling", async () => {
  const chunk = new Uint8Array(600).fill(0x20);
  const over = chunked([chunk, chunk, chunk]);
  await expect(readBoundedText(over.response, 1024)).rejects.toMatchObject({ code: "ResponseTooLarge" });
  expect(over.pull).toHaveBeenCalledTimes(2);
  expect(over.cancel).toHaveBeenCalledOnce();

  const exact = chunked([chunk, chunk.subarray(0, 424)]);
  await expect(readBoundedText(exact.response, 1024)).resolves.toHaveLength(1024);
});

it("rejects a body that is not valid UTF-8 instead of repairing it", async () => {
  const body = Uint8Array.of(0x22, 0xff, 0x22);
  await expect(readBoundedText(new Response(body), 16)).rejects.toMatchObject({
    code: "InvalidCanonicalJson",
  });
});

it("stops a stalled response body even if stream cancellation never resolves", async () => {
  const controller = new AbortController();
  const cancel = vi.fn(() => new Promise<void>(() => {}));
  const response = new Response(new ReadableStream({ pull() {}, cancel }));
  const pending = readBoundedText(response, 1024, controller.signal);
  const rejected = expect(pending).rejects.toThrow("cancelled");
  controller.abort(new Error("cancelled"));
  await rejected;
  expect(cancel).toHaveBeenCalledOnce();
});

it("cancels a response returned by a transport after its caller has left", async () => {
  const controller = new AbortController();
  let finish!: (response: Response) => void;
  const transport = { fetch: vi.fn(() => new Promise<Response>((resolve) => { finish = resolve; })) };
  const pending = fetchWithSignal(transport, new URL("https://tvc.example"), undefined, controller.signal);
  const rejected = expect(pending).rejects.toThrow("cancelled");
  controller.abort(new Error("cancelled"));
  await rejected;
  const cancel = vi.fn();
  finish(new Response(new ReadableStream({ cancel })));
  await new Promise((resolve) => setTimeout(resolve, 0));
  expect(cancel).toHaveBeenCalledOnce();
});

it("does not request or read a body for an already cancelled caller", async () => {
  const transport = { fetch: vi.fn() };
  const signal = AbortSignal.abort(new Error("cancelled"));
  await expect(fetchWithSignal(transport, new URL("https://tvc.example"), undefined, signal)).rejects.toThrow("cancelled");
  expect(transport.fetch).not.toHaveBeenCalled();
});
