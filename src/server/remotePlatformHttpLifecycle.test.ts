import { afterEach, expect, it, vi } from "vitest";

const { serveStreamableHttp } = vi.hoisted(() => ({
  serveStreamableHttp: vi.fn(),
}));

vi.mock("./http/serveStreamableHttp.js", () => ({
  serveStreamableHttp,
}));

import { startRemotePlatformHttp } from "../remote-platform/runtime/startRemotePlatformHttp.js";

const createRuntime = () => ({
  http: {
    routes: [
      {
        method: "GET" as const,
        path: "/health",
        handle: () => Response.json({ ok: true }),
      },
    ],
    authorizeMcpRequest: vi.fn(async () => undefined),
    remoteOAuthScopes: ["rea:read", "rea:execute"] as const,
    remoteOAuthResourceMetadataUrl:
      "https://rea.example/.well-known/oauth-protected-resource/mcp",
  },
  close: vi.fn(),
});

afterEach(() => {
  vi.resetAllMocks();
});

it("passes the remote auth boundary and OAuth metadata into the HTTP listener", async () => {
  const runtime = createRuntime();
  const closeServer = vi.fn(async () => undefined);
  serveStreamableHttp.mockResolvedValue({
    url: "https://rea.example/mcp",
    prepareShutdown: vi.fn(async () => undefined),
    close: closeServer,
  });

  const handle = await startRemotePlatformHttp({
    host: "127.0.0.1",
    port: 0,
    source: { kind: "analysis", analysis: {} } as never,
    runtime,
  });

  expect(serveStreamableHttp).toHaveBeenCalledWith(
    expect.objectContaining({
      host: "127.0.0.1",
      port: 0,
      routes: runtime.http.routes,
      authorizeMcpRequest: runtime.http.authorizeMcpRequest,
      createMcpServer: expect.any(Function),
    }),
  );
  expect(handle.url).toBe("https://rea.example/mcp");

  await handle.close();
  await handle.close();
  expect(closeServer).toHaveBeenCalledTimes(1);
  expect(runtime.close).toHaveBeenCalledTimes(1);
});

it("closes the runtime if HTTP listener startup fails", async () => {
  const runtime = createRuntime();
  const failure = new Error("listener failed");
  serveStreamableHttp.mockRejectedValue(failure);

  await expect(
    startRemotePlatformHttp({
      host: "127.0.0.1",
      port: 0,
      source: { kind: "analysis", analysis: {} } as never,
      runtime,
    }),
  ).rejects.toBe(failure);

  expect(runtime.close).toHaveBeenCalledTimes(1);
});

it("closes the runtime even when HTTP server shutdown rejects", async () => {
  const runtime = createRuntime();
  const failure = new Error("server shutdown failed");
  serveStreamableHttp.mockResolvedValue({
    url: "https://rea.example/mcp",
    close: vi.fn(async () => {
      throw failure;
    }),
  });

  const handle = await startRemotePlatformHttp({
    host: "127.0.0.1",
    port: 0,
    source: { kind: "analysis", analysis: {} } as never,
    runtime,
  });

  await expect(handle.close()).rejects.toBe(failure);
  expect(runtime.close).toHaveBeenCalledTimes(1);
});
