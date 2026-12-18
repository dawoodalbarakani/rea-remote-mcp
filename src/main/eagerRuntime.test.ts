import { getEventListeners } from "node:events";
import { expect, it, vi } from "vitest";
import { phaseGate } from "../../tests/support/lifecycleHarness.js";
import { runEager } from "./eagerRuntime.js";

it("does not start serving after the outer owner cancels during startup", async () => {
  const owner = new AbortController();
  owner.signal.addEventListener("abort", (event) => {
    event.stopImmediatePropagation();
  });
  const serve = vi.fn(async () => ({ close: async () => {} }));
  const code = await runEager({
    env: {},
    transport: "http",
    startupSignal: owner.signal,
    captureShutdown: () => owner.abort(new Error("outer owner closed")),
    registerShutdown: () => () => {},
    writeStderr: () => {},
    setExitCode: () => {},
    serve,
  });
  expect(serve).not.toHaveBeenCalled();
  expect(code).toBe(0);
});

it("closes a late transport after suppressed outer startup cancellation", async () => {
  const owner = new AbortController();
  owner.signal.addEventListener(
    "abort",
    (event) => event.stopImmediatePropagation(),
    { once: true },
  );
  const reason = new Error("outer owner closed");
  const publication = phaseGate<AbortSignal | undefined>();
  const close = vi.fn(async () => {});
  let shutdown: (() => Promise<void>) | undefined;
  const running = runEager({
    env: {},
    transport: "http",
    startupSignal: owner.signal,
    captureShutdown: (stop) => {
      shutdown = stop;
    },
    registerShutdown: () => () => {},
    writeStderr: () => {},
    setExitCode: () => {},
    loadOptionalProviders: async () => ({}),
    serve: async (_factory, options) => {
      await publication.hold(options?.signal);
      return { close };
    },
  });
  try {
    const signal = await publication.reached(running, "transport startup");
    owner.abort(reason);
    expect(signal?.reason).toBe(reason);
    expect(close).not.toHaveBeenCalled();
    publication.release();
    await expect(running).resolves.toBe(0);
    expect(close).toHaveBeenCalledTimes(1);
    expect(getEventListeners(owner.signal, "abort")).toEqual([]);
  } finally {
    publication.release();
    await running.catch(() => undefined);
    await shutdown?.();
  }
});

it("starts the remote listener with the same session and closes both transports", async () => {
  const remoteRuntimeClose = vi.fn();
  const remoteRuntime = {
    close: remoteRuntimeClose,
  } as unknown as Awaited<
    ReturnType<
      NonNullable<
        import("./types.js").RuntimeDependencies["createRemotePlatformRuntime"]
      >
    >
  >;
  const remoteHttpClose = vi.fn(async () => {
    remoteRuntimeClose();
  });
  const remotePrepareShutdown = vi.fn(async () => {});
  const remoteOptions: Parameters<
    NonNullable<
      import("./types.js").RuntimeDependencies["startRemotePlatformHttp"]
    >
  >[0][] = [];
  const createRemotePlatformRuntime = vi.fn(async () => remoteRuntime);
  const startRemotePlatformHttp = vi.fn(async (options) => {
    remoteOptions.push(options);
    return {
      url: "https://remote.example.test/mcp",
      prepareShutdown: remotePrepareShutdown,
      close: remoteHttpClose,
    };
  });
  const localClose = vi.fn(async () => {});
  let localSession: unknown;
  let shutdown: (() => Promise<void>) | undefined;
  const createServer = vi.fn((source) => {
    if (source.kind === "session") localSession = source.session;
    return {} as ReturnType<
      NonNullable<import("./types.js").RuntimeDependencies["createServer"]>
    >;
  });

  const code = await runEager({
    env: {
      REA_REMOTE_PLATFORM_ENABLED: "true",
      REA_REMOTE_PLATFORM_PORT: "43127",
      REA_REMOTE_PLATFORM_ISSUER: "https://remote.example.test",
      REA_REMOTE_PLATFORM_RESOURCE: "https://remote.example.test/mcp",
      REA_REMOTE_PLATFORM_DATABASE_PATH: "/tmp/rea-eager-test.sqlite",
      REA_REMOTE_PLATFORM_ARTIFACT_DIRECTORY: "/tmp/rea-eager-artifacts",
    },
    transport: "http",
    captureShutdown: (stop) => {
      shutdown = stop;
    },
    registerShutdown: () => () => {},
    writeStderr: () => {},
    setExitCode: () => {},
    createServer,
    closeServer: async () => {},
    createRemotePlatformRuntime,
    startRemotePlatformHttp,
    loadOptionalProviders: async () => ({}),
    serve: async (factory) => {
      await factory({} as never);
      return { close: localClose };
    },
  });

  expect(code).toBe(0);
  expect(createRemotePlatformRuntime).toHaveBeenCalledOnce();
  expect(startRemotePlatformHttp).toHaveBeenCalledOnce();
  expect(createServer).toHaveBeenCalledOnce();
  expect(remoteOptions[0]?.source.kind).toBe("session");
  if (remoteOptions[0]?.source.kind === "session") {
    expect(remoteOptions[0].source.session).toBe(localSession);
  }
  await shutdown?.();
  expect(remotePrepareShutdown).toHaveBeenCalledOnce();
  expect(remoteHttpClose).toHaveBeenCalledOnce();
  expect(remoteRuntimeClose).toHaveBeenCalledOnce();
  expect(localClose).toHaveBeenCalledOnce();
});

it("closes the remote listener and runtime when local MCP transport startup fails", async () => {
  const remoteRuntimeClose = vi.fn();
  const remoteHttpClose = vi.fn(async () => {
    remoteRuntimeClose();
  });
  let shutdown: (() => Promise<void>) | undefined;
  const remoteRuntime = {
    close: remoteRuntimeClose,
  } as unknown as Awaited<
    ReturnType<
      NonNullable<
        import("./types.js").RuntimeDependencies["createRemotePlatformRuntime"]
      >
    >
  >;
  const code = await runEager({
    env: {
      REA_REMOTE_PLATFORM_ENABLED: "true",
      REA_REMOTE_PLATFORM_PORT: "43128",
      REA_REMOTE_PLATFORM_ISSUER: "https://remote.example.test",
      REA_REMOTE_PLATFORM_RESOURCE: "https://remote.example.test/mcp",
      REA_REMOTE_PLATFORM_DATABASE_PATH: "/tmp/rea-eager-failure.sqlite",
      REA_REMOTE_PLATFORM_ARTIFACT_DIRECTORY:
        "/tmp/rea-eager-failure-artifacts",
    },
    transport: "http",
    captureShutdown: (stop) => {
      shutdown = stop;
    },
    registerShutdown: () => () => {},
    writeStderr: () => {},
    setExitCode: () => {},
    createRemotePlatformRuntime: async () => remoteRuntime,
    startRemotePlatformHttp: async () => ({
      url: "https://remote.example.test/mcp",
      prepareShutdown: async () => {},
      close: remoteHttpClose,
    }),
    loadOptionalProviders: async () => ({}),
    serve: async () => {
      throw new Error("local listener failed");
    },
  });

  expect(code).toBe(1);
  expect(remoteHttpClose).toHaveBeenCalledOnce();
  await shutdown?.();
  expect(remoteHttpClose).toHaveBeenCalledOnce();
  expect(remoteRuntimeClose).toHaveBeenCalledOnce();
});
