import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { constants } from "node:fs";
import { mkdir, lstat, open, realpath, rm } from "node:fs/promises";
import { isAbsolute, join, relative, resolve } from "node:path";
import { OwnedFileHandle } from "../../filesystem/OwnedFileHandle.js";
import type { SqliteStore } from "../storage/sqliteStore.js";

const DEFAULT_MAX_ARTIFACT_BYTES = 50 * 1024 * 1024;
const SAFE_MEDIA_TYPES = new Set([
  "application/json",
  "application/octet-stream",
  "application/pdf",
  "text/plain",
  "image/png",
  "image/jpeg",
  "image/webp",
  "application/zip",
]);

export interface ArtifactMetadata {
  readonly id: string;
  readonly jobId: string;
  readonly filename: string;
  readonly mediaType: string;
  readonly byteLength: number;
  readonly sha256: string;
  readonly createdAt: string;
  readonly expiresAt?: string;
}

export interface ArtifactStoreOptions {
  readonly directory: string;
  readonly maxArtifactBytes?: number;
}

interface ArtifactRow {
  id: string;
  job_id: string;
  storage_key: string;
  filename: string;
  media_type: string;
  byte_length: number;
  sha256: string;
  created_at: string;
  expires_at: string | null;
}

const toMetadata = (row: ArtifactRow): ArtifactMetadata => ({
  id: row.id,
  jobId: row.job_id,
  filename: row.filename,
  mediaType: row.media_type,
  byteLength: row.byte_length,
  sha256: row.sha256,
  createdAt: row.created_at,
  ...(row.expires_at ? { expiresAt: row.expires_at } : {}),
});

const safeFilename = (value: string): string => {
  const name = value
    .replace(/[\\/\u0000-\u001f\u007f]/gu, "_")
    .trim()
    .slice(0, 180);
  return name.length > 0 && name !== "." && name !== ".."
    ? name
    : "artifact.bin";
};

const digest = (value: Uint8Array): Buffer =>
  createHash("sha256").update(value).digest();

export class ArtifactStore {
  readonly #directory: string;
  readonly #maxBytes: number;

  private constructor(
    private readonly store: SqliteStore,
    directory: string,
    maxBytes: number,
  ) {
    this.#directory = directory;
    this.#maxBytes = maxBytes;
  }

  static async open(
    store: SqliteStore,
    options: ArtifactStoreOptions,
  ): Promise<ArtifactStore> {
    if (!isAbsolute(options.directory)) {
      throw new Error("Artifact directory must be an absolute path");
    }
    const directory = resolve(options.directory);
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink()) {
      throw new Error(
        "Artifact directory must be a real directory, not a symlink",
      );
    }
    const canonical = await realpath(directory);
    return new ArtifactStore(
      store,
      canonical,
      Math.max(
        1,
        Math.min(
          options.maxArtifactBytes ?? DEFAULT_MAX_ARTIFACT_BYTES,
          DEFAULT_MAX_ARTIFACT_BYTES,
        ),
      ),
    );
  }

  async put(input: {
    readonly jobId: string;
    readonly filename: string;
    readonly mediaType: string;
    readonly bytes: Uint8Array;
    readonly expiresAt?: string;
  }): Promise<ArtifactMetadata> {
    if (input.bytes.byteLength > this.#maxBytes) {
      throw new Error("Artifact exceeds the configured size limit");
    }
    const mediaType = input.mediaType.split(";")[0]?.trim().toLowerCase() ?? "";
    if (!SAFE_MEDIA_TYPES.has(mediaType)) {
      throw new Error("Artifact media type is not allowed");
    }
    if (input.expiresAt && !Number.isFinite(Date.parse(input.expiresAt))) {
      throw new Error("Artifact expiry must be a valid timestamp");
    }

    const id = randomUUID();
    const storageKey = `${id}.blob`;
    const path = join(this.#directory, storageKey);
    const bytes = Buffer.from(input.bytes);
    const hash = digest(bytes).toString("hex");
    const createdAt = new Date().toISOString();
    const filename = safeFilename(input.filename);
    const owner = new OwnedFileHandle(
      await open(
        path,
        constants.O_CREAT |
          constants.O_EXCL |
          constants.O_WRONLY |
          constants.O_NOFOLLOW,
        0o600,
      ),
    );
    const file = owner.handle;
    try {
      await file.writeFile(bytes);
      await file.sync();
    } catch (error) {
      await owner.close();
      await rm(path, { force: true });
      throw error;
    }
    await owner.close();

    try {
      this.store.database
        .prepare(
          "INSERT INTO artifacts(id, job_id, storage_key, filename, media_type, byte_length, sha256, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .run(
          id,
          input.jobId,
          storageKey,
          filename,
          mediaType,
          bytes.byteLength,
          hash,
          createdAt,
          input.expiresAt ?? null,
        );
      this.store.audit({
        actor: "worker",
        eventType: "artifact.created",
        subjectId: id,
        details: {
          jobId: input.jobId,
          byteLength: bytes.byteLength,
          mediaType,
        },
      });
    } catch (error) {
      await rm(path, { force: true });
      throw error;
    }

    return {
      id,
      jobId: input.jobId,
      filename,
      mediaType,
      byteLength: bytes.byteLength,
      sha256: hash,
      createdAt,
      ...(input.expiresAt ? { expiresAt: input.expiresAt } : {}),
    };
  }

  async read(
    id: string,
  ): Promise<{ readonly metadata: ArtifactMetadata; readonly bytes: Buffer }> {
    const row = this.store.database
      .prepare("SELECT * FROM artifacts WHERE id = ?")
      .get(id) as ArtifactRow | undefined;
    if (!row) throw new Error("Artifact not found");
    if (row.expires_at && Date.parse(row.expires_at) <= Date.now()) {
      throw new Error("Artifact has expired");
    }
    const path = resolve(this.#directory, row.storage_key);
    const relativePath = relative(this.#directory, path);
    if (
      relativePath.length === 0 ||
      relativePath === ".." ||
      relativePath.startsWith(
        `..${process.platform === "win32" ? "\\" : "/"}`,
      ) ||
      isAbsolute(relativePath)
    ) {
      throw new Error("Invalid artifact storage key");
    }
    const owner = new OwnedFileHandle(
      await open(path, constants.O_RDONLY | constants.O_NOFOLLOW),
    );
    const file = owner.handle;
    try {
      const info = await file.stat();
      if (
        !info.isFile() ||
        info.size !== row.byte_length ||
        info.size > this.#maxBytes
      ) {
        throw new Error("Artifact file metadata does not match its record");
      }
      const bytes = await file.readFile();
      const expected = Buffer.from(row.sha256, "hex");
      const actual = digest(bytes);
      if (
        expected.length !== actual.length ||
        !timingSafeEqual(expected, actual)
      ) {
        throw new Error("Artifact integrity verification failed");
      }
      return { metadata: toMetadata(row), bytes };
    } finally {
      await owner.close();
    }
  }
}
