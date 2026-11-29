/**
 * Streaming receive sink.
 *
 * Writes incoming chunks straight to OPFS (Origin Private File System) when
 * the browser supports it, so memory usage stays constant no matter how large
 * the file is. Browsers without `createWritable()` (e.g. older iOS Safari)
 * fall back to buffering chunks in memory, which preserves the original
 * behavior.
 */

export type RecvSink = {
	mode: "opfs" | "memory";
	write(chunk: Uint8Array): Promise<void>;
	/** Close the sink and return the received data as a Blob/File. */
	finish(): Promise<Blob>;
	/** Discard partial data (called when a new transfer starts or on error). */
	abort(): Promise<void>;
};

const OPFS_TEMP_NAME = "pairlane-incoming.tmp";

export async function createRecvSink(): Promise<RecvSink> {
	try {
		const dir = await navigator.storage?.getDirectory?.();
		if (dir) {
			const handle = await dir.getFileHandle(OPFS_TEMP_NAME, { create: true });
			const writable = await handle.createWritable();
			return {
				mode: "opfs",
				write: async (chunk) => {
					await writable.write(chunk);
				},
				finish: async () => {
					await writable.close();
					return await handle.getFile();
				},
				abort: async () => {
					try {
						await writable.abort();
					} catch {
						// already closed or aborted; ignore
					}
					try {
						await dir.removeEntry(OPFS_TEMP_NAME);
					} catch {
						// best effort cleanup
					}
				},
			};
		}
	} catch (err) {
		console.warn("[recv] OPFS sink unavailable, using in-memory fallback:", err);
	}

	const chunks: Uint8Array[] = [];
	return {
		mode: "memory",
		write: async (chunk) => {
			chunks.push(chunk);
		},
		finish: async () => new Blob(chunks),
		abort: async () => {
			chunks.length = 0;
		},
	};
}
