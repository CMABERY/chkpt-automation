import { execFile } from "node:child_process";
import { lstatSync, realpathSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";

const run = promisify(execFile);
const type = "chkpt.files.v1";
const uuid = /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/;
const sha256 = /^[a-f0-9]{64}$/;

// Only our own error messages may enter a notification or provider-visible result.
// In particular, execFile errors can include arbitrary child stdout/stderr.
class CaptureError extends Error {}
function failure(error) {
	return "File checkpoint failed: " + (error instanceof CaptureError ? error.message : "local checkpoint or journal I/O error");
}

function enrolled(ctx) {
	if (ctx.agent.kind !== "main") return;
	const id = ctx.sessionManager.getSessionId();
	if (!uuid.test(id)) return;
	const store = process.env.CHKPT_STORE || join(process.env.XDG_STATE_HOME || join(homedir(), ".local/state"), "chkpt-automation");
	if (!isAbsolute(store)) throw new CaptureError("checkpoint store must be absolute");
	const registration = lstatSync(join(store, "enrolled", id + ".json"), { throwIfNoEntry: false, bigint: true });
	if (!registration) return;
	if (!registration.isFile()) throw new CaptureError("invalid session enrollment");
	return { id, dev: registration.dev, ino: registration.ino };
}

async function cli(args, signal) {
	try {
		const path = process.env.CHKPT_CLI || join(dirname(realpathSync(fileURLToPath(import.meta.url))), "chkpt");
		if (!isAbsolute(path)) throw new CaptureError("CHKPT_CLI must be absolute");
		const { stdout } = await run(path, args, { signal, encoding: "utf8", maxBuffer: 65536 });
		return JSON.parse(stdout);
	} catch (error) {
		if (error instanceof CaptureError) throw error;
		throw new CaptureError(args[0] + " failed (no verified archive receipt)");
	}
}

async function capture(pi, ctx, { id, dev, ino }, label, signal) {
	const sm = ctx.sessionManager;
	const journal = sm.getSessionFile();
	if (!journal || !isAbsolute(journal)) throw new CaptureError("a persistent local OMP journal is required");
	const parent = sm.getLeafId();
	function stillCurrent(binding) {
		signal?.throwIfAborted();
		const scope = enrolled(ctx);
		if (scope?.id !== id || scope.dev !== dev || scope.ino !== ino || sm.getSessionFile() !== journal) {
			throw new CaptureError("session or enrollment changed during capture");
		}
		const leaf = sm.getLeafId();
		if (binding === undefined ? leaf !== parent : leaf !== binding && !sm.getBranch().some(e => e.id === binding)) {
			throw new CaptureError("active OMP branch changed during capture");
		}
	}
	const prepared = await cli(["prepare", id], signal);
	if (typeof prepared?.capture_id !== "string" || !/^[0-9a-f]{32}$/.test(prepared.capture_id) ||
		typeof prepared.files_sha256 !== "string" || !sha256.test(prepared.files_sha256)) {
		throw new CaptureError("invalid prepare receipt");
	}
	const { capture_id, files_sha256 } = prepared;
	stillCurrent();
	// appendEntry is synchronous but returns void. Inspect and authenticate its new
	// leaf in the same JS turn, before another event can change the active branch.
	pi.appendEntry(type, { capture_id, files_sha256, label });
	const entry = sm.getLeafEntry();
	if (entry?.type !== "custom" || entry.customType !== type || entry.data?.capture_id !== capture_id ||
		entry.data.files_sha256 !== files_sha256 || entry.data.label !== label || !entry.id || entry.parentId !== parent) {
		throw new CaptureError("OMP did not append the binding entry");
	}
	// Also materializes a new journal which has never had an assistant message.
	// seal checks the actual serialized entry; an in-memory entry is not a receipt.
	await sm.ensureOnDisk();
	stillCurrent(entry.id);
	const sealed = await cli(["seal", id, capture_id, journal, entry.id], signal);
	if (sealed?.session_id !== id || sealed.event_id !== entry.id || sealed.parent_id !== parent ||
		sealed.capture_id !== capture_id || sealed.files_sha256 !== files_sha256 ||
		typeof sealed.journal_sha256 !== "string" || !sha256.test(sealed.journal_sha256) ||
		typeof sealed.sha256 !== "string" || !sha256.test(sealed.sha256) ||
		typeof sealed.archive !== "string" || !isAbsolute(sealed.archive)) {
		throw new CaptureError("invalid seal receipt");
	}
	stillCurrent(entry.id);
	return { archive: sealed.archive, sha256: sealed.sha256, event_id: entry.id };
}

// The mounted checkpoint's individual child result is not a tree checkpoint.
// OMP commits the last successful checkpoint-domain execute dispatch on the
// top-level Bash result, even when Bash itself failed. Help does not count.
function checkpointLabel(event) {
	if (event.parentToolCallId !== undefined) return;
	if (event.toolName === "checkpoint") {
		if (!event.isError) return event.details?.goal ?? event.input?.goal ?? "checkpoint";
	} else if (event.toolName === "bash" && Array.isArray(event.details?.toolCommands)) {
		const commands = event.details.toolCommands;
		for (let i = commands.length - 1; i >= 0; i--) {
			const cmd = commands[i];
			if (cmd?.mode !== "execute" || cmd.exitCode !== 0 ||
				(cmd.args !== undefined && (!cmd.args || typeof cmd.args !== "object" || Array.isArray(cmd.args)))) continue;
			if (cmd.tool === "rewind") return;
			if (cmd.tool === "checkpoint") return cmd.inner?.goal ?? cmd.args?.goal ?? "checkpoint";
		}
	}
}

export default function checkpointFiles(pi) {
	// On switch, OMP keeps the runner (there is no unregisterCommand API).
	// Never rely on registration as authorization or cache an enrollment root.
	function activate(_event, ctx) {
		if (!enrolled(ctx)) return;
		pi.registerCommand("checkpoint", {
			description: "Save a recoverable file checkpoint [label]",
			async handler(args, current) {
				try {
					const scope = enrolled(current);
					if (!scope) throw new CaptureError("this main session is not enrolled");
					const receipt = await capture(pi, current, scope, args.trim() || "checkpoint");
					current.ui.notify("File checkpoint: " + receipt.archive + "\nSHA-256: " + receipt.sha256, "info");
				} catch (error) {
					const message = failure(error);
					current.ui.notify(message, "error");
					throw new Error(message);
				}
			},
		});
	}
	pi.on("session_start", activate);
	pi.on("session_switch", activate);

	pi.on("tool_result", async (event, ctx) => {
		if (ctx.agent.kind !== "main") return;
		const label = checkpointLabel(event);
		if (label === undefined) return;
		let timer;
		try {
			const scope = enrolled(ctx);
			if (!scope) return;
			// OMP drops tool_result overrides that time out (30s in 19.4.11).
			// Fail closed first, including when the OMP disk barrier itself stalls.
			const controller = new AbortController();
			const limit = new Promise((_, reject) => {
				timer = setTimeout(() => {
					controller.abort();
					reject(new CaptureError("native checkpoint capture exceeded its time limit"));
				}, 24000);
			});
			const receipt = await Promise.race([capture(pi, ctx, scope, label, controller.signal), limit]);
			return { details: { ...event.details, file_checkpoint: receipt }, isError: event.isError };
		} catch (error) {
			const message = failure(error);
			// isError alone does NOT suppress a successful mounted checkpoint:
			// OMP inspects toolCommands independently of the outer result status.
			const details = { ...event.details, file_checkpoint_error: message };
			if (event.toolName === "bash") {
				details.toolCommands = details.toolCommands.filter(cmd =>
					cmd?.mode !== "execute" || cmd.exitCode !== 0 || (cmd.tool !== "checkpoint" && cmd.tool !== "rewind"));
			}
			return { isError: true, details, content: [{ type: "text", text: message }] };
		} finally {
			clearTimeout(timer);
		}
	});
}
