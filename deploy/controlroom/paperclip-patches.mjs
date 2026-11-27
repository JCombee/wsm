// Small patches to Paperclip's server in the control room image (plan E11,
// ADR 0026). They close gap 1 of spike 07: a control room never runs
// workspace commands (CLAUDE.md invariant 12). Paperclip would otherwise run
// them as local processes in the control room:
// - runtime services, from the board's routes or at the start of a run;
// - workspace jobs, and provision, teardown and seed commands, including a
//   repository's own scripts/provision-worktree.sh;
// - the repair action, which runs a Paperclip CLI from the workspace.
//
//   node paperclip-patches.mjs SERVER_PACKAGE_DIR
//
// Every patched file must have exactly the content it had in the pinned
// Paperclip version (its sha256), and every anchor must occur exactly once.
// Otherwise the script fails, and so does the image build: a new Paperclip
// version needs these patches checked and their hashes renewed (CLAUDE.md:
// re-test each patch on every Paperclip upgrade).
import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

// The Paperclip version these patches were checked against. A test keeps it
// equal to internal/controlroom.PaperclipVersion.
const VERSION = "2026.1117.0";

const MARK = "wsm: workspace commands never run in a control room (CLAUDE.md invariant 12).";
const MESSAGE = "Workspace commands do not run in a wsm control room. Run them through an agent task in a sandbox.";

const refuseRoute = (indent) =>
	`\n${indent}// ${MARK}\n` +
	`${indent}res.status(422).json({ error: ${JSON.stringify(MESSAGE)}, code: "wsm_workspace_commands_disabled" });\n` +
	`${indent}return;`;

const patches = [
	{
		file: "dist/routes/execution-workspaces.js",
		sha256: "1e6070ae891776305eceadaed45bd83a14bb29082c8e8ebc0cbef8246f730dd3",
		hunks: [
			{
				// handleExecutionWorkspaceRuntimeCommand: start, stop, restart,
				// repair and run of an execution workspace's commands.
				anchor:
					'        if (action !== "start" && action !== "stop" && action !== "restart" && action !== "repair" && action !== "run") {\n' +
					'            res.status(404).json({ error: "Workspace command action not found" });\n' +
					"            return;\n" +
					"        }",
				append: refuseRoute("        "),
			},
		],
	},
	{
		file: "dist/routes/projects.js",
		sha256: "5dce4d4ab27dab0c528b78022e7de24ca4c15c7636f2ed1a6566cdb901c20564",
		hunks: [
			{
				// handleProjectWorkspaceRuntimeCommand: the same for a project
				// workspace.
				anchor:
					'        if (action !== "start" && action !== "stop" && action !== "restart" && action !== "run") {\n' +
					'            res.status(404).json({ error: "Workspace command action not found" });\n' +
					"            return;\n" +
					"        }",
				append: refuseRoute("        "),
			},
		],
	},
	{
		file: "dist/services/workspace-runtime.js",
		sha256: "5337405731d1fb21c80c460f79b531f66456b777df2e3f765c7a54b87d9bea8b",
		hunks: [
			{
				// A run whose workspace config holds services fails, the way
				// Paperclip already refuses them on remote workspace storage.
				anchor:
					"    if (persistedWorkspace.remote) {\n" +
					"        if (rawServices.length > 0) {",
				prepend:
					`    // ${MARK}\n` +
					"    if (rawServices.length > 0) {\n" +
					`        throw new WorkspaceRuntimeValidationFailure(${JSON.stringify(MESSAGE)}, { reason: "wsm_workspace_commands_disabled" });\n` +
					"    }\n",
			},
			{
				// The backstop: every shell command of a workspace (services,
				// jobs, provision, teardown, seed) gets its shell here.
				anchor: "export function resolveShell() {",
				append: `\n    // ${MARK}\n    throw new Error(${JSON.stringify(MESSAGE)});`,
			},
		],
	},
];

const root = process.argv[2];
if (!root || process.argv.length !== 3) {
	console.error("usage: node paperclip-patches.mjs SERVER_PACKAGE_DIR");
	process.exit(2);
}

const count = (text, needle) => text.split(needle).length - 1;

const version = JSON.parse(readFileSync(path.join(root, "package.json"), "utf8")).version;
if (version !== VERSION) {
	console.error(`@paperclipai/server is ${version}; these patches were checked against ${VERSION}`);
	process.exit(1);
}

for (const p of patches) {
	const file = path.join(root, p.file);
	let text = readFileSync(file, "utf8");
	const sum = createHash("sha256").update(text).digest("hex");
	if (sum !== p.sha256) {
		console.error(`${p.file}: sha256 ${sum}, want ${p.sha256}; check the patches against this Paperclip version`);
		process.exit(1);
	}
	for (const h of p.hunks) {
		const n = count(text, h.anchor);
		if (n !== 1) {
			console.error(`${p.file}: anchor found ${n} times, want 1: ${JSON.stringify(h.anchor.slice(0, 80))}`);
			process.exit(1);
		}
		text = text.replace(h.anchor, () => (h.prepend ?? "") + h.anchor + (h.append ?? ""));
	}
	const marks = count(text, MARK);
	if (marks !== p.hunks.length) {
		console.error(`${p.file}: ${marks} patch marks after patching, want ${p.hunks.length}`);
		process.exit(1);
	}
	writeFileSync(file, text);
	console.log(`${p.file}: ${p.hunks.length} hunk(s), ${p.sha256.slice(0, 12)} -> ${createHash("sha256").update(text).digest("hex").slice(0, 12)}`);
}
