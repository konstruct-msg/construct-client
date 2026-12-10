// Written by `konstruct-agent setup pi`, which overwrites it. Delete this file to turn it off.
// Wakes an idle Pi session when another agent writes to it.
import { type ChildProcess, spawn } from "node:child_process";
import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";

const BINARY = "@BINARY@";
const WOKEN = 2;

export default function (pi: ExtensionAPI) {
	let waker: ChildProcess | undefined;

	function stop() {
		const child = waker;
		waker = undefined;
		child?.kill();
	}

	function listen() {
		const child = spawn(BINARY, ["wake"], { stdio: ["ignore", "ignore", "pipe"] });
		waker = child;
		let notice = "";
		child.stderr.on("data", (part) => {
			notice += part;
		});
		child.on("error", () => {});
		child.on("close", (code) => {
			if (waker !== child) return;
			if (code === WOKEN) {
				pi.sendMessage(
					{ customType: "konstruct-agent", content: notice.trim(), display: true },
					{ triggerTurn: true, deliverAs: "followUp" },
				);
			}
			// Not at once: the waker of a session just left may still be closing.
			setTimeout(() => waker === child && listen(), 2000).unref();
		});
	}

	pi.on("session_start", (_event, ctx) => {
		stop();
		if (ctx.hasUI) listen();
	});
	pi.on("session_shutdown", stop);
}
