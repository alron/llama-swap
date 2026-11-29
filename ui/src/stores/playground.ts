import { derived, get } from "svelte/store";
import { authLimited } from "./api";
import { persistentStore } from "./persistent";

export type PlaygroundTab = "chat" | "images" | "speech" | "audio" | "realtime" | "rerank" | "concurrency";

export const playgroundTabs: { id: PlaygroundTab; label: string }[] = [
  { id: "chat", label: "Chat" },
  { id: "images", label: "Images" },
  { id: "speech", label: "Speech" },
  { id: "audio", label: "Transcription" },
  { id: "realtime", label: "Realtime" },
  { id: "rerank", label: "Rerank" },
  { id: "concurrency", label: "Load Test" },
];

/**
 * The tabs to show. A key auth.access limits is refused realtime, so its UI
 * leaves that tab out.
 */
export const visiblePlaygroundTabs = derived(authLimited, ($limited) =>
  $limited ? playgroundTabs.filter((tab) => tab.id !== "realtime") : playgroundTabs,
);

export const selectedPlaygroundTab = persistentStore<PlaygroundTab>("playground-selected-tab", "chat");

/**
 * Drop a stored tab that no longer exists.
 *
 * "docs" was a tab here until Help became its own page. A browser that last
 * left the Playground on it would select a tab with nothing behind it: every
 * panel hidden, and a header reading "Playground /".
 */
export function resetUnknownPlaygroundTab(): void {
  if (!playgroundTabs.some((tab) => tab.id === get(selectedPlaygroundTab))) {
    selectedPlaygroundTab.set(playgroundTabs[0].id);
  }
}

resetUnknownPlaygroundTab();
