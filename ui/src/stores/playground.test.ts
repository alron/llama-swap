import { get } from "svelte/store";
import { describe, expect, it } from "vitest";
import { uiConfig } from "./api";
import {
  playgroundTabs,
  resetUnknownPlaygroundTab,
  selectedPlaygroundTab,
  visiblePlaygroundTabs,
  type PlaygroundTab,
} from "./playground";

// "docs" was the Help tab. It is a page of its own now, so a browser that
// still has it stored would open the Playground on a tab that no longer
// exists: every panel hidden, and a header reading "Playground /".
const removedTab = "docs" as unknown as PlaygroundTab;

describe("selectedPlaygroundTab", () => {
  it("falls back to the first tab when the stored one was removed", () => {
    selectedPlaygroundTab.set(removedTab);
    resetUnknownPlaygroundTab();
    expect(get(selectedPlaygroundTab)).toBe(playgroundTabs[0].id);
  });

  it("leaves a tab that still exists alone", () => {
    selectedPlaygroundTab.set("rerank");
    resetUnknownPlaygroundTab();
    expect(get(selectedPlaygroundTab)).toBe("rerank");
  });

  it("no longer offers Help as a tab", () => {
    expect(playgroundTabs.map((tab) => tab.id)).not.toContain("docs");
    expect(playgroundTabs.map((tab) => tab.label)).not.toContain("Help");
  });
});

describe("visiblePlaygroundTabs", () => {
  it("leaves out Realtime for a key auth.access limits", () => {
    const config = get(uiConfig);
    try {
      expect(get(visiblePlaygroundTabs).map((tab) => tab.id)).toContain("realtime");
      uiConfig.set({ ...config, auth: { formLogin: false, limited: true } });
      const ids = get(visiblePlaygroundTabs).map((tab) => tab.id);
      expect(ids).not.toContain("realtime");
      expect(ids).toContain("chat");
    } finally {
      uiConfig.set(config);
    }
  });
});
