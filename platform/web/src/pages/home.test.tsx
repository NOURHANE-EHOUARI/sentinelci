import { fireEvent, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { fakeApi, renderAt } from "../test-utils";

const METRICS =
  'sentinel_findings_open{priority="P0",category="SCA"} 3\n' +
  'sentinel_findings_open{priority="P1",category="SAST"} 2\n' +
  'sentinel_findings_open{priority="P3",category="SCA"} 4\n';

describe("Home", () => {
  it("opens on the home page and links to the console", async () => {
    fakeApi({ "/metrics": { body: METRICS } });
    renderAt("/");
    expect((await screen.findByRole("heading", { level: 1 })).textContent).toContain("ships only what it can prove");
    expect(screen.getByRole("link", { name: /Open the console/ }).getAttribute("href")).toBe("/overview");
    expect(screen.getByRole("link", { name: "Overview" }).getAttribute("href")).toBe("/overview");
  });

  it("shows the live numbers from /metrics", async () => {
    fakeApi({ "/metrics": { body: METRICS } });
    renderAt("/");
    expect((await screen.findByTestId("live-open")).textContent).toBe("9");
    expect(screen.getByTestId("live-p0").textContent).toBe("3");
    expect(screen.getByTestId("live-families").textContent).toBe("2");
  });

  it("says when nothing is recorded yet rather than show zeros", async () => {
    fakeApi({ "/metrics": { body: "" } });
    renderAt("/");
    expect(await screen.findByText(/No release run of the default branch/)).toBeTruthy();
    expect(screen.queryByTestId("live-open")).toBeNull();
  });

  it("plays each scenario to its documented outcome", async () => {
    fakeApi({ "/metrics": { body: METRICS } });
    renderAt("/");
    expect((await screen.findByTestId("outcome")).textContent).toContain("Signed. It ships.");

    fireEvent.click(screen.getByRole("button", { name: "Tampered scanner" }));
    expect(screen.getByTestId("outcome").textContent).toContain("SC-010");
    expect(screen.getByTestId("step-integrity").dataset.state).toBe("fail");
    expect(screen.getByTestId("step-sign").dataset.state).toBe("skip");

    fireEvent.click(screen.getByRole("button", { name: "P0 finding" }));
    expect(screen.getByTestId("outcome").textContent).toContain("SC-002");
    expect(screen.getByTestId("step-score").dataset.state).toBe("ok");
    expect(screen.getByTestId("step-decide").dataset.state).toBe("fail");
  });
});
