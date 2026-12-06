import { render, screen, waitFor } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { CountUp } from "./motion";

function stubMotion(reduce: boolean) {
  vi.stubGlobal("matchMedia", (query: string) => ({ matches: reduce && query.includes("reduce"), media: query }));
}

describe("CountUp", () => {
  it("shows the number at once when the browser cannot say whether motion is welcome", () => {
    render(<span data-testid="n"><CountUp value={277} /></span>);
    expect(screen.getByTestId("n").textContent).toBe("277");
  });

  it("shows the number at once when the user asks for reduced motion", () => {
    stubMotion(true);
    render(<span data-testid="n"><CountUp value={91} /></span>);
    expect(screen.getByTestId("n").textContent).toBe("91");
  });

  it("counts up from zero and ends on the exact number", async () => {
    stubMotion(false);
    render(<span data-testid="n"><CountUp value={106} duration={60} /></span>);
    expect(screen.getByTestId("n").textContent).toBe("0");
    await waitFor(() => expect(screen.getByTestId("n").textContent).toBe("106"));
  });
});
