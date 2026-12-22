import jwt from "jsonwebtoken";

describe("webhook and token unit tests", () => {
  it("decodes a test token fixture", () => {
    const decoded = jwt.decode("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig");
    expect(decoded).toBeDefined();
  });
});
