// verifyVmEndpointInstance before loadDcap: the quote row has no verdict and says why, nothing is
// fetched, and the answer is unavailable. Its own file, so that no test has loaded the module.

import { describe, expect, it } from "vitest";
import { dcapLoaded } from "../src/dcap/dcap.js";
import { verifyVmEndpointInstance } from "../src/vmEndpoint.js";
import * as v from "./vmVectors.js";

describe("before loadDcap", () => {
  it("the quote row is unproven with the reason, and nothing is fetched", async () => {
    expect(dcapLoaded()).toBe(false);
    const asked: string[] = [];
    const result = await verifyVmEndpointInstance(
      { listing: v.listingBytes(), endpointId: v.ENDPOINT_ID, instanceId: v.INSTANCE.instance_id, attest: v.attestBody(v.PLAIN), nonce: v.NONCE1 },
      {
        measurementKeys: [v.KEY1],
        machineTypes: ["c3-standard-4"],
        fetcher: async (url) => {
          asked.push(url);
          throw new Error("no network in this test");
        },
        now: v.GCP_AT,
      },
    );
    expect([result.verified, result.code]).toEqual([false, "unavailable"]);
    expect(result.details.rows.find((r) => r.row === "quote")).toMatchObject({ status: "unproven", ok: null });
    expect(result.reason).toEqual(["quote: Intel DCAP's module is not loaded: call loadDcap with its bytes before verifying"]);
    expect(asked).toEqual([]);
  });
});
