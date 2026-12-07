import { afterEach, describe, expect, it, vi } from "vitest";

const {
  syncMock,
  loadSessionMock,
  saveSessionMock,
  getLoginParamsMock,
  loginMock,
  refreshSessionMock,
} = vi.hoisted(() => ({
  syncMock: vi.fn(),
  loadSessionMock: vi.fn(),
  saveSessionMock: vi.fn(),
  getLoginParamsMock: vi.fn(),
  loginMock: vi.fn(),
  refreshSessionMock: vi.fn(),
}));

vi.mock("./http.js", async () => {
  const actual = await vi.importActual<typeof import("./http.js")>("./http.js");
  return {
    ...actual,
    sync: syncMock,
    getLoginParams: getLoginParamsMock,
    login: loginMock,
    refreshSession: refreshSessionMock,
  };
});

vi.mock("./session.js", () => ({
  loadSession: loadSessionMock,
  saveSession: saveSessionMock,
  deleteSession: vi.fn(),
}));

import { SnApiError } from "./http.js";
import { createClientFromLogin, createClientFromSession } from "./client.js";

describe("createClientFromSession bootstrap", () => {
  afterEach(() => {
    syncMock.mockReset();
    loadSessionMock.mockReset();
    saveSessionMock.mockReset();
    getLoginParamsMock.mockReset();
    loginMock.mockReset();
  });

  it("ignores the stored syncToken so the cold-boot sync is full (fetches items_keys)", async () => {
    loadSessionMock.mockResolvedValue({
      serverUrl: "https://example.test",
      email: "a@b.co",
      sessionPayload: { access_token: "tok", refresh_token: "ref" },
      masterKeyHex: "00".repeat(32),
      keyParams: { version: "004", identifier: "a@b.co", pw_nonce: "n" },
      syncToken: "stale-token-from-previous-process",
      savedAt: new Date().toISOString(),
    });

    // Return at least one items_key to satisfy the bootstrap; we don't actually
    // decrypt anything here — the call will fail to decrypt the items_key (our
    // fake masterKey is all zeros) and createClientFromSession should throw.
    // What we care about is the syncToken passed to http.sync on the first call.
    syncMock.mockResolvedValue({
      retrieved_items: [],
      saved_items: [],
      conflicts: [],
      sync_token: "fresh-token",
    });

    await expect(
      createClientFromSession({
        serverUrl: "https://example.test",
        email: "a@b.co",
      }),
    ).rejects.toThrow(/No items_key decrypted/);

    expect(syncMock).toHaveBeenCalled();
    const firstCallParams = syncMock.mock.calls[0]?.[1];
    expect(firstCallParams?.syncToken).toBeUndefined();
  });
});

describe("createClientFromLogin MFA handling", () => {
  afterEach(() => {
    syncMock.mockReset();
    loadSessionMock.mockReset();
    saveSessionMock.mockReset();
    getLoginParamsMock.mockReset();
    loginMock.mockReset();
  });

  // SN verifies MFA inside the /v2/login-params handler — when 2FA is enabled,
  // the FIRST getLoginParams call comes back as 401 mfa-required. This test
  // pins down the contract: the prompt fires, the user's code goes back via
  // a second getLoginParams call with `{ [mfa_key]: code }`, and ONLY THEN do
  // we hit /v2/login. The previous 0.3.4 release wrapped the try/catch around
  // http.login instead, so the MFA error from login-params propagated straight
  // to the logger as "Login failed" without ever prompting (issue #3, Adaluin).
  it("prompts for the 2FA code on mfa-required from /v2/login-params and resubmits with mfa_<key>=code", async () => {
    let getLoginParamsCalls = 0;
    getLoginParamsMock.mockImplementation(async (_cfg, _email, _challenge, extra?: Record<string, string>) => {
      getLoginParamsCalls += 1;
      if (getLoginParamsCalls === 1) {
        // First attempt: server demands MFA.
        throw new SnApiError(
          "Please enter your two-factor authentication code.",
          "mfa-required",
          401,
          { mfa_key: "mfa_1a2b3c" },
        );
      }
      // Second attempt: the MFA code has to be in the body, under the key the
      // server gave us. Anything else means the wrong endpoint got the code.
      expect(extra).toEqual({ mfa_1a2b3c: "654321" });
      return {
        identifier: "a@b.co",
        pw_nonce: "deadbeef".repeat(8),
        version: "004",
      };
    });
    loginMock.mockResolvedValue({
      session: {
        access_token: "tok",
        refresh_token: "ref",
        access_expiration: 0,
        refresh_expiration: 0,
      },
      key_params: {
        version: "004",
        identifier: "a@b.co",
        pw_nonce: "deadbeef".repeat(8),
      },
      user: { uuid: "u-uuid", email: "a@b.co" },
    });
    syncMock.mockResolvedValue({
      retrieved_items: [],
      saved_items: [],
      conflicts: [],
      sync_token: "tok",
    });

    const mfaPrompt = vi.fn().mockResolvedValue("654321");

    await expect(
      createClientFromLogin(
        { serverUrl: "https://example.test", email: "a@b.co" },
        "correct horse battery staple",
        mfaPrompt,
      ),
    ).rejects.toThrow(/No items_key decrypted/);

    expect(mfaPrompt).toHaveBeenCalledTimes(1);
    expect(getLoginParamsMock).toHaveBeenCalledTimes(2);
    expect(loginMock).toHaveBeenCalledTimes(1);
    // Login must never see the MFA code — that's a /v2/login-params concern.
    const loginArgs = loginMock.mock.calls[0];
    expect(loginArgs).toHaveLength(4);
  });

  it("fails fast (without ever calling login) when 2FA is enabled but no mfaPrompt is provided", async () => {
    getLoginParamsMock.mockRejectedValueOnce(
      new SnApiError(
        "Please enter your two-factor authentication code.",
        "mfa-required",
        401,
        { mfa_key: "mfa_1a2b3c" },
      ),
    );

    await expect(
      createClientFromLogin(
        { serverUrl: "https://example.test", email: "a@b.co" },
        "correct horse battery staple",
      ),
    ).rejects.toThrow(/Two-factor authentication is enabled/);

    expect(loginMock).not.toHaveBeenCalled();
  });
});

describe("callSync session refresh", () => {
  const storedSession = {
    serverUrl: "https://example.test",
    email: "a@b.co",
    sessionPayload: { access_token: "stale-access", refresh_token: "stale-refresh" },
    masterKeyHex: "00".repeat(32),
    keyParams: { version: "004", identifier: "a@b.co", pw_nonce: "n" },
    savedAt: new Date().toISOString(),
  };
  const rotatedTokens = {
    access_token: "fresh-access",
    refresh_token: "fresh-refresh",
    access_expiration: 0,
    refresh_expiration: 0,
  };
  const emptyPage = {
    retrieved_items: [],
    saved_items: [],
    conflicts: [],
    sync_token: "sync-token",
  };

  afterEach(() => {
    syncMock.mockReset();
    loadSessionMock.mockReset();
    saveSessionMock.mockReset();
    refreshSessionMock.mockReset();
  });

  // The bootstrap always ends in "No items_key decrypted" here (the fake master
  // key cannot decrypt anything); what matters is what went over the wire.
  //
  // 498 is the status that matters in practice: it is what the SN gateway
  // answers once the access token has expired, and the old 401-only check let
  // it through untouched — every call then failed until the user re-logged in.
  it.each<[number, string, string]>([
    [401, "invalid-auth", "Invalid login credentials."],
    [498, "expired-access-token", "The provided access token has expired."],
  ])(
    "refreshes on HTTP %i, persists the rotated pair and retries with the new access token",
    async (status, tag, message) => {
      loadSessionMock.mockResolvedValue(storedSession);
      syncMock.mockRejectedValueOnce(new SnApiError(message, tag, status, undefined));
      refreshSessionMock.mockResolvedValue(rotatedTokens);
      syncMock.mockResolvedValue(emptyPage);

      await expect(
        createClientFromSession({ serverUrl: "https://example.test", email: "a@b.co" }),
      ).rejects.toThrow(/No items_key decrypted/);

      expect(refreshSessionMock).toHaveBeenCalledTimes(1);
      expect(refreshSessionMock.mock.calls[0]?.[1]).toBe("stale-access");
      expect(refreshSessionMock.mock.calls[0]?.[2]).toBe("stale-refresh");
      expect(syncMock).toHaveBeenCalledTimes(2);
      expect(syncMock.mock.calls[1]?.[0]).toMatchObject({ authToken: "fresh-access" });
      expect(saveSessionMock).toHaveBeenCalledTimes(1);
      expect(saveSessionMock.mock.calls[0]?.[1]).toMatchObject({
        sessionPayload: { access_token: "fresh-access", refresh_token: "fresh-refresh" },
      });
    },
  );

  it("does not treat a rate limit as an auth failure", async () => {
    loadSessionMock.mockResolvedValue(storedSession);
    syncMock.mockRejectedValueOnce(
      new SnApiError(
        "Rate limited by Standard Notes server (HTTP 429).",
        "rate-limited",
        429,
        undefined,
      ),
    );

    await expect(
      createClientFromSession({ serverUrl: "https://example.test", email: "a@b.co" }),
    ).rejects.toThrow(/Rate limited/);

    expect(refreshSessionMock).not.toHaveBeenCalled();
    expect(syncMock).toHaveBeenCalledTimes(1);
  });

  it("turns a refused refresh into a re-login instruction and leaves the stored session alone", async () => {
    loadSessionMock.mockResolvedValue(storedSession);
    syncMock.mockRejectedValueOnce(
      new SnApiError(
        "The provided access token has expired.",
        "expired-access-token",
        498,
        undefined,
      ),
    );
    refreshSessionMock.mockRejectedValueOnce(
      new SnApiError("The refresh token has expired.", "expired-refresh-token", 400, undefined),
    );

    await expect(
      createClientFromSession({ serverUrl: "https://example.test", email: "a@b.co" }),
    ).rejects.toThrow(
      /Session refresh failed; run `npm run login` to re-authenticate\. The refresh token has expired\./,
    );

    expect(syncMock).toHaveBeenCalledTimes(1);
    expect(saveSessionMock).not.toHaveBeenCalled();
  });
});
