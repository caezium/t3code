import { expect, it } from "@effect/vitest";
import { ManagedRelay } from "@t3tools/client-runtime/relay";
import * as Effect from "effect/Effect";
import { withDesktopProofs } from "./managedRelayLayer";

it.effect(
  "signs saved native credentials without opening or recreating the renderer database",
  () =>
    Effect.gen(function* () {
      const browser = ManagedRelay.ManagedRelayDpopSigner.of({
        thumbprint: Effect.die("IndexedDB must not be opened"),
        createProof: () => Effect.die("IndexedDB must not be opened"),
      });
      const signer = withDesktopProofs(browser, {
        getDeviceProofThumbprint: async () => "native-key",
        createDeviceProof: async (input) => `${input.method}:native-proof`,
      });
      expect(
        yield* signer.createProof({
          method: "POST",
          url: "http://localhost/oauth/token",
          proofKeyThumbprint: "native-key",
        }),
      ).toBe("POST:native-proof");
    }),
);

it.effect(
  "leaves Connect proofs on their existing key and fails when native signing is unavailable",
  () =>
    Effect.gen(function* () {
      const browser = ManagedRelay.ManagedRelayDpopSigner.of({
        thumbprint: Effect.succeed("legacy-key"),
        createProof: () => Effect.succeed("legacy-proof"),
      });
      const signer = withDesktopProofs(browser, {
        getDeviceProofThumbprint: async () => {
          throw new Error("Keychain unavailable");
        },
        createDeviceProof: async () => {
          throw new Error("Must not sign");
        },
      });
      expect(
        yield* signer.createProof({ method: "GET", url: "https://connect.example.test" }),
      ).toBe("legacy-proof");
      expect(
        (yield* Effect.flip(
          signer.createProof({
            method: "GET",
            url: "http://localhost",
            proofKeyThumbprint: "native-key",
          }),
        ))._tag,
      ).toBe("ManagedRelayDpopProofCreationError");
    }),
);
