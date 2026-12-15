import { DpopProof, ManagedRelay } from "@t3tools/client-runtime/relay";
import { RelayWebClientId } from "@t3tools/contracts/relay";
import * as Layer from "effect/Layer";
import * as Effect from "effect/Effect";
import type { DesktopBridge } from "@t3tools/contracts";

import { loadOrCreateProofKey } from "./dpop";

const layerBrowserSigner = DpopProof.layerSigner({
  keyStore: "indexed-db",
  loadOrCreateKey: loadOrCreateProofKey(),
});

export function withDesktopProofs(
  browser: ManagedRelay.ManagedRelayDpopSigner["Service"],
  bridge: Pick<DesktopBridge, "getDeviceProofThumbprint" | "createDeviceProof"> | undefined,
): ManagedRelay.ManagedRelayDpopSigner["Service"] {
  const getThumbprint = bridge?.getDeviceProofThumbprint;
  const createProof = bridge?.createDeviceProof;
  if (getThumbprint === undefined || createProof === undefined) return browser;
  const protectedThumbprint = Effect.tryPromise({
    try: getThumbprint,
    catch: (cause) =>
      new ManagedRelay.ManagedRelayDpopKeyLoadError({ keyStore: "desktop-protected", cause }),
  });
  return {
    thumbprint: browser.thumbprint,
    protectedThumbprint,
    createProof: (input) =>
      input.proofKeyThumbprint === undefined
        ? browser.createProof(input)
        : Effect.gen(function* () {
            const nativeThumbprint = yield* protectedThumbprint;
            if (nativeThumbprint !== input.proofKeyThumbprint)
              return yield* browser.createProof(input);
            return yield* Effect.tryPromise({
              try: () => createProof(input),
              catch: (cause) =>
                new ManagedRelay.ManagedRelayDpopProofCreationError({
                  method: input.method,
                  url: input.url,
                  cause,
                }),
            });
          }).pipe(
            Effect.mapError(
              (cause) =>
                new ManagedRelay.ManagedRelayDpopProofCreationError({
                  method: input.method,
                  url: input.url,
                  cause,
                }),
            ),
          ),
  };
}

const layerRelayDpopSigner = Layer.effect(
  ManagedRelay.ManagedRelayDpopSigner,
  Effect.gen(function* () {
    const browser = yield* ManagedRelay.ManagedRelayDpopSigner;
    return withDesktopProofs(
      browser,
      typeof window === "undefined" ? undefined : window.desktopBridge,
    );
  }),
).pipe(Layer.provide(layerBrowserSigner));

export const layer = (relayUrl: string) =>
  ManagedRelay.layer({ relayUrl, clientId: RelayWebClientId }).pipe(
    Layer.provideMerge(layerRelayDpopSigner),
  );
