import * as NodeCrypto from "@effect/platform-node/NodeCrypto";
import * as NodeServices from "@effect/platform-node/NodeServices";
import { expect, it } from "@effect/vitest";
import { verifyDpopProof } from "@t3tools/shared/dpop";
import * as Clock from "effect/Clock";
import * as Effect from "effect/Effect";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as DesktopConfig from "./DesktopConfig.ts";
import * as DesktopEnvironment from "./DesktopEnvironment.ts";
import * as DesktopDpopIdentity from "./DesktopDpopIdentity.ts";
import * as ElectronSafeStorage from "../electron/ElectronSafeStorage.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const layerStorage = (available = true, backend = Option.none<string>()) =>
  Layer.succeed(ElectronSafeStorage.ElectronSafeStorage, {
    isEncryptionAvailable: Effect.succeed(available),
    selectedStorageBackend: Effect.succeed(backend),
    encryptString: (value) => Effect.succeed(encoder.encode(`encrypted:${value}`)),
    decryptString: (value) => {
      const text = decoder.decode(value);
      return text.startsWith("encrypted:")
        ? Effect.succeed(text.slice(10))
        : Effect.fail(
            new ElectronSafeStorage.ElectronSafeStorageDecryptError({
              cause: "Invalid ciphertext",
            }),
          );
    },
  });

const withIdentity = <A, E, R>(
  effect: Effect.Effect<
    A,
    E,
    R | DesktopEnvironment.DesktopEnvironment | ElectronSafeStorage.ElectronSafeStorage
  >,
  storage = layerStorage(),
) =>
  Effect.gen(function* () {
    const fs = yield* FileSystem.FileSystem;
    const baseDir = yield* fs.makeTempDirectoryScoped({ prefix: "t3-desktop-identity-test-" });
    const environment = DesktopEnvironment.layer({
      dirname: "/repo/apps/desktop/src",
      homeDirectory: baseDir,
      platform: "darwin",
      processArch: "arm64",
      appVersion: "1.2.3",
      appPath: "/repo",
      isPackaged: true,
      resourcesPath: "/missing/resources",
      runningUnderArm64Translation: false,
    }).pipe(
      Layer.provide(
        Layer.mergeAll(NodeServices.layer, DesktopConfig.layerTest({ T3CODE_HOME: baseDir })),
      ),
    );
    return yield* effect.pipe(Effect.provide(Layer.merge(environment, storage)));
  });

it.layer(Layer.mergeAll(NodeServices.layer, NodeCrypto.layer))("DesktopDpopIdentity", (it) => {
  it.effect(
    "publishes one protected identity across concurrent instances and reloads it for proofs",
    () =>
      withIdentity(
        Effect.gen(function* () {
          const first = yield* DesktopDpopIdentity.make;
          const second = yield* DesktopDpopIdentity.make;
          const [a, b] = yield* Effect.all([first.thumbprint, second.thumbprint], {
            concurrency: "unbounded",
          });
          expect(a).toBe(b);
          const reopened = yield* DesktopDpopIdentity.make;
          expect(yield* reopened.thumbprint).toBe(a);
          const url = "http://127.0.0.1/api/auth/session";
          const proof = yield* reopened.createProof({
            method: "GET",
            url,
            accessToken: "saved-token",
          });
          expect(
            verifyDpopProof({
              proof,
              method: "GET",
              url,
              expectedThumbprint: a,
              expectedAccessToken: "saved-token",
              nowEpochSeconds: Math.floor((yield* Clock.currentTimeMillis) / 1000),
            }).ok,
          ).toBe(true);
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const environment = yield* DesktopEnvironment.DesktopEnvironment;
          const files = yield* fs.readDirectory(environment.stateDir);
          expect(files.filter((name) => name.startsWith("desktop-dpop-key"))).toEqual([
            "desktop-dpop-key.v1.encrypted",
          ]);
          expect(
            (yield* fs.stat(path.join(environment.stateDir, "desktop-dpop-key.v1.encrypted")))
              .mode & 0o777,
          ).toBe(0o600);
        }),
      ),
  );

  it.effect("keeps unreadable key material instead of replacing the approved identity", () =>
    withIdentity(
      Effect.gen(function* () {
        const identity = yield* DesktopDpopIdentity.make;
        yield* identity.thumbprint;
        const fs = yield* FileSystem.FileSystem;
        const path = yield* Path.Path;
        const environment = yield* DesktopEnvironment.DesktopEnvironment;
        const file = path.join(environment.stateDir, "desktop-dpop-key.v1.encrypted");
        yield* fs.writeFileString(file, "unreadable ciphertext");
        const reopened = yield* DesktopDpopIdentity.make;
        expect((yield* Effect.flip(reopened.thumbprint))._tag).toBe("DesktopDpopIdentityError");
        expect(yield* fs.readFileString(file)).toBe("unreadable ciphertext");
      }),
    ),
  );

  it.effect.each(["unavailable", "basic_text"] as const)(
    "refuses %s protection without creating an identity",
    (kind) =>
      withIdentity(
        Effect.gen(function* () {
          const identity = yield* DesktopDpopIdentity.make;
          expect((yield* Effect.flip(identity.thumbprint))._tag).toBe("DesktopDpopIdentityError");
          const fs = yield* FileSystem.FileSystem;
          const path = yield* Path.Path;
          const environment = yield* DesktopEnvironment.DesktopEnvironment;
          expect(
            yield* fs.exists(path.join(environment.stateDir, "desktop-dpop-key.v1.encrypted")),
          ).toBe(false);
        }),
        layerStorage(
          kind !== "unavailable",
          kind === "basic_text" ? Option.some("basic_text") : Option.none(),
        ),
      ),
  );
});
