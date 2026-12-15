// @effect-diagnostics nodeBuiltinImport:off -- KeyObject keeps the private signing material in the main process.
import * as NodeCrypto from "node:crypto";
import { DpopProof } from "@t3tools/client-runtime/relay";
import { DpopPublicJwk } from "@t3tools/shared/dpopCommon";
import * as Cache from "effect/Cache";
import * as Context from "effect/Context";
import * as Digest from "effect/crypto/Digest";
import * as SecureRandom from "effect/crypto/SecureRandom";
import * as Duration from "effect/Duration";
import * as Effect from "effect/Effect";
import * as Exit from "effect/Exit";
import * as FileSystem from "effect/FileSystem";
import * as Layer from "effect/Layer";
import * as Option from "effect/Option";
import * as Path from "effect/Path";
import * as Redacted from "effect/Redacted";
import * as Schema from "effect/Schema";
import type { DesktopDeviceProofInput } from "@t3tools/contracts";
import * as ElectronSafeStorage from "../electron/ElectronSafeStorage.ts";
import * as DesktopEnvironment from "./DesktopEnvironment.ts";

export class DesktopDpopIdentityError extends Schema.TaggedError<DesktopDpopIdentityError>()(
  "DesktopDpopIdentityError",
  {
    operation: Schema.String,
    cause: Schema.optionalKey(Schema.RedactedFromValue(Schema.Defect())),
  },
) {
  override get message(): string {
    return `Desktop identity ${this.operation} failed. The saved identity was not replaced.`;
  }
}

export class DesktopDpopIdentity extends Context.Service<
  DesktopDpopIdentity,
  {
    readonly thumbprint: Effect.Effect<string, DesktopDpopIdentityError>;
    readonly createProof: (
      input: DesktopDeviceProofInput,
    ) => Effect.Effect<string, DesktopDpopIdentityError>;
  }
>()("@t3tools/desktop/app/DesktopDpopIdentity") {}

const decodePublicJwk = Schema.decodeUnknownEffect(DpopPublicJwk);
const identityError = (operation: string) => (cause: unknown) =>
  new DesktopDpopIdentityError({ operation, cause: Redacted.make(cause) });

export const make = Effect.gen(function* () {
  const fs = yield* FileSystem.FileSystem;
  const path = yield* Path.Path;
  const environment = yield* DesktopEnvironment.DesktopEnvironment;
  const storage = yield* ElectronSafeStorage.ElectronSafeStorage;
  const digest = yield* Digest.Digest;
  const random = yield* SecureRandom.SecureRandom;
  const identityPath = path.join(environment.stateDir, "desktop-dpop-key.v1.encrypted");
  const load = Effect.gen(function* () {
    if (
      !(yield* storage.isEncryptionAvailable) ||
      Option.contains(yield* storage.selectedStorageBackend, "basic_text")
    ) {
      return yield* new DesktopDpopIdentityError({ operation: "protected storage unavailable" });
    }
    let encrypted = yield* fs.readFile(identityPath).pipe(
      Effect.catchIf(
        (error) => error.reason._tag === "NotFound",
        () => Effect.succeed(null),
      ),
    );
    if (encrypted === null) {
      const key = yield* Effect.try({
        try: () => NodeCrypto.generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey,
        catch: identityError("generation"),
      });
      const secret = key.export({ format: "pem", type: "pkcs8" }).toString();
      const bytes = yield* storage.encryptString(secret);
      yield* fs.makeDirectory(environment.stateDir, { recursive: true, mode: 0o700 });
      const temporary = `${identityPath}.${yield* random.uuidV4()}.tmp`;
      yield* Effect.scoped(
        Effect.gen(function* () {
          const file = yield* fs.open(temporary, { flag: "wx", mode: 0o600 });
          yield* Effect.addFinalizer(() => fs.remove(temporary).pipe(Effect.orDie));
          yield* file.writeAll(bytes);
          yield* file.sync;
          // Publish only a fully written encrypted key. A concurrent process must use the winner.
          yield* fs.link(temporary, identityPath).pipe(
            Effect.catchIf(
              (error) => error.reason._tag === "AlreadyExists",
              () => Effect.void,
            ),
          );
          if (environment.platform !== "win32") {
            const directory = yield* fs.open(environment.stateDir, { flag: "r" });
            yield* directory.sync;
          }
        }),
      );
      encrypted = yield* fs.readFile(identityPath);
    }
    const secret = yield* storage.decryptString(encrypted);
    const privateKey = yield* Effect.try({
      try: () => NodeCrypto.createPrivateKey(secret),
      catch: identityError("decoding"),
    });
    if (
      privateKey.asymmetricKeyType !== "ec" ||
      privateKey.asymmetricKeyDetails?.namedCurve !== "prime256v1"
    ) {
      return yield* new DesktopDpopIdentityError({ operation: "key validation" });
    }
    const publicJwk = yield* decodePublicJwk(
      NodeCrypto.createPublicKey(privateKey).export({ format: "jwk" }),
    );
    const key: DpopProof.DpopProofKey = {
      publicJwk,
      sign: (bytes) =>
        Effect.try({
          try: () =>
            NodeCrypto.sign("sha256", bytes, { key: privateKey, dsaEncoding: "ieee-p1363" }),
          catch: (cause) =>
            new DpopProof.DpopProofError({
              message: "Desktop proof signing failed.",
              cause: Redacted.make(cause),
            }),
        }),
    };
    return {
      key,
      thumbprint: yield* DpopProof.thumbprint(publicJwk).pipe(
        Effect.provideService(Digest.Digest, digest),
      ),
    };
  }).pipe(Effect.mapError(identityError("loading")));
  const cache = yield* Cache.makeWith(() => load, {
    capacity: 1,
    timeToLive: (exit) => (Exit.isSuccess(exit) ? Duration.infinity : Duration.zero),
  });
  return DesktopDpopIdentity.of({
    thumbprint: Cache.get(cache, undefined).pipe(Effect.map((loaded) => loaded.thumbprint)),
    createProof: Effect.fn("DesktopDpopIdentity.createProof")(
      function* (input) {
        const { key } = yield* Cache.get(cache, undefined);
        return yield* DpopProof.createProof({ ...input, key });
      },
      Effect.provideService(Digest.Digest, digest),
      Effect.provideService(SecureRandom.SecureRandom, random),
      Effect.mapError(identityError("signing")),
    ),
  });
});

export const layer = Layer.effect(DesktopDpopIdentity, make);
