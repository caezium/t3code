import { DesktopDeviceProofInput } from "@t3tools/contracts";
import * as Effect from "effect/Effect";
import * as Schema from "effect/Schema";
import * as DesktopDpopIdentity from "../../app/DesktopDpopIdentity.ts";
import * as IpcChannels from "../channels.ts";
import * as DesktopIpc from "../DesktopIpc.ts";

export const getDeviceProofThumbprint = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.GET_DEVICE_PROOF_THUMBPRINT_CHANNEL,
  payload: Schema.Void,
  result: Schema.String,
  handler: () =>
    Effect.flatMap(DesktopDpopIdentity.DesktopDpopIdentity, (identity) => identity.thumbprint),
});

export const createDeviceProof = DesktopIpc.makeIpcMethod({
  channel: IpcChannels.CREATE_DEVICE_PROOF_CHANNEL,
  payload: DesktopDeviceProofInput,
  result: Schema.String,
  handler: (input) =>
    Effect.flatMap(DesktopDpopIdentity.DesktopDpopIdentity, (identity) =>
      identity.createProof(input),
    ),
});
