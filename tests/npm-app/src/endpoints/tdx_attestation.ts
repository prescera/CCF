import * as ccfapp from "@microsoft/ccf-app";
import { TdxAttestationResult } from "@microsoft/ccf-app/global";
import * as ccftdx from "@microsoft/ccf-app/tdx_attestation";
import { toUint8ArrayBuffer } from "@microsoft/ccf-app/utils";
import { base64ToUint8Array } from "./base64";

interface ErrorResponse {
  error: {
    message: string;
  };
}

interface TdxEvidence {
  quote: string;
  endorsements?: string;
}

function decode(value: string): ArrayBuffer {
  return ccfapp
    .typedArray(Uint8Array)
    .encode(toUint8ArrayBuffer(base64ToUint8Array(value)));
}

export function verifyTdxAttestation(
  request: ccfapp.Request<TdxEvidence>,
): ccfapp.Response<TdxAttestationResult | ErrorResponse> {
  try {
    const body = request.body.json();
    return {
      body: ccftdx.verifyTdxAttestation(
        decode(body.quote),
        body.endorsements !== undefined ? decode(body.endorsements) : undefined,
      ),
    };
  } catch (e) {
    return {
      statusCode: 400,
      body: {
        error: {
          message: e.message,
        },
      },
    };
  }
}
