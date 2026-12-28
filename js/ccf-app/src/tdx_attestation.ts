// Copyright (c) Microsoft Corporation. All rights reserved.
// Licensed under the Apache 2.0 License.

/**
 * The `tdx_attestation` module provides Intel TDX Attestation Validation.
 *
 * @module
 */

import { tdx_attestation } from "./global";

/**
 * @inheritDoc global!TdxAttestation.verifyTdxAttestation
 */
export const verifyTdxAttestation = tdx_attestation.verifyTdxAttestation;
