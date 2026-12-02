import { AsyncLocalStorage } from 'node:async_hooks'
import { type AgentContext, JsonEncoder, JwsService } from '@credo-ts/core'

// Credo 0.7.4's holder omits the draft-07 PoP issuer. Set it only for
// token requests testing that draft. The native-holder case uses Credo's
// original claims, as do all other JWS types and concurrent requests.
export const attestationPopIssuer = new AsyncLocalStorage<string | undefined>()

export class Draft07AttestationJwsService extends JwsService {
  override createJwsCompact(context: AgentContext, options: Parameters<JwsService['createJwsCompact']>[1]) {
    const issuer = attestationPopIssuer.getStore()
    if (issuer && options.protectedHeaderOptions.typ === 'oauth-client-attestation-pop+jwt') {
      const claims = options.payload instanceof Uint8Array
        ? JsonEncoder.fromUint8Array(options.payload)
        : options.payload.toJson()
      if (!Object.hasOwn(claims, 'iss')) {
        options = { ...options, payload: JsonEncoder.toUint8Array({ ...claims, iss: issuer }) }
      }
    }
    return super.createJwsCompact(context, options)
  }
}
