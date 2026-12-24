import type { DidResolution, KanonV2Client } from '@veridid/kanon-sdk/v2'
import type { ParsedDid } from '@credo-ts/core'

import { buildDidDocument, fragmentToBytes32 } from '@veridid/kanon-sdk/v2'
import { DidCommV1Service, DidDocument, DidDocumentService } from '@credo-ts/core'

import { KanonDidResolver } from '../src/dids'

import { DID, VDR, fakeContext } from './helpers'

const ED25519 = new Uint8Array(32).fill(7)

function resolution(): DidResolution {
  const didDocument = buildDidDocument(DID, {
    verificationMethods: [
      { id: fragmentToBytes32('key-1'), vmType: 0, publicKey: `0x${Buffer.from(ED25519).toString('hex')}` },
      { id: fragmentToBytes32('key-2'), vmType: 1, publicKey: `0x02${'ab'.repeat(32)}` },
    ],
    authentication: [fragmentToBytes32('key-1')],
    assertionMethod: [fragmentToBytes32('key-1'), fragmentToBytes32('key-2')],
    keyAgreement: [],
    capabilityInvocation: [],
    capabilityDelegation: [],
    services: [
      { id: fragmentToBytes32('didcomm'), serviceType: 'did-communication', endpoint: 'https://a.example' },
      { id: fragmentToBytes32('hub'), serviceType: 'LinkedDomains', endpoint: 'https://a.example/hub' },
    ],
  })
  return {
    didDocument,
    didDocumentMetadata: {
      deactivated: false,
      created: '2026-11-27T10:00:00Z',
      updated: '2026-11-27T10:05:00Z',
      kanon: { vdr: VDR, vdrActive: true, didStatus: 'APPROVED', orgStatus: 'SUSPENDED' },
    },
  }
}

async function resolveWith(resolveDid: KanonV2Client['resolveDid']): ReturnType<KanonDidResolver['resolve']> {
  const { agentContext } = fakeContext({ resolveDid })
  return new KanonDidResolver().resolve(agentContext, DID, {} as ParsedDid)
}

describe('KanonDidResolver', () => {
  it('never caches and never serves the local record', () => {
    const resolver = new KanonDidResolver()
    expect(resolver.allowsCaching).toBe(false)
    expect(resolver.allowsLocalDidRecord).toBe(false)
    expect(resolver.supportedMethods).toEqual(['kanon'])
  })

  it('maps the chain document and the spec metadata', async () => {
    const resolveDid = vi.fn().mockResolvedValue(resolution())
    const result = await resolveWith(resolveDid)
    expect(resolveDid).toHaveBeenCalledWith(DID)
    expect(result.didDocument).toBeInstanceOf(DidDocument)
    const doc = result.didDocument as DidDocument
    expect(doc.context).toEqual([
      'https://www.w3.org/ns/did/v1',
      'https://w3id.org/security/suites/ed25519-2020/v1',
      'https://w3id.org/security/suites/secp256k1-2019/v1',
    ])
    expect(doc.id).toBe(DID)
    expect(doc.controller).toBe(DID)
    const [ed, secp] = doc.verificationMethod ?? []
    expect(ed.id).toBe(`${DID}#key-1`)
    expect(ed.type).toBe('Ed25519VerificationKey2020')
    expect(ed.controller).toBe(DID)
    expect(ed.publicKeyMultibase?.startsWith('z6Mk')).toBe(true)
    expect(secp.publicKeyHex).toBe(`02${'ab'.repeat(32)}`)
    expect(doc.authentication).toEqual([`${DID}#key-1`])
    expect(doc.assertionMethod).toEqual([`${DID}#key-1`, `${DID}#key-2`])
    expect(doc.service?.[0]).toBeInstanceOf(DidCommV1Service)
    expect(doc.service?.[0]).toMatchObject({ id: `${DID}#didcomm`, serviceEndpoint: 'https://a.example', recipientKeys: [] })
    expect(doc.service?.[1]).toBeInstanceOf(DidDocumentService)
    expect(doc.service?.[1]).toMatchObject({ id: `${DID}#hub`, type: 'LinkedDomains', serviceEndpoint: 'https://a.example/hub' })
    expect(doc.recipientKeys).toEqual([])
    expect(doc.dereferenceKey(`${DID}#key-1`).publicKeyMultibase).toBe(ed.publicKeyMultibase)
    expect(result.didDocumentMetadata).toEqual(resolution().didDocumentMetadata)
    expect(result.didResolutionMetadata).toEqual({ contentType: 'application/did+ld+json' })
  })

  it('shows alsoKnownAs in the stored order, and leaves it out when the chain has none', async () => {
    const alsoKnownAs = ['did:web:b.example', 'https://a.example/']
    const base = resolution()
    const linked = await resolveWith(vi.fn().mockResolvedValue({ ...base, didDocument: { ...base.didDocument, alsoKnownAs } }))
    expect(linked.didDocument?.alsoKnownAs).toEqual(alsoKnownAs)
    expect(linked.didDocument?.toJSON()).toMatchObject({ alsoKnownAs })
    expect((await resolveWith(vi.fn().mockResolvedValue(base))).didDocument?.toJSON()).not.toHaveProperty('alsoKnownAs')
  })

  it.each(['invalidDid', 'notFound', 'internalError'] as const)('passes the %s error through', async (error) => {
    const result = await resolveWith(vi.fn().mockResolvedValue({ error, message: 'm' }))
    expect(result.didDocument).toBeNull()
    expect(result.didResolutionMetadata).toEqual({ error, message: 'm' })
  })

  it('reports a failed connect as internalError, never notFound', async () => {
    const { agentContext, service, logger } = fakeContext({})
    vi.spyOn(service, 'client').mockRejectedValue(new Error('no rpc url answered'))
    const result = await new KanonDidResolver().resolve(agentContext, DID, {} as ParsedDid)
    expect(result.didResolutionMetadata).toEqual({ error: 'internalError', message: 'no rpc url answered' })
    expect(logger.error).toHaveBeenCalled()
  })
})
