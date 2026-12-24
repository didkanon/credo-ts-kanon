import type { DidResolution } from '@veridid/kanon-sdk/v2'

import { KanonV2Error, buildDidDocument, fragmentToBytes32 } from '@veridid/kanon-sdk/v2'
import { DidDocument } from '@credo-ts/core'

import { KanonDidResolver } from '../src/dids'

import { DID, fakeContext, VDR } from './helpers'

const resolution: DidResolution = {
  didDocument: {
    '@context': ['https://www.w3.org/ns/did/v1', 'https://w3id.org/security/suites/ed25519-2020/v1'],
    id: DID,
    controller: DID,
    verificationMethod: [
      {
        id: `${DID}#key-1`,
        type: 'Ed25519VerificationKey2020',
        controller: DID,
        publicKeyMultibase: 'z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK',
      },
    ],
    authentication: [`${DID}#key-1`],
    assertionMethod: [`${DID}#key-1`],
    service: [{ id: `${DID}#didcomm`, type: 'DIDCommMessaging', serviceEndpoint: 'https://agent.example' }],
  },
  didDocumentMetadata: {
    deactivated: false,
    created: '2026-11-27T00:00:00Z',
    updated: '2026-11-27T00:00:01Z',
    kanon: { vdr: VDR, vdrActive: true, didStatus: 'APPROVED', orgStatus: 'APPROVED' },
  },
}

describe('KanonDidResolver', () => {
  const resolver = new KanonDidResolver()

  it('never answers from a cache or a local record', () => {
    expect(resolver.supportedMethods).toEqual(['kanon'])
    expect(resolver.allowsCaching).toBe(false)
    expect(resolver.allowsLocalDidRecord).toBe(false)
  })

  it('maps the document and keeps the kanon metadata', async () => {
    const resolveDid = vi.fn().mockResolvedValue(resolution)
    const { agentContext } = fakeContext({ resolveDid })
    const result = await resolver.resolve(agentContext, DID)

    expect(resolveDid).toHaveBeenCalledWith(DID)
    expect(result.didResolutionMetadata).toEqual({ contentType: 'application/did+ld+json' })
    expect(result.didDocument).toBeInstanceOf(DidDocument)
    expect(result.didDocument?.toJSON()).toMatchObject({
      '@context': resolution.didDocument['@context'],
      id: DID,
      controller: DID,
      verificationMethod: resolution.didDocument.verificationMethod,
      authentication: [`${DID}#key-1`],
      assertionMethod: [`${DID}#key-1`],
      service: resolution.didDocument.service,
    })
    expect(result.didDocumentMetadata).toEqual(resolution.didDocumentMetadata)
  })

  it.each(['did-communication', 'IndyAgent'])('F55: resolves a DID with a %s service, which the chain stores without recipientKeys', async (serviceType) => {
    const didDocument = buildDidDocument(DID, {
      verificationMethods: [{ id: fragmentToBytes32('key-1'), vmType: 0, publicKey: `0x${'07'.repeat(32)}` }],
      authentication: [fragmentToBytes32('key-1')],
      assertionMethod: [fragmentToBytes32('key-1')],
      keyAgreement: [],
      capabilityInvocation: [],
      capabilityDelegation: [],
      services: [
        { id: fragmentToBytes32('v1'), serviceType, endpoint: 'https://a.example' },
        { id: fragmentToBytes32('didcomm'), serviceType: 'DIDCommMessaging', endpoint: 'https://a.example/v2' },
      ],
    })
    const { agentContext } = fakeContext({ resolveDid: vi.fn().mockResolvedValue({ ...resolution, didDocument }) })
    const result = await resolver.resolve(agentContext, DID)
    expect(result.didResolutionMetadata).toEqual({ contentType: 'application/did+ld+json' })
    expect(result.didDocument?.verificationMethod?.[0].id).toBe(`${DID}#key-1`)
    expect(result.didDocument?.service?.map((s) => s.type)).toEqual(['DIDCommMessaging'])
  })

  it('shows alsoKnownAs in the stored order, and leaves it out when the chain has none', async () => {
    const alsoKnownAs = ['did:web:b.example', 'https://a.example/']
    const linked = { ...resolution, didDocument: { ...resolution.didDocument, alsoKnownAs } }
    const { agentContext } = fakeContext({ resolveDid: vi.fn().mockResolvedValueOnce(linked).mockResolvedValueOnce(resolution) })
    const { didDocument } = await resolver.resolve(agentContext, DID)
    expect(didDocument?.alsoKnownAs).toEqual(alsoKnownAs)
    expect(didDocument?.toJSON()).toMatchObject({ alsoKnownAs })
    expect((await resolver.resolve(agentContext, DID)).didDocument?.toJSON()).not.toHaveProperty('alsoKnownAs')
  })

  it('resolves a deactivated DID with its state in the metadata', async () => {
    const deactivated: DidResolution = {
      ...resolution,
      didDocumentMetadata: {
        ...resolution.didDocumentMetadata,
        deactivated: true,
        kanon: { ...resolution.didDocumentMetadata.kanon, didStatus: 'REVOKED' },
      },
    }
    const { agentContext } = fakeContext({ resolveDid: vi.fn().mockResolvedValue(deactivated) })
    const result = await resolver.resolve(agentContext, DID)
    expect(result.didDocument?.id).toBe(DID)
    expect(result.didDocumentMetadata.deactivated).toBe(true)
    expect(result.didDocumentMetadata.kanon).toMatchObject({ didStatus: 'REVOKED' })
  })

  it.each([
    [{ error: 'invalidDid', message: 'bad' }, 'invalidDid'],
    [{ error: 'notFound', message: 'DidNotFound' }, 'notFound'],
    [{ error: 'internalError', message: 'boom' }, 'internalError'],
  ])('passes read error %o through', async (readError, expected) => {
    const { agentContext } = fakeContext({ resolveDid: vi.fn().mockResolvedValue(readError) })
    const result = await resolver.resolve(agentContext, DID)
    expect(result.didDocument).toBeNull()
    expect(result.didResolutionMetadata.error).toBe(expected)
  })

  it('reports an rpc failure as internalError, never notFound', async () => {
    const { agentContext, service } = fakeContext({})
    vi.spyOn(service, 'client').mockRejectedValue(new KanonV2Error('rpcUnavailable', 'no rpc url answered'))
    const result = await resolver.resolve(agentContext, DID)
    expect(result.didResolutionMetadata).toMatchObject({ error: 'internalError', message: 'no rpc url answered' })
  })
})
