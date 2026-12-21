/* eslint-disable no-new, max-classes-per-file, class-methods-use-this */
import * as url from 'node:url';
import * as crypto from 'node:crypto';

import * as jose from 'jose';
import request from 'supertest';
import { expect } from 'chai';

import Provider, { ExternalSigningKey } from '../../lib/index.js';
import bootstrap from '../test_helper.js';

const route = '/auth';
const response_type = 'id_token';
const scope = 'openid';

describe('External Signing Keys', () => {
  before(bootstrap(import.meta.url));
  before(function () { return this.login(); });

  it('still signs with in-process JWKS', function () {
    const auth = new this.AuthorizationRequest({
      client_id: 'client-sig-internal',
      response_type,
      scope,
    });

    return this.wrap({ route, verb: 'get', auth })
      .expect(303)
      .expect(auth.validateFragment)
      .expect(auth.validatePresence(['id_token', 'state']))
      .expect(auth.validateState)
      .expect(auth.validateClientLocation);
  });

  it('but signs with external keys too and verifies them local', async function () {
    const auth = new this.AuthorizationRequest({
      client_id: 'client-sig-external',
      response_type,
      scope,
    });

    let id_token;
    await this.wrap({ route, verb: 'get', auth })
      .expect(303)
      .expect(auth.validateFragment)
      .expect(auth.validatePresence(['id_token', 'state']))
      .expect(auth.validateState)
      .expect(auth.validateClientLocation)
      .expect((response) => {
        ({ query: { id_token } } = url.parse(response.headers.location.replace('#', '?'), true));
      });

    await jose.compactVerify(id_token, jose.createRemoteJWKSet(new URL(this.provider.issuer + this.suitePath('/jwks'))));

    auth.id_token_hint = id_token;
    await this.wrap({ route, verb: 'get', auth })
      .expect(303)
      .expect(auth.validateFragment)
      .expect(auth.validatePresence(['id_token', 'state']))
      .expect(auth.validateState)
      .expect(auth.validateClientLocation)
      .expect((response) => {
        ({ query: { id_token } } = url.parse(response.headers.location.replace('#', '?'), true));
      });
  });
});

describe('External Signing Keys configuration', () => {
  const rsa = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });

  class RSA extends ExternalSigningKey {
    keyObject() {
      return rsa.publicKey;
    }
  }

  it('requires features.externalSigningSupport', () => {
    const key = new RSA();
    key.alg = 'RS256';

    expect(() => {
      new Provider('http://localhost', { jwks: { keys: [key] } });
    }).to.throw('features.externalSigningSupport must be enabled for ExternalSigningKey support');
  });

  it('requires an alg when the key type supports more than one', () => {
    expect(() => {
      new Provider('http://localhost', {
        features: { externalSigningSupport: { enabled: true, ack: 'experimental-01' } },
        jwks: { keys: [new RSA()] },
      });
    }).to.throw('jwks.keys[0].alg configuration must be a non-empty string');
  });

  const features = { externalSigningSupport: { enabled: true, ack: 'experimental-01' } };
  const client = {
    client_id: 'client',
    client_secret: 'secret',
    redirect_uris: ['https://client.example.com/cb'],
    id_token_signed_response_alg: 'RS256',
  };

  class SigningRSA extends RSA {
    constructor(sign) {
      super();
      this.alg = 'RS256';
      this.sign = sign;
    }
  }

  const signature = (data) => crypto.sign('sha256', data, rsa.privateKey);

  async function issueIdToken(provider) {
    const token = new provider.IdToken({ sub: 'sub' }, { client: await provider.Client.find('client') });
    token.scope = 'openid';
    return token.issue({ use: 'idtoken' });
  }

  it('accepts a Uint8Array signature', async () => {
    const provider = new Provider('http://localhost', {
      features,
      clients: [client],
      jwks: { keys: [new SigningRSA(async (data) => new Uint8Array(signature(data)))] },
    });

    await jose.compactVerify(await issueIdToken(provider), rsa.publicKey);
  });

  it('rejects a signature that is not binary', async () => {
    const provider = new Provider('http://localhost', {
      features,
      clients: [client],
      jwks: { keys: [new SigningRSA(async (data) => signature(data).toString('base64url'))] },
    });

    let error;
    await issueIdToken(provider).catch((err) => { error = err; });
    expect(error).to.be.instanceOf(TypeError);
  });

  it('signs JWT access tokens', async () => {
    const provider = new Provider('http://localhost', {
      features,
      clients: [client],
      jwks: { keys: [new SigningRSA(async (data) => signature(data))] },
    });

    const resourceServer = new provider.ResourceServer('urn:rs', {
      scope: 'api',
      audience: 'urn:rs',
      accessTokenFormat: 'jwt',
    });
    const accessToken = new provider.AccessToken({
      client: await provider.Client.find('client'),
      accountId: 'account',
      grantId: 'grant',
      gty: 'authorization_code',
      scope: 'api',
      resourceServer,
    });

    const { protectedHeader } = await jose.compactVerify(await accessToken.save(), rsa.publicKey);
    expect(protectedHeader).to.include({ alg: 'RS256', typ: 'at+jwt' });
  });

  describe('next to a private JWK of the same type', () => {
    const local = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const privateJwk = {
      ...local.privateKey.export({ format: 'jwk' }), kid: 'local', use: 'sig', alg: 'RS256',
    };

    it('signs with whichever key is first', async () => {
      const external = new SigningRSA(async (data) => signature(data));
      external.kid = 'external';

      const externalFirst = new Provider('http://localhost', {
        features, clients: [client], jwks: { keys: [external, privateJwk] },
      });
      expect(jose.decodeProtectedHeader(await issueIdToken(externalFirst)).kid).to.equal('external');

      const privateFirst = new Provider('http://localhost', {
        features, clients: [client], jwks: { keys: [privateJwk, external] },
      });
      expect(jose.decodeProtectedHeader(await issueIdToken(privateFirst)).kid).to.equal('local');
    });
  });

  it('requires kid to be a string when one is set', () => {
    const key = new RSA();
    key.alg = 'RS256';
    key.kid = 123;

    expect(() => {
      new Provider('http://localhost', {
        features: { externalSigningSupport: { enabled: true, ack: 'experimental-01' } },
        jwks: { keys: [key] },
      });
    }).to.throw('jwks.keys[0].kid configuration must be a non-empty string');
  });

  it('publishes the public key and advertises only its alg', async () => {
    const key = new RSA();
    key.alg = 'RS256';

    const provider = new Provider('http://localhost', {
      features: { externalSigningSupport: { enabled: true, ack: 'experimental-01' } },
      jwks: { keys: [key] },
    });

    const { n, e } = rsa.publicKey.export({ format: 'jwk' });
    const { body } = await request(provider.callback()).get('/jwks').expect(200);
    expect(body.keys).to.have.lengthOf(1);
    expect(body.keys[0]).to.include({
      kty: 'RSA', use: 'sig', alg: 'RS256', n, e,
    });
    expect(body.keys[0]).to.have.keys(['kty', 'use', 'alg', 'kid', 'n', 'e']);

    const { body: discovery } = await request(provider.callback()).get('/.well-known/openid-configuration').expect(200);
    expect(discovery.id_token_signing_alg_values_supported).to.eql(['RS256']);
  });
});
