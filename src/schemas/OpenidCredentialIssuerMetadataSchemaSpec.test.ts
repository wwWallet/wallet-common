import { describe, it } from 'vitest';
import assert from 'assert';
import { OpenidCredentialIssuerMetadataSchema } from './OpenidCredentialIssuerMetadataSchema';

const metadata = (overrides: { issuer?: object; configuration?: object } = {}) => ({
	credential_issuer: 'https://issuer.example.com',
	credential_endpoint: 'https://issuer.example.com/credential',
	...overrides.issuer,
	credential_configurations_supported: {
		pid: {
			scope: 'pid',
			format: 'dc+sd-jwt',
			vct: 'urn:eudi:pid:1',
			cryptographic_binding_methods_supported: ['jwk'],
			credential_signing_alg_values_supported: ['ES256'],
			credential_metadata: { claims: [{ path: ['given_name'] }] },
			...overrides.configuration,
		},
	},
});

const issuePath = (value: unknown) => {
	const result = OpenidCredentialIssuerMetadataSchema.safeParse(value);
	assert(!result.success, 'expected metadata to be rejected');
	return result.error.issues[0].path.join('.');
};

describe('OpenidCredentialIssuerMetadataSchema OpenID4VCI 1.0 rules', () => {
	it('requires at least one authorization server when authorization_servers is present', () => {
		assert(OpenidCredentialIssuerMetadataSchema.safeParse(metadata()).success);
		const populated = metadata({ issuer: { authorization_servers: ['https://auth.example.com'] } });
		assert(OpenidCredentialIssuerMetadataSchema.safeParse(populated).success);
		assert.equal(
			issuePath(metadata({ issuer: { authorization_servers: [] } })),
			'authorization_servers',
		);
	});

	it('accepts non-empty arrays and a batch_size of 2', () => {
		const value = metadata({ issuer: { batch_credential_issuance: { batch_size: 2 } } });
		assert(OpenidCredentialIssuerMetadataSchema.safeParse(value).success);
	});

	it.each([
		['credential_metadata.claims', { credential_metadata: { claims: [] } }],
		['cryptographic_binding_methods_supported', { cryptographic_binding_methods_supported: [] }],
		['credential_signing_alg_values_supported', { credential_signing_alg_values_supported: [] }],
		[
			'credential_signing_alg_values_supported',
			{
				format: 'mso_mdoc',
				doctype: 'eu.europa.ec.eudi.pid.1',
				credential_signing_alg_values_supported: [],
			},
		],
		[
			'credential_signing_alg_values_supported',
			{ format: 'jwt_vc_json', credential_signing_alg_values_supported: [] },
		],
	])('rejects an empty %s array (%j)', (field, configuration) => {
		assert.equal(
			issuePath(metadata({ configuration })),
			`credential_configurations_supported.pid.${field}`,
		);
	});

	it.each([1, 2.5])('rejects batch_size %s', (batch_size) => {
		const value = metadata({ issuer: { batch_credential_issuance: { batch_size } } });
		assert.equal(issuePath(value), 'batch_credential_issuance.batch_size');
	});
});
