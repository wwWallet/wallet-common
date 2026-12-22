import { describe, it, assert } from 'vitest';
import { getIssuerMetadata } from '../utils/getIssuerMetadata';
import { HttpClient } from '../interfaces';
import { CredentialParsingError } from '../error';
import { MetadataWarning } from '../types';

describe('getIssuerMetadata', () => {
	const issuer = 'https://example.com/issuer-a';
	const clientFor = (credentialIssuer: string): HttpClient => ({
		get: async () => ({
			status: 200,
			data: {
				credential_issuer: credentialIssuer,
				credential_endpoint: 'https://example.com/credential',
				credential_configurations_supported: {},
			},
		}),
	});

	it('accepts metadata for the exact requested issuer', async () => {
		const warnings: MetadataWarning[] = [];
		const { metadata } = await getIssuerMetadata(clientFor(issuer), issuer, warnings);
		assert.equal(metadata?.credential_issuer, issuer);
		assert.isEmpty(warnings);
	});

	it.each(['https://example.com/issuer-b', issuer + '/'])(
		'rejects issuer mismatch %s',
		async (other) => {
			const warnings: MetadataWarning[] = [];
			const { metadata } = await getIssuerMetadata(clientFor(other), issuer, warnings);
			assert.isNull(metadata);
			assert.deepEqual(warnings, [{ code: CredentialParsingError.CredentialIssuerMismatch }]);
		},
	);

	it('should warn if issuer metadata fetch fails', async () => {
		const warnings: MetadataWarning[] = [];

		const httpClient: HttpClient = {
			get: async (url: string) => {
				if (url.includes('.well-known/openid-credential-issuer')) {
					return { status: 400 };
				}
				throw new Error('Unexpected call');
			},
		};

		const result = await getIssuerMetadata(httpClient, 'https://example.com', warnings);

		assert(result.metadata === null);
		assert(warnings.some((w) => w.code === CredentialParsingError.FailFetchIssuerMetadata));
	});

	it('should warn if issuer metadata has invalid schema', async () => {
		const warnings: MetadataWarning[] = [];

		const httpClient: HttpClient = {
			get: async (url: string) => {
				if (url.includes('.well-known/openid-credential-issuer')) {
					return {
						status: 200,
						data: {
							invalid_field: true, // missing required schema fields
						},
					};
				}
				throw new Error('Unexpected call');
			},
		};

		const result = await getIssuerMetadata(httpClient, 'https://example.com', warnings);
		assert(result.metadata === null);
		assert(warnings.some((w) => w.code === CredentialParsingError.FailSchemaIssuerMetadata));
	});
});
