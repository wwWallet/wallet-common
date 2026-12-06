import { describe, it } from 'vitest';
import assert from 'assert';
import { OpenidCredentialIssuerMetadataSchema } from './OpenidCredentialIssuerMetadataSchema';

const metadata = (overrides: { issuer?: object; credentialMetadata?: object } = {}) => ({
	credential_issuer: 'https://issuer.example.com',
	credential_endpoint: 'https://issuer.example.com/credential',
	display: [{ name: 'Issuer', locale: 'en-US' }],
	...overrides.issuer,
	credential_configurations_supported: {
		pid: {
			scope: 'pid',
			format: 'dc+sd-jwt',
			vct: 'urn:eudi:pid:1',
			credential_metadata: {
				display: [{ name: 'PID', locale: 'en-US' }],
				claims: [{ path: ['given_name'], display: [{ name: 'Given name', locale: 'en-US' }] }],
				...overrides.credentialMetadata,
			},
		},
	},
});

const issuePath = (value: unknown) => {
	const result = OpenidCredentialIssuerMetadataSchema.safeParse(value);
	assert(!result.success, 'expected metadata to be rejected');
	return result.error.issues[0].path.join('.');
};

describe('OpenidDisplayArray (OpenID4VCI 1.0 display rules)', () => {
	it('accepts several locales and entries without a locale', () => {
		const value = metadata({
			issuer: {
				display: [
					{ name: 'Issuer', locale: 'en-US' },
					{ name: 'Εκδότης', locale: 'el-GR' },
					{ name: 'No locale' },
				],
			},
		});
		assert(OpenidCredentialIssuerMetadataSchema.safeParse(value).success);
	});

	it.each([
		['issuer display', { issuer: { display: [] } }, 'display'],
		[
			'credential display',
			{ credentialMetadata: { display: [] } },
			'credential_configurations_supported.pid.credential_metadata.display',
		],
		[
			'claim display',
			{ credentialMetadata: { claims: [{ path: ['given_name'], display: [] }] } },
			'credential_configurations_supported.pid.credential_metadata.claims.0.display',
		],
	])('rejects an empty %s array', (_name, overrides, path) => {
		assert.equal(issuePath(metadata(overrides)), path);
	});

	it.each([
		[
			'issuer display',
			{
				issuer: {
					display: [
						{ name: 'A', locale: 'en-US' },
						{ name: 'B', locale: 'en-us' },
					],
				},
			},
			'display.1.locale',
		],
		[
			'credential display',
			{
				credentialMetadata: {
					display: [
						{ name: 'A', locale: 'en-US' },
						{ name: 'B', locale: 'en-US' },
					],
				},
			},
			'credential_configurations_supported.pid.credential_metadata.display.1.locale',
		],
		[
			'claim display',
			{
				credentialMetadata: {
					claims: [
						{
							path: ['given_name'],
							display: [
								{ name: 'A', locale: 'el' },
								{ name: 'B', locale: 'EL' },
							],
						},
					],
				},
			},
			'credential_configurations_supported.pid.credential_metadata.claims.0.display.1.locale',
		],
	])('rejects a repeated locale in the %s', (_name, overrides, path) => {
		assert.equal(issuePath(metadata(overrides)), path);
	});
});
