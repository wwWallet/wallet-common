import assert from 'assert';
import { describe, it } from 'vitest';
import {
	CredentialConfigurationSupportedSchema,
	CredentialMetadataSchema,
	MsoMdocCredentialMetadataSchema,
} from './CredentialConfigurationSupportedSchema';
import { SvgTemplateEntry } from './SdJwtVcTypeMetadataSchema';

const template = {
	uri: 'https://issuer.example.com/card.svg',
	'uri#integrity': 'sha256-example',
};

describe('CredentialMetadataSchema', () => {
	it('rejects repeated claim paths', () => {
		const paths = [['a.b'], ['a', 'b'], ['A', 'b'], ['items', null], ['other', 0]];
		paths.push(['a', 'c'], ['other', 1], ['items', null, 'x'], ['items', null, 'y']);
		const claims = paths.map((path) => ({ path }));
		assert.deepStrictEqual(CredentialMetadataSchema.parse({ claims }).claims, claims);
		for (const path of paths) {
			const duplicate = { path: [...path], mandatory: true };
			const result = CredentialMetadataSchema.safeParse({ claims: [...claims, duplicate] });
			assert(!result.success);
			assert.deepStrictEqual(result.error.issues[0].path, ['claims', claims.length, 'path']);
		}
	});

	it.each([
		[null, 0],
		['key', 0],
		[null, 'key'],
	])('rejects conflicting selectors %j and %j', (a, b) => {
		const claims = [a, b].map((part) => ({ path: ['person', 'items', part, 'name'] }));
		for (const order of [claims, [...claims].reverse()]) {
			const result = CredentialMetadataSchema.safeParse({ claims: order });
			assert(!result.success);
			assert.deepStrictEqual(result.error.issues[0].path, ['claims', 1, 'path']);
		}
	});

	it('allows integer map keys alongside string keys in mdoc', () => {
		const claims = ['city', 0].map((key) => ({ path: ['ns', 'address', key] }));
		const config = { format: 'mso_mdoc', scope: 'test', doctype: 'test' };
		const value = { ...config, credential_metadata: { claims } };
		assert(CredentialConfigurationSupportedSchema.safeParse(value).success);
		assert.deepStrictEqual(MsoMdocCredentialMetadataSchema.parse({ ...config, claims }), {
			claims,
		});
	});

	it('removes URI integrity from OpenID4VCI SVG templates', () => {
		const metadata = CredentialMetadataSchema.parse({
			display: [
				{
					name: 'Example credential',
					rendering: { svg_templates: [template] },
				},
			],
		});

		assert.deepEqual(metadata.display?.[0].rendering?.svg_templates?.[0], {
			uri: template.uri,
		});
	});

	it('keeps URI integrity in SD-JWT VC type metadata SVG templates', () => {
		assert.equal(SvgTemplateEntry.parse(template)['uri#integrity'], template['uri#integrity']);
	});
});
