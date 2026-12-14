import assert from 'assert';
import { describe, it } from 'vitest';
import { CredentialMetadataSchema } from './CredentialConfigurationSupportedSchema';
import { SvgTemplateEntry } from './SdJwtVcTypeMetadataSchema';

const template = {
	uri: 'https://issuer.example.com/card.svg',
	'uri#integrity': 'sha256-example',
};

describe('CredentialMetadataSchema', () => {
	it('rejects only repeated claim paths', () => {
		const paths = [['a.b'], ['a', 'b'], ['A', 'b'], ['items', null], ['other', 0]];
		const claims = paths.map((path) => ({ path }));
		assert.deepStrictEqual(CredentialMetadataSchema.parse({ claims }).claims, claims);
		for (const path of paths) {
			const duplicate = { path: [...path], mandatory: true };
			const result = CredentialMetadataSchema.safeParse({ claims: [...claims, duplicate] });
			assert(!result.success);
			assert.deepStrictEqual(result.error.issues[0].path, ['claims', claims.length, 'path']);
		}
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
