import assert from 'assert';
import { describe, it } from 'vitest';
import { CredentialMetadataSchema } from './CredentialConfigurationSupportedSchema';
import { TypeMetadata } from './SdJwtVcTypeMetadataSchema';

const schemas = [
	{
		name: 'OpenID credential metadata',
		schema: CredentialMetadataSchema,
		base: {},
	},
	{
		name: 'SD-JWT VC type metadata',
		schema: TypeMetadata,
		base: { vct: 'urn:example:credential' },
	},
] as const;

describe.each(schemas)('$name SVG identifiers', ({ schema, base }) => {
	it('accepts a valid identifier', () => {
		assert(
			schema.safeParse({
				...base,
				claims: [{ path: ['given_name'], svg_id: 'given_name_1' }],
			}).success,
		);
	});

	it('accepts claims without an identifier', () => {
		assert(
			schema.safeParse({
				...base,
				claims: [{ path: ['given_name'] }],
			}).success,
		);
	});

	it('accepts distinct identifiers', () => {
		assert(
			schema.safeParse({
				...base,
				claims: [
					{ path: ['given_name'], svg_id: 'given_name' },
					{ path: ['family_name'], svg_id: 'family_name' },
				],
			}).success,
		);
	});

	it('ignores unusable SVG mappings and preserves the claims', () => {
		const claims = [
			{ path: ['given_name'], mandatory: true, svg_id: '1-invalid' },
			{ path: ['family_name'], svg_id: 'name' },
			{ path: ['preferred_name'], svg_id: 'name' },
			{ path: ['addresses', null, 'city'], svg_id: 'city' },
			{ path: ['birth_date'], svg_id: 'birth_date' },
		];
		const parsed = schema.parse({ ...base, claims });
		assert.deepStrictEqual(
			parsed.claims?.map((claim) => claim.svg_id),
			[undefined, undefined, undefined, undefined, 'birth_date'],
		);
		assert.deepStrictEqual(
			parsed.claims?.map(({ path, mandatory }) => ({ path, mandatory })),
			claims.map(({ path, mandatory }) => ({ path, mandatory })),
		);
	});
});
