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

	it('rejects an invalid identifier', () => {
		const result = schema.safeParse({
			...base,
			claims: [{ path: ['given_name'], svg_id: '1-invalid' }],
		});

		assert(!result.success);
		assert.deepEqual(result.error.issues[0].path, ['claims', 0, 'svg_id']);
	});

	it('rejects a duplicate identifier', () => {
		const result = schema.safeParse({
			...base,
			claims: [
				{ path: ['given_name'], svg_id: 'name' },
				{ path: ['family_name'], svg_id: 'name' },
			],
		});

		assert(!result.success);
		assert.deepEqual(result.error.issues[0].path, ['claims', 1, 'svg_id']);
	});
});
