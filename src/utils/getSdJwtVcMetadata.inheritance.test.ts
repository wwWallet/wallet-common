import crypto from 'crypto';
import { describe, expect, it } from 'vitest';
import { err, ok, VctDocumentProvider, VctResolutionErrors } from '../core';
import { HttpClient } from '../interfaces';
import { type ClaimMetadataEntry, TypeMetadata } from '../schemas';
import { getSdJwtVcMetadata } from './getSdJwtVcMetadata';

const childVct = 'urn:test:child';
const parentVct = 'urn:test:parent';

const noHttpClient: HttpClient = {
	get: async () => {
		throw new Error('HTTP must not be used for URN Type Metadata');
	},
	post: async () => {
		throw new Error('HTTP must not be used for URN Type Metadata');
	},
};

const resolve = async (documents: Record<string, TypeMetadata>, vct = childVct) => {
	const provider: VctDocumentProvider = {
		getVctMetadataDocument: async (metadataId) => {
			const metadata = documents[metadataId];
			return metadata ? ok(metadata) : err(VctResolutionErrors.NotFound);
		},
	};

	return getSdJwtVcMetadata(provider, crypto.subtle, noHttpClient, vct, undefined);
};

const parentMetadata = (claim: ClaimMetadataEntry): TypeMetadata => ({
	vct: parentVct,
	claims: [claim],
});

const childMetadata = (claim?: ClaimMetadataEntry): TypeMetadata => ({
	vct: childVct,
	extends: parentVct,
	claims: claim ? [claim] : [],
});

describe('getSdJwtVcMetadata inheritance validation', () => {
	const splitClaims: ClaimMetadataEntry[] = [
		{ path: ['name'], sd: 'always' },
		{ path: ['name'], mandatory: true },
	];

	it('enforces both restrictions across inheritance regardless of duplicate order', async () => {
		const middle = 'urn:test:middle';
		for (const claims of [splitClaims, [...splitClaims].reverse()]) {
			for (const override of [{ sd: 'never' as const }, { mandatory: false }]) {
				const result = await resolve({
					[parentVct]: { vct: parentVct, claims },
					[middle]: { vct: middle, extends: parentVct, claims: [{ path: ['other'] }] },
					[childVct]: { ...childMetadata({ path: ['name'], ...override }), extends: middle },
				});
				expect(result).toEqual({ error: 'InvalidTypeMetadataInheritance' });
			}
		}
	});

	it('checks each child override even when another entry restores the restriction', async () => {
		for (const override of [{ sd: 'allowed' as const }, { mandatory: false }]) {
			const result = await resolve({
				[parentVct]: { vct: parentVct, claims: splitClaims },
				[childVct]: {
					...childMetadata(),
					claims: [...splitClaims, { path: ['name'], ...override }],
				},
			});
			expect(result).toEqual({ error: 'InvalidTypeMetadataInheritance' });
		}
	});

	it('combines child locales and restrictions while replacing inherited display', async () => {
		const en = { locale: 'en', label: 'Name' };
		const el = { locale: 'el', label: 'Όνομα' };
		const result = await resolve({
			[parentVct]: parentMetadata({ path: ['name'], display: [{ ...en, label: 'Old' }] }),
			[childVct]: {
				...childMetadata(),
				claims: [
					{ path: ['name'], sd: 'never', mandatory: true, display: [en] },
					{ path: ['other'] },
					{ path: ['name'], sd: 'allowed', mandatory: false, display: [el] },
				],
			},
		});
		expect(result).toMatchObject({
			credentialMetadata: {
				claims: [
					{ path: ['name'], sd: 'never', mandatory: true, display: [en, el] },
					{ path: ['other'] },
				],
			},
		});
	});

	it('rejects contradictory selective disclosure requirements', async () => {
		const claims: ClaimMetadataEntry[] = [
			{ path: ['name'], sd: 'always' },
			{ path: ['name'], sd: 'never' },
		];
		expect(await resolve({ [childVct]: { vct: childVct, claims } })).toEqual({
			error: 'SchemaShapeFail',
		});
	});

	it('uses later presentation metadata without dropping restrictions', async () => {
		const result = await resolve({
			[childVct]: {
				vct: childVct,
				claims: [
					{
						path: ['name'],
						sd: 'always',
						svg_id: 'first',
						display: [{ locale: 'en', label: 'Name', description: 'Description' }],
					},
					{
						path: ['name'],
						mandatory: true,
						svg_id: 'second',
						display: [{ locale: 'en', label: 'Other', description: undefined }],
					},
				],
			},
		});
		expect(result).toMatchObject({
			credentialMetadata: {
				claims: [
					{
						path: ['name'],
						sd: 'always',
						mandatory: true,
						svg_id: 'second',
						display: [{ locale: 'en', label: 'Other', description: 'Description' }],
					},
				],
			},
		});
	});

	it.each([
		{ claims: [{ path: ['name'], sd: undefined, mandatory: undefined }] },
		{ claims: undefined },
	])(
		'preserves inherited restrictions when optional properties are undefined',
		async (metadata) => {
			const middle = 'urn:test:middle';
			for (const override of [{ sd: 'never' as const }, { mandatory: false }]) {
				const result = await resolve({
					[parentVct]: { vct: parentVct, claims: splitClaims },
					[middle]: TypeMetadata.parse({ vct: middle, extends: parentVct, ...metadata }),
					[childVct]: { ...childMetadata({ path: ['name'], ...override }), extends: middle },
				});
				expect(result).toEqual({ error: 'InvalidTypeMetadataInheritance' });
			}
		},
	);

	it('preserves defined properties when consolidating optional undefined values', async () => {
		const result = await resolve({
			[childVct]: TypeMetadata.parse({
				vct: childVct,
				claims: [
					{
						path: ['name'],
						sd: 'always',
						mandatory: true,
						svg_id: 'name',
						display: [{ locale: 'en', label: 'Name' }],
					},
					{
						path: ['name'],
						sd: undefined,
						mandatory: undefined,
						svg_id: undefined,
						display: undefined,
					},
				],
			}),
		});
		expect(result).toMatchObject({
			credentialMetadata: {
				claims: [
					{
						path: ['name'],
						sd: 'always',
						mandatory: true,
						svg_id: 'name',
						display: [{ locale: 'en', label: 'Name' }],
					},
				],
			},
		});
	});

	it('verifies HTTP document integrity before consolidating duplicate paths', async () => {
		const vct = 'https://issuer.example/metadata';
		const document = { vct, claims: splitClaims };
		const integrity = `sha256-${crypto.createHash('sha256').update(JSON.stringify(document)).digest('base64')}`;
		const httpClient: HttpClient = {
			...noHttpClient,
			get: async () => ({ status: 200, data: document, headers: {} }),
		};
		await expect(
			getSdJwtVcMetadata(undefined, crypto.subtle, httpClient, vct, integrity),
		).resolves.toMatchObject({
			credentialMetadata: { claims: [{ path: ['name'], sd: 'always', mandatory: true }] },
			warnings: [],
		});
	});

	it('rejects root and parent documents whose vct does not match the retrieval reference', async () => {
		await expect(resolve({ [childVct]: { vct: 'urn:test:wrong' } })).resolves.toEqual({
			error: 'TypeMetadataVctMismatch',
		});

		await expect(
			resolve({
				[childVct]: childMetadata(),
				[parentVct]: { vct: 'urn:test:wrong' },
			}),
		).resolves.toEqual({ error: 'TypeMetadataVctMismatch' });
	});

	it.each([
		['always', 'allowed'],
		['always', 'never'],
		['never', 'allowed'],
		['never', 'always'],
	] as const)('rejects changing inherited sd %s to %s', async (parentSd, childSd) => {
		const result = await resolve({
			[parentVct]: parentMetadata({ path: ['name'], sd: parentSd }),
			[childVct]: childMetadata({ path: ['name'], sd: childSd }),
		});

		expect(result).toEqual({ error: 'InvalidTypeMetadataInheritance' });
	});

	it.each([
		{ parent: ['items', null], child: ['items', 0] },
		{ parent: ['items', 0], child: ['items', null] },
		{ parent: ['groups', null, 'items', 0], child: ['groups', 1, 'items', null] },
	])('rejects conflicting sd on $parent and $child', async ({ parent, child }) => {
		const result = await resolve({
			[parentVct]: parentMetadata({ path: parent, sd: 'always' }),
			[childVct]: childMetadata({ path: child, sd: 'never' }),
		});
		expect(result).toEqual({ error: 'InvalidTypeMetadataInheritance' });
	});

	it('allows different restrictions on distinct indices', async () => {
		const result = await resolve({
			[parentVct]: parentMetadata({ path: ['items', 0], sd: 'always' }),
			[childVct]: childMetadata({ path: ['items', 1], sd: 'never' }),
		});
		expect(result).not.toHaveProperty('error');
	});

	it('rejects changing an inherited mandatory claim to optional', async () => {
		const result = await resolve({
			[parentVct]: parentMetadata({ path: ['name'], mandatory: true }),
			[childVct]: childMetadata({ path: ['name'], mandatory: false }),
		});

		expect(result).toEqual({ error: 'InvalidTypeMetadataInheritance' });
	});

	it('allows an inherited allowed claim to become always and mandatory', async () => {
		const result = await resolve({
			[parentVct]: parentMetadata({ path: ['name'], sd: 'allowed' }),
			[childVct]: childMetadata({ path: ['name'], sd: 'always', mandatory: true }),
		});

		expect(result).not.toHaveProperty('error');
	});

	it('inherits parent claims when the child claims array is empty', async () => {
		const result = await resolve({
			[parentVct]: parentMetadata({ path: ['name'], sd: 'always', mandatory: true }),
			[childVct]: childMetadata(),
		});

		expect(result).toMatchObject({
			credentialMetadata: {
				claims: [{ path: ['name'], sd: 'always', mandatory: true }],
			},
		});
	});

	it('enforces restrictions inherited through multiple parents', async () => {
		const middleVct = 'urn:test:middle';
		const result = await resolve({
			[parentVct]: parentMetadata({ path: ['name'], sd: 'always' }),
			[middleVct]: { vct: middleVct, extends: parentVct },
			[childVct]: {
				vct: childVct,
				extends: middleVct,
				claims: [{ path: ['name'], sd: 'never' }],
			},
		});

		expect(result).toEqual({ error: 'InvalidTypeMetadataInheritance' });
	});
});
