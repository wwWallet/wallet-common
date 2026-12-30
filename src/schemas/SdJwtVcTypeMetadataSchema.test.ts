import { expect, it } from 'vitest';
import { TypeMetadata } from './SdJwtVcTypeMetadataSchema';

it.each([
	[['name'], ['name']],
	[
		['items', null],
		['items', 0],
	],
	[
		['groups', null, 'items', 0],
		['groups', 1, 'items', null],
	],
])('rejects conflicting disclosure rules on %j and %j', (a, b) => {
	const claims = [
		{ path: a, sd: 'always' },
		{ path: b, sd: 'never' },
	];
	for (const rules of [claims, [...claims].reverse()]) {
		const result = TypeMetadata.safeParse({ vct: 'urn:test', claims: rules });
		expect(result.error?.issues[0].path).toEqual(['claims', 1, 'sd']);
	}
});

it('allows compatible overlaps and distinct indices', () => {
	const claims = [
		{ path: ['items', null], sd: 'allowed', mandatory: false },
		{ path: ['items', 0], sd: 'always', mandatory: true },
		{ path: ['items', 1], sd: 'never' },
	];
	expect(TypeMetadata.parse({ vct: 'urn:test', claims }).claims).toEqual(claims);
});

it('rejects conflicting disclosure rules despite an intermediate allowed entry', () => {
	const claims = [
		{ path: ['items', null], sd: 'always' },
		{ path: ['items', 0], sd: 'allowed' },
		{ path: ['items', 0], sd: 'never' },
	];

	const result = TypeMetadata.safeParse({ vct: 'urn:test', claims });
	expect(result.error?.issues[0].path).toEqual(['claims', 2, 'sd']);
});
